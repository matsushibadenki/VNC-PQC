use crate::protocol::{self, read_packet};
use anyhow::{Context, Result, ensure};
use sframe::{
    CipherSuite,
    frame::{EncryptedFrameView, MediaFrameView, MonotonicCounter},
    key::{DecryptionKey, EncryptionKey},
};
use tokio::io::AsyncRead;

const KID: u64 = 0;
const SUITE: CipherSuite = CipherSuite::AesGcm256Sha512;

pub struct FrameSender(Option<(EncryptionKey, MonotonicCounter)>);

impl FrameSender {
    pub(crate) fn new(key: Option<&[u8]>) -> Result<Self> {
        let sender = match key {
            Some(base) => Some((
                EncryptionKey::derive_from(SUITE, KID, base)?,
                MonotonicCounter::default(),
            )),
            None => None,
        };
        Ok(Self(sender))
    }

    pub fn encode(&mut self, frame: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(
            frame.first() == Some(&protocol::FRAME) && frame.len() <= protocol::FRAME_LIMIT,
            "invalid desktop frame"
        );
        let Some((key, counter)) = &mut self.0 else {
            return Ok(frame);
        };
        let mut encrypted = Vec::new();
        let media = MediaFrameView::try_new(counter, &frame)?;
        media.encrypt_into(key, &mut encrypted)?;
        // The wire marker belongs to VNC PQC. The remaining bytes are an RFC 9605 frame.
        let mut packet = Vec::with_capacity(encrypted.len() + 1);
        packet.push(protocol::SFRAME);
        packet.extend(encrypted);
        Ok(packet)
    }
}

pub struct FrameReceiver(Option<(DecryptionKey, u64)>);

impl FrameReceiver {
    pub(crate) fn new(key: Option<&[u8]>) -> Result<Self> {
        Ok(Self(match key {
            Some(base) => Some((DecryptionKey::derive_from(SUITE, KID, base)?, 0)),
            None => None,
        }))
    }

    pub async fn read(&mut self, reader: &mut (impl AsyncRead + Unpin)) -> Result<Option<Vec<u8>>> {
        let packet = tokio::time::timeout(
            protocol::PEER_TIMEOUT,
            read_packet(reader, protocol::WIRE_LIMIT),
        )
        .await
        .context("host heartbeat expired")??;
        if packet == [protocol::PING] {
            return Ok(None);
        }
        self.decode(packet).map(Some)
    }

    fn decode(&mut self, packet: Vec<u8>) -> Result<Vec<u8>> {
        let packet = if let Some((key, next)) = &mut self.0 {
            ensure!(
                packet.first() == Some(&protocol::SFRAME),
                "expected a protected desktop frame"
            );
            let frame = EncryptedFrameView::try_new(&packet[1..])?;
            ensure!(
                frame.header().counter() == *next,
                "unexpected SFrame counter"
            );
            let mut body = Vec::new();
            frame.decrypt_into(&*key, &mut body)?;
            *next = next.checked_add(1).context("SFrame counter exhausted")?;
            body
        } else {
            packet
        };
        ensure!(
            packet.first() == Some(&protocol::FRAME) && packet.len() <= protocol::FRAME_LIMIT,
            "invalid desktop frame"
        );
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn internet_media_requires_authenticated_frames_in_order() -> Result<()> {
        let key = [0x42; 64];
        let raw = vec![protocol::FRAME, 8, 9];
        let mut sender = FrameSender::new(Some(&key))?;
        let mut receiver = FrameReceiver::new(Some(&key))?;
        let first = sender.encode(raw.clone())?;
        let second = sender.encode(raw.clone())?;
        assert!(receiver.decode(raw.clone()).is_err());
        assert!(receiver.decode(second.clone()).is_err());
        let mut tampered = first.clone();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(receiver.decode(tampered).is_err());
        assert_eq!(receiver.decode(first.clone())?, raw);
        assert!(receiver.decode(first).is_err());
        assert_eq!(receiver.decode(second)?, raw);
        Ok(())
    }
}
