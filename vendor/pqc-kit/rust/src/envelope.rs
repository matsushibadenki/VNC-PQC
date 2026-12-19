use crate::Error;
use aws_lc_rs::{aead, digest, hkdf, rand};
use std::{collections::HashMap, sync::Arc};
use x_wing::{
    Decapsulate, DecapsulationKey, Decapsulator, Encapsulate, EncapsulationKey, KeyExport,
};
use zeroize::{Zeroize, Zeroizing};

const PREFIX: &[u8] = b"PQCE\x01\x01";
const KEY_ID_END: usize = PREFIX.len() + 32;
const KEM_END: usize = KEY_ID_END + x_wing::CIPHERTEXT_SIZE;
const HEADER_LEN: usize = KEM_END + 12;

pub(crate) fn recipient_key_id(public_key: &[u8]) -> [u8; 32] {
    let mut id = [0; 32];
    id.copy_from_slice(digest::digest(&digest::SHA256, public_key).as_ref());
    id
}

#[derive(Clone)]
pub struct Recipient {
    key: Arc<DecapsulationKey>,
    id: [u8; 32],
}

fn envelope_key_id(envelope: &[u8]) -> Result<&[u8; 32], Error> {
    if envelope.len() < HEADER_LEN + 16 || !envelope.starts_with(PREFIX) {
        return Err(Error::InvalidEnvelope);
    }
    envelope[PREFIX.len()..KEY_ID_END]
        .try_into()
        .map_err(|_| Error::InvalidEnvelope)
}

/// Encrypt to the current public key and open envelopes for any retained recipient.
pub struct RecipientKeyring {
    current: Recipient,
    previous: HashMap<[u8; 32], Recipient>,
}

impl RecipientKeyring {
    pub fn new(current: Recipient, previous: impl IntoIterator<Item = Recipient>) -> Self {
        let previous = previous.into_iter().map(|key| (key.id, key)).collect();
        Self { current, previous }
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.current.public_key()
    }

    pub fn open(&self, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        self.open_with_key_id(envelope).map(|(_, body)| body)
    }

    pub(crate) fn open_with_key_id(&self, envelope: &[u8]) -> Result<([u8; 32], Vec<u8>), Error> {
        let id = envelope_key_id(envelope)?;
        let key = if id == &self.current.id {
            &self.current
        } else {
            self.previous.get(id).ok_or(Error::InvalidEnvelope)?
        };
        Ok((key.id, key.open_body(envelope)?))
    }
}

impl Recipient {
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Zeroizing::new([0; 32]);
        rand::fill(&mut seed[..])?;
        Self::from_seed(&seed[..])
    }

    pub fn from_seed(seed: &[u8]) -> Result<Self, Error> {
        let bytes: [u8; 32] = seed.try_into().map_err(|_| Error::InvalidKey)?;
        let key = Arc::new(DecapsulationKey::from(bytes));
        let id = recipient_key_id(&key.encapsulation_key().to_bytes());
        Ok(Self { key, id })
    }

    /// Secret material. Protect this like the private key itself.
    pub fn export_seed(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.key.as_bytes())
    }

    pub fn public_key(&self) -> Vec<u8> {
        self.key.encapsulation_key().to_bytes().to_vec()
    }

    pub fn open(&self, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        if envelope_key_id(envelope)? != &self.id {
            return Err(Error::InvalidEnvelope);
        }
        self.open_body(envelope)
    }

    // Both entry points validated the full header and selected this key by ID.
    fn open_body(&self, envelope: &[u8]) -> Result<Vec<u8>, Error> {
        let (header, encrypted) = envelope.split_at(HEADER_LEN);
        let mut secret = self
            .key
            .decapsulate_slice(&header[KEY_ID_END..KEM_END])
            .map_err(|_| Error::InvalidEnvelope)?;
        let key = content_key(&mut secret, header)?;
        let nonce = aead::Nonce::try_assume_unique_for_key(&header[KEM_END..])?;
        let mut buffer = encrypted.to_vec();
        let len = key
            .open_in_place(nonce, aead::Aad::from(header), &mut buffer)
            .map(|plaintext| plaintext.len());
        let len = len.map_err(|_| {
            buffer.zeroize();
            Error::InvalidEnvelope
        })?;
        buffer.truncate(len);
        Ok(buffer)
    }
}

fn content_key(secret: &mut x_wing::SharedKey, header: &[u8]) -> Result<aead::LessSafeKey, Error> {
    let salt = hkdf::Salt::new(hkdf::HKDF_SHA384, header);
    let prk = salt.extract(secret);
    secret.0.zeroize();
    let okm = prk.expand(&[b"PQC-Kit/envelope/key"], &aead::AES_256_GCM)?;
    Ok(aead::LessSafeKey::new(okm.into()))
}

/// Encrypt to an authenticated recipient public key.
pub fn seal(public_key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Error> {
    let recipient = EncapsulationKey::try_from(public_key).map_err(|_| Error::InvalidKey)?;
    let mut nonce = [0; 12];
    rand::fill(&mut nonce)?;
    let (encapsulation, mut secret) = recipient.encapsulate();
    let mut out = Vec::with_capacity(HEADER_LEN + plaintext.len() + 16);
    out.extend_from_slice(PREFIX);
    out.extend_from_slice(&recipient_key_id(public_key));
    out.extend_from_slice(&encapsulation);
    out.extend_from_slice(&nonce);
    let key = content_key(&mut secret, &out)?;
    out.extend_from_slice(plaintext);
    let (header, body) = out.split_at_mut(HEADER_LEN);
    let tag = key
        .seal_in_place_separate_tag(
            aead::Nonce::assume_unique_for_key(nonce),
            aead::Aad::from(&*header),
            body,
        )
        .inspect_err(|_| body.zeroize())?;
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}
