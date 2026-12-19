//! Sender-authenticated document delivery using Profile 1.
//! An inbox has a fixed purpose and shares its replay history across calls to `open`.

#[cfg(feature = "postgres-inbox")]
pub mod postgres;
#[cfg(feature = "sqlite-inbox")]
pub mod sqlite;

use crate::{
    Error, RecipientKeyring, Signer, VerifierKeyring, envelope::recipient_key_id, seal,
    signature::SIGNATURE_LEN, signer_key_id,
};
use aws_lc_rs::rand;
use std::{collections::HashSet, fmt, sync::Mutex};
use zeroize::Zeroizing;

const DOMAIN: &[u8] = b"PQC-Kit/signed-message\0\x01";
type Id = [u8; 32];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageError {
    InvalidPurpose,
    InvalidMessage,
    Replay,
    InboxFull,
    ReplayStateUnavailable,
    Crypto(Error),
}

impl fmt::Display for MessageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPurpose => f.write_str("purpose must be 1 to 255 UTF-8 bytes"),
            Self::InvalidMessage => f.write_str("invalid or unauthenticated message"),
            Self::Replay => f.write_str("message already accepted"),
            Self::InboxFull => f.write_str("inbox replay history is full"),
            Self::ReplayStateUnavailable => f.write_str("inbox replay history unavailable"),
            Self::Crypto(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for MessageError {}

impl From<Error> for MessageError {
    fn from(error: Error) -> Self {
        match error {
            Error::InvalidEnvelope => Self::InvalidMessage,
            other => Self::Crypto(other),
        }
    }
}

fn purpose_length(purpose: &str) -> Result<u8, MessageError> {
    if purpose.is_empty() {
        return Err(MessageError::InvalidPurpose);
    }
    u8::try_from(purpose.len()).map_err(|_| MessageError::InvalidPurpose)
}

/// Sign a new delivery and encrypt it to the authenticated recipient public key.
/// Retry delivery by resending the returned envelope. Each call creates a fresh message ID.
pub fn seal_authenticated(
    signer: &Signer,
    recipient_public_key: &[u8],
    purpose: &str,
    body: &[u8],
) -> Result<Vec<u8>, MessageError> {
    let purpose_len = purpose_length(purpose)?;
    let sender = signer_key_id(&signer.public_key())?;
    let recipient = recipient_key_id(recipient_public_key);
    let mut message_id = [0u8; 32];
    rand::fill(&mut message_id).map_err(Error::from)?;

    let mut inner = Zeroizing::new(Vec::with_capacity(
        DOMAIN.len() + 3 * 32 + 1 + purpose.len() + body.len() + SIGNATURE_LEN,
    ));
    inner.extend_from_slice(DOMAIN);
    inner.extend_from_slice(&sender);
    inner.extend_from_slice(&recipient);
    inner.extend_from_slice(&message_id);
    inner.push(purpose_len);
    inner.extend_from_slice(purpose.as_bytes());
    inner.extend_from_slice(body);
    let signature = signer.sign(&inner)?;
    inner.extend_from_slice(&signature);
    Ok(seal(recipient_public_key, &inner)?)
}

/// The sender key ID identifies the trusted signing key that authorized these exact bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct ReceivedMessage {
    pub sender_key_id: [u8; 32],
    pub message_id: [u8; 32],
    pub body: Zeroizing<Vec<u8>>,
}

struct SignedMessage<'a> {
    sender: &'a Id,
    recipient: &'a Id,
    message_id: &'a Id,
    purpose: &'a [u8],
    body: &'a [u8],
    signed: &'a [u8],
    signature: &'a [u8],
}

impl<'a> SignedMessage<'a> {
    fn parse(inner: &'a [u8]) -> Option<Self> {
        let (signed, signature) = inner.split_at(inner.len().checked_sub(SIGNATURE_LEN)?);
        let fields = signed.strip_prefix(DOMAIN)?;
        let (sender, fields) = fields.split_first_chunk()?;
        let (recipient, fields) = fields.split_first_chunk()?;
        let (message_id, fields) = fields.split_first_chunk()?;
        let (purpose_len, fields) = fields.split_first()?;
        let (purpose, body) = fields.split_at_checked(usize::from(*purpose_len))?;
        Some(Self {
            sender,
            recipient,
            message_id,
            purpose,
            body,
            signed,
            signature,
        })
    }
}

struct MessageVerifier {
    recipients: RecipientKeyring,
    senders: VerifierKeyring,
    purpose: String,
    max_envelope_bytes: usize,
}

impl MessageVerifier {
    fn new(
        recipients: RecipientKeyring,
        senders: VerifierKeyring,
        purpose: &str,
    ) -> Result<Self, MessageError> {
        purpose_length(purpose)?;
        Ok(Self {
            recipients,
            senders,
            purpose: purpose.to_owned(),
            max_envelope_bytes: usize::MAX,
        })
    }

    fn with_verified<T, E: From<MessageError>>(
        &self,
        envelope: &[u8],
        receive: impl FnOnce(&SignedMessage<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        if envelope.len() > self.max_envelope_bytes {
            return Err(MessageError::InvalidMessage.into());
        }
        let (recipient, inner) = self
            .recipients
            .open_with_key_id(envelope)
            .map_err(MessageError::from)?;
        let inner = Zeroizing::new(inner);
        let msg = SignedMessage::parse(&inner).ok_or(MessageError::InvalidMessage)?;
        if msg.recipient != &recipient
            || msg.purpose != self.purpose.as_bytes()
            || !self.senders.verify(msg.sender, msg.signed, msg.signature)
        {
            return Err(MessageError::InvalidMessage.into());
        }

        receive(&msg)
    }
}

/// One logical inbox. Share this instance between receiving threads.
/// Replay history is in memory, bounded, and never evicted during the inbox's lifetime.
pub struct AuthenticatedInbox {
    verifier: MessageVerifier,
    capacity: usize,
    accepted: Mutex<HashSet<(Id, Id)>>,
}

impl AuthenticatedInbox {
    pub fn new(
        recipients: RecipientKeyring,
        senders: VerifierKeyring,
        purpose: &str,
        capacity: usize,
    ) -> Result<Self, MessageError> {
        Ok(Self {
            verifier: MessageVerifier::new(recipients, senders, purpose)?,
            capacity,
            accepted: Mutex::default(),
        })
    }

    /// Reject envelopes larger than this byte count before decryption. The default is unlimited.
    #[must_use]
    pub fn with_max_envelope_bytes(mut self, max: usize) -> Self {
        self.verifier.max_envelope_bytes = max;
        self
    }

    /// Return the verified body only on the first acceptance of this sender and message ID.
    pub fn open(&self, envelope: &[u8]) -> Result<ReceivedMessage, MessageError> {
        self.verifier.with_verified(envelope, |msg| {
            let delivery = (*msg.sender, *msg.message_id);
            let mut accepted = self
                .accepted
                .lock()
                .map_err(|_| MessageError::ReplayStateUnavailable)?;
            if accepted.contains(&delivery) {
                return Err(MessageError::Replay);
            }
            if accepted.len() >= self.capacity {
                return Err(MessageError::InboxFull);
            }
            accepted.insert(delivery);
            drop(accepted);
            Ok(ReceivedMessage {
                sender_key_id: *msg.sender,
                message_id: *msg.message_id,
                body: Zeroizing::new(msg.body.to_vec()),
            })
        })
    }
}
