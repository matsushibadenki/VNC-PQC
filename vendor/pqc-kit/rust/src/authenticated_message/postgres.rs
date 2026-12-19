//! Durable imports for receivers sharing a PostgreSQL database.
use super::{MessageError, MessageVerifier};
use crate::{RecipientKeyring, VerifierKeyring};
use ::postgres::{Client, Error, IsolationLevel};
use std::fmt;

/// Install once with a schema owner before starting the receiver processes.
pub const SCHEMA_SQL: &str = include_str!("postgres.sql");

#[derive(Debug)]
pub enum ImportError {
    Message(MessageError),
    Storage(Error),
}

impl From<MessageError> for ImportError {
    fn from(error: MessageError) -> Self {
        Self::Message(error)
    }
}

impl From<Error> for ImportError {
    fn from(error: Error) -> Self {
        Self::Storage(error)
    }
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(error) => error.fmt(f),
            Self::Storage(error) => write!(f, "inbox database error: {error}"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Message(error) => Some(error),
            Self::Storage(error) => Some(error),
        }
    }
}

/// One synchronous receiver connection. Each host supplies its own authenticated client.
pub struct PostgresInbox {
    verifier: MessageVerifier,
    db: Client,
}

impl PostgresInbox {
    pub fn new(
        db: Client,
        recipients: RecipientKeyring,
        senders: VerifierKeyring,
        purpose: &str,
    ) -> Result<Self, MessageError> {
        Ok(Self {
            db,
            verifier: MessageVerifier::new(recipients, senders, purpose)?,
        })
    }

    /// Inclusive limit on the complete envelope, checked before decryption.
    #[must_use]
    pub fn with_max_envelope_bytes(mut self, max: usize) -> Self {
        self.verifier.max_envelope_bytes = max;
        self
    }

    /// Verify locally, then commit the receipt and document together on the database server.
    pub fn import(&mut self, envelope: &[u8]) -> Result<i64, ImportError> {
        self.verifier.with_verified(envelope, |msg| {
            let mut tx = self.db.build_transaction()
                .isolation_level(IsolationLevel::ReadCommitted)
                .start()?;
            tx.batch_execute("SET LOCAL synchronous_commit = on")?;
            let receipt = tx.query_opt(
                "INSERT INTO pqc_inbox.receipts (purpose, sender_key_id, message_id)
                 VALUES ($1, $2, $3)
                 ON CONFLICT (purpose, sender_key_id, message_id) DO NOTHING RETURNING id",
                &[&self.verifier.purpose.as_bytes(), &msg.sender.as_slice(), &msg.message_id.as_slice()],
            )?.ok_or(MessageError::Replay)?;
            let id: i64 = receipt.try_get(0)?;
            tx.query_one(
                "INSERT INTO pqc_inbox.documents (receipt_id, body) VALUES ($1, $2) RETURNING receipt_id",
                &[&id, &msg.body],
            )?;
            tx.commit()?;
            Ok(id)
        })
    }
}
