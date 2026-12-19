//! Durable authenticated document imports on one host. Enable the `sqlite-inbox` feature.

use super::{MessageError, MessageVerifier};
use crate::{RecipientKeyring, VerifierKeyring};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{fmt, path::Path, time::Duration};

#[derive(Debug)]
pub enum ImportError {
    Message(MessageError),
    Storage(rusqlite::Error),
    InvalidDatabasePath,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Message(err) => err.fmt(f),
            Self::Storage(err) => write!(f, "inbox database error: {err}"),
            Self::InvalidDatabasePath => f.write_str("a persistent database file is required"),
        }
    }
}

impl std::error::Error for ImportError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Message(err) => Some(err),
            Self::Storage(err) => Some(err),
            Self::InvalidDatabasePath => None,
        }
    }
}

impl From<MessageError> for ImportError {
    fn from(err: MessageError) -> Self {
        Self::Message(err)
    }
}

impl From<rusqlite::Error> for ImportError {
    fn from(err: rusqlite::Error) -> Self {
        Self::Storage(err)
    }
}

/// Each receiving process opens the same local database for its logical mailbox.
/// The database contains decrypted document bodies and must be protected accordingly.
pub struct SqliteInbox {
    verifier: MessageVerifier,
    db: Connection,
}

impl SqliteInbox {
    pub fn new(
        path: impl AsRef<Path>,
        recipients: RecipientKeyring,
        senders: VerifierKeyring,
        purpose: &str,
    ) -> Result<Self, ImportError> {
        let verifier = MessageVerifier::new(recipients, senders, purpose)?;
        let path = path.as_ref();
        if path.as_os_str().is_empty()
            || path == Path::new(":memory:")
            || path.as_os_str().as_encoded_bytes().starts_with(b"file:")
        {
            return Err(ImportError::InvalidDatabasePath);
        }
        let mut db = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE,
        )?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.pragma_update(None, "foreign_keys", true)?;
        db.pragma_update(None, "synchronous", "FULL")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS pqc_receipts (
                id INTEGER PRIMARY KEY,
                purpose TEXT NOT NULL,
                sender_key_id BLOB NOT NULL CHECK(length(sender_key_id) = 32),
                message_id BLOB NOT NULL CHECK(length(message_id) = 32),
                UNIQUE(purpose, sender_key_id, message_id)
            );
            CREATE TABLE IF NOT EXISTS pqc_documents (
                receipt_id INTEGER PRIMARY KEY REFERENCES pqc_receipts(id),
                body BLOB NOT NULL
            );
        ",
        )?;
        tx.commit()?;
        Ok(Self { verifier, db })
    }

    /// Reject envelopes larger than this byte count before decryption. The default is unlimited.
    #[must_use]
    pub fn with_max_envelope_bytes(mut self, max: usize) -> Self {
        self.verifier.max_envelope_bytes = max;
        self
    }

    /// Verify before taking the write lock. Return the document's receipt ID only after commit.
    pub fn import(&mut self, envelope: &[u8]) -> Result<i64, ImportError> {
        self.verifier.with_verified(envelope, |msg| {
            let tx = self
                .db
                .transaction_with_behavior(TransactionBehavior::Immediate)?;
            let insert_receipt = "INSERT INTO pqc_receipts(purpose, sender_key_id, message_id)
                VALUES (?1, ?2, ?3)
                ON CONFLICT(purpose, sender_key_id, message_id) DO NOTHING RETURNING id";
            let id: i64 = tx
                .query_row(
                    insert_receipt,
                    params![self.verifier.purpose, msg.sender, msg.message_id],
                    |row| row.get(0),
                )
                .optional()?
                .ok_or(MessageError::Replay)?;
            tx.query_row(
                "INSERT INTO pqc_documents(receipt_id, body) VALUES (?1, ?2) RETURNING receipt_id",
                params![id, msg.body],
                |_| Ok(()),
            )?;
            tx.commit()?;
            Ok(id)
        })
    }
}
