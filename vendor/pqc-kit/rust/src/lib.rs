//! PQC Kit profile 1. Public keys, envelopes and detached signatures are portable byte strings.
pub mod authenticated_message;
pub mod device_auth;
mod envelope;
mod signature;
pub use envelope::{Recipient, RecipientKeyring, seal};
pub use signature::{Signer, VerifierKeyring, signer_key_id, verify};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    InvalidKey,
    InvalidEnvelope,
    CryptoFailure,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::InvalidKey => "invalid key",
            Self::InvalidEnvelope => "invalid or unauthenticated envelope",
            Self::CryptoFailure => "cryptographic operation failed",
        })
    }
}
impl std::error::Error for Error {}

impl From<aws_lc_rs::error::Unspecified> for Error {
    fn from(_: aws_lc_rs::error::Unspecified) -> Self {
        Self::CryptoFailure
    }
}
