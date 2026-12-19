//! Experimental challenge–response for a single enrolled account and service.
//! Share one in-memory verifier across requests or enable the PostgreSQL backend for multiple hosts.
#[cfg(feature = "postgres-device-auth")]
pub mod postgres;
use crate::{Signer, VerifierKeyring, signer_key_id};
use aws_lc_rs::rand;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fmt,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const PURPOSE: &[u8] = b"PQC-Kit/device-auth\0";
const VERSION: u8 = 1;
/// Lifetime of a v1 challenge, in whole Unix seconds.
pub const CHALLENGE_TTL_SECONDS: u64 = 120;
use CHALLENGE_TTL_SECONDS as TTL;
/// Maximum outstanding challenges per account and audience.
pub const MAX_PENDING: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    InvalidContext,
    Rejected,
    Capacity,
    Unavailable,
}

impl fmt::Display for AuthError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidContext => "invalid device authentication context",
            Self::Rejected => "device authentication rejected",
            Self::Capacity => "too many outstanding device challenges",
            Self::Unavailable => "device authentication unavailable",
        })
    }
}
impl std::error::Error for AuthError {}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Challenge {
    pub version: u8,
    pub nonce: [u8; 32],
    pub key_id: [u8; 32],
    pub issued_at: u64,
    pub expires_at: u64,
    pub account: String,
    pub audience: String,
}

fn valid_name(value: &str) -> bool {
    (1..=255).contains(&value.len())
}

impl Challenge {
    /// Decode the v1 JSON object directly from UTF-8, preserving unsigned 64-bit timestamps.
    #[cfg(feature = "device-auth-json")]
    pub fn from_json(json: &[u8]) -> Result<Self, AuthError> {
        // Serde structs also accept positional arrays. Only the named object is a v1 challenge.
        if json.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(AuthError::InvalidContext);
        }
        serde_json::from_slice(json).map_err(|_| AuthError::InvalidContext)
    }

    fn issue(key_id: [u8; 32], now: u64, account: &str, audience: &str) -> Result<Self, AuthError> {
        let mut nonce = [0; 32];
        rand::fill(&mut nonce).map_err(|_| AuthError::Unavailable)?;
        Self::from_issuance(nonce, key_id, now, account, audience)
    }

    /// Reconstruct the v1 challenge from trusted issuance state. The issuer generates a fresh
    /// random nonce for each attempt and stores it with the issuing account and audience.
    pub fn from_issuance(
        nonce: [u8; 32],
        key_id: [u8; 32],
        now: u64,
        account: &str,
        audience: &str,
    ) -> Result<Self, AuthError> {
        if !valid_name(account) || !valid_name(audience) {
            return Err(AuthError::InvalidContext);
        }
        Ok(Self {
            version: VERSION,
            nonce,
            key_id,
            issued_at: now,
            expires_at: now.checked_add(TTL).ok_or(AuthError::Unavailable)?,
            account: account.to_owned(),
            audience: audience.to_owned(),
        })
    }

    /// Profile 1 message bytes. Timestamps are Unix seconds and lengths count UTF-8 bytes.
    pub fn signing_bytes(&self) -> Result<Vec<u8>, AuthError> {
        if self.version != VERSION
            || !valid_name(&self.account)
            || !valid_name(&self.audience)
            || self.expires_at.checked_sub(self.issued_at) != Some(TTL)
        {
            return Err(AuthError::InvalidContext);
        }
        let mut bytes = PURPOSE.to_vec();
        bytes.push(self.version);
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.key_id);
        bytes.extend_from_slice(&self.issued_at.to_be_bytes());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        for name in [&self.account, &self.audience] {
            bytes.push(name.len() as u8);
            bytes.extend_from_slice(name.as_bytes());
        }
        Ok(bytes)
    }

    /// Supply locally configured context and a signing key dedicated to device authentication.
    pub fn respond(
        &self,
        signer: &Signer,
        expected_account: &str,
        expected_audience: &str,
    ) -> Result<Response, AuthError> {
        if self.account != expected_account
            || self.audience != expected_audience
            || signer_key_id(&signer.public_key()).map_err(|_| AuthError::Unavailable)?
                != self.key_id
        {
            return Err(AuthError::Rejected);
        }
        Ok(Response {
            nonce: self.nonce,
            signature: signer
                .sign(&self.signing_bytes()?)
                .map_err(|_| AuthError::Unavailable)?,
        })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub nonce: [u8; 32],
    pub signature: Vec<u8>,
}

/// A server-side binding for one login session. Store it with the host's session
/// and retrieve it from that session when verifying a submitted response.
#[derive(Clone)]
pub struct LoginSession(Arc<LoginBinding>);

struct LoginBinding {
    id: [u8; 32],
    ended: AtomicBool,
}

impl PartialEq for LoginSession {
    fn eq(&self, other: &Self) -> bool {
        self.0.id == other.0.id
    }
}

impl Eq for LoginSession {}

impl LoginSession {
    /// Generate once when the host creates a login session.
    pub fn generate() -> Result<Self, AuthError> {
        let mut id = [0; 32];
        rand::fill(&mut id).map_err(|_| AuthError::Unavailable)?;
        Ok(Self(Arc::new(LoginBinding {
            id,
            ended: AtomicBool::new(false),
        })))
    }

    /// End this login attempt, including all clones held by other requests.
    /// Repeated calls have the same effect. Start a new attempt with `generate`.
    pub fn end(&self) {
        self.0.ended.store(true, Ordering::SeqCst);
    }

    fn is_ended(&self) -> bool {
        self.0.ended.load(Ordering::SeqCst)
    }
}

struct Pending {
    challenge: Challenge,
    started: Instant,
    session: Option<LoginSession>,
}

impl Pending {
    fn invalidated(&self, now: u64) -> bool {
        now >= self.challenge.expires_at
            || self.started.elapsed() >= Duration::from_secs(TTL)
            || self.session.as_ref().is_some_and(LoginSession::is_ended)
    }
}

struct State {
    keys: VerifierKeyring,
    pending: HashMap<[u8; 32], Pending>,
}

/// One relying service's verification state for one account.
pub struct DeviceVerifier {
    account: String,
    audience: String,
    state: Mutex<State>,
}

fn unix_seconds() -> Result<u64, AuthError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(|_| AuthError::Unavailable)
}

impl DeviceVerifier {
    pub fn new(account: &str, audience: &str, keys: VerifierKeyring) -> Result<Self, AuthError> {
        if !valid_name(account) || !valid_name(audience) {
            return Err(AuthError::InvalidContext);
        }
        Ok(Self {
            account: account.to_owned(),
            audience: audience.to_owned(),
            state: Mutex::new(State {
                keys,
                pending: HashMap::new(),
            }),
        })
    }

    fn state(&self) -> Result<MutexGuard<'_, State>, AuthError> {
        self.state.lock().map_err(|_| AuthError::Unavailable)
    }

    /// Check whether a device is still enrolled when authorizing an existing session.
    pub fn is_enrolled(&self, key_id: &[u8; 32]) -> Result<bool, AuthError> {
        Ok(self.state()?.keys.contains(key_id))
    }

    /// Check the signature of a challenge loaded from trusted storage. The store must
    /// still enforce the deadline and atomically consume the issuing attempt before granting access.
    pub fn check_stored_signature(
        &self,
        challenge: &Challenge,
        response: &Response,
    ) -> Result<(), AuthError> {
        if challenge.account != self.account
            || challenge.audience != self.audience
            || challenge.nonce != response.nonce
            || !self.state()?.keys.verify(
                &challenge.key_id,
                &challenge.signing_bytes()?,
                &response.signature,
            )
        {
            return Err(AuthError::Rejected);
        }
        Ok(())
    }

    /// Apply the host's latest enrollment policy and invalidate challenges for removed keys.
    pub fn replace_keys(&self, keys: VerifierKeyring) -> Result<(), AuthError> {
        let mut state = self.state()?;
        state
            .pending
            .retain(|_, p| keys.contains(&p.challenge.key_id));
        state.keys = keys;
        Ok(())
    }

    /// Issue an unbound challenge. For a login, use `issue_for_session`.
    pub fn issue(&self, key_id: [u8; 32]) -> Result<Challenge, AuthError> {
        self.issue_challenge(key_id, None)
    }

    /// Bind the challenge's nonce to the requesting host session.
    pub fn issue_for_session(
        &self,
        key_id: [u8; 32],
        session: &LoginSession,
    ) -> Result<Challenge, AuthError> {
        self.issue_challenge(key_id, Some(session))
    }

    fn issue_challenge(
        &self,
        key_id: [u8; 32],
        session: Option<&LoginSession>,
    ) -> Result<Challenge, AuthError> {
        let mut state = self.state()?;
        if session.is_some_and(LoginSession::is_ended) || !state.keys.contains(&key_id) {
            return Err(AuthError::Rejected);
        }
        let now = unix_seconds()?;
        state.pending.retain(|_, p| !p.invalidated(now));
        if state.pending.len() >= MAX_PENDING {
            return Err(AuthError::Capacity);
        }
        let challenge = Challenge::issue(key_id, now, &self.account, &self.audience)?;
        let nonce = challenge.nonce;
        if state.pending.contains_key(&nonce) {
            return Err(AuthError::Unavailable);
        }
        state.pending.insert(
            nonce,
            Pending {
                challenge: challenge.clone(),
                started: Instant::now(),
                session: session.cloned(),
            },
        );
        Ok(challenge)
    }

    /// Verify an unbound response. Success consumes the nonce under the enrollment lock.
    pub fn verify(&self, response: &Response) -> Result<(), AuthError> {
        self.verify_with_clock(response, None, unix_seconds)
    }

    /// Consume a valid response only in the host session that requested its challenge.
    pub fn verify_for_session(
        &self,
        response: &Response,
        session: &LoginSession,
    ) -> Result<(), AuthError> {
        self.verify_with_clock(response, Some(session), unix_seconds)
    }

    fn verify_with_clock(
        &self,
        response: &Response,
        session: Option<&LoginSession>,
        mut clock: impl FnMut() -> Result<u64, AuthError>,
    ) -> Result<(), AuthError> {
        let mut state = self.state()?;
        let pending = state
            .pending
            .get(&response.nonce)
            .ok_or(AuthError::Rejected)?;
        if pending.session.as_ref() != session {
            return Err(AuthError::Rejected);
        }
        let now = clock()?;
        if pending.invalidated(now) {
            state.pending.remove(&response.nonce);
            return Err(AuthError::Rejected);
        }
        let challenge = &pending.challenge;
        if now < challenge.issued_at {
            return Err(AuthError::Rejected);
        }
        let valid = state.keys.verify(
            &challenge.key_id,
            &challenge.signing_bytes()?,
            &response.signature,
        );
        // A session can end while the signatures are being verified.
        // This final check decides the ordering between acceptance and end().
        let now = clock()?;
        if pending.invalidated(now) {
            state.pending.remove(&response.nonce);
            return Err(AuthError::Rejected);
        }
        if !valid || now < challenge.issued_at {
            return Err(AuthError::Rejected);
        }
        state.pending.remove(&response.nonce);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ending_a_session_before_commit_rejects_an_in_flight_valid_signature() {
        use std::{sync::Barrier, thread};
        let signer = Signer::generate().unwrap();
        let key = signer.public_key();
        let verifier =
            DeviceVerifier::new("alice", "files", VerifierKeyring::new([&key]).unwrap()).unwrap();
        let session = LoginSession::generate().unwrap();
        let challenge = verifier
            .issue_for_session(signer_key_id(&key).unwrap(), &session)
            .unwrap();
        let response = challenge.respond(&signer, "alice", "files").unwrap();
        let barrier = Barrier::new(2);
        thread::scope(|scope| {
            let verifying = scope.spawn(|| {
                let mut checked_at_entry = false;
                verifier.verify_with_clock(&response, Some(&session), || {
                    if checked_at_entry {
                        // Hold the verifier after both signatures have been checked.
                        barrier.wait();
                        barrier.wait();
                    }
                    checked_at_entry = true;
                    Ok(challenge.issued_at)
                })
            });
            barrier.wait();
            session.end();
            barrier.wait();
            assert_eq!(verifying.join().unwrap(), Err(AuthError::Rejected));
        });
    }

    #[test]
    fn ended_logins_release_pending_capacity_on_the_next_issue() {
        let key = Signer::generate().unwrap().public_key();
        let verifier =
            DeviceVerifier::new("alice", "files", VerifierKeyring::new([&key]).unwrap()).unwrap();
        let session = LoginSession::generate().unwrap();
        let key_id = signer_key_id(&key).unwrap();
        for _ in 0..MAX_PENDING {
            verifier.issue_for_session(key_id, &session).unwrap();
        }
        assert!(matches!(verifier.issue(key_id), Err(AuthError::Capacity)));
        session.end();
        assert!(verifier.issue(key_id).is_ok());
        assert_eq!(verifier.state().unwrap().pending.len(), 1);
    }

    #[test]
    fn expiry_is_exclusive_at_commit() {
        let signer = Signer::generate().unwrap();
        let key = signer.public_key();
        let verifier =
            DeviceVerifier::new("alice", "files", VerifierKeyring::new([&key]).unwrap()).unwrap();
        let login = LoginSession::generate().unwrap();
        for session in [None, Some(&login)] {
            let issue = || {
                let challenge = verifier
                    .issue_challenge(signer_key_id(&key).unwrap(), session)
                    .unwrap();
                let response = challenge.respond(&signer, "alice", "files").unwrap();
                (challenge.expires_at, response)
            };
            let (deadline, response) = issue();
            assert_eq!(
                verifier.verify_with_clock(&response, session, || Ok(deadline - 1)),
                Ok(())
            );
            for delta in [0, 1] {
                let (deadline, response) = issue();
                let mut times = [deadline - 1, deadline + delta].into_iter();
                assert_eq!(
                    verifier.verify_with_clock(&response, session, || Ok(times.next().unwrap())),
                    Err(AuthError::Rejected)
                );
                // A clock correction cannot restore the expired challenge.
                assert_eq!(
                    verifier.verify_with_clock(&response, session, || Ok(deadline - 1)),
                    Err(AuthError::Rejected)
                );
            }
            let (deadline, response) = issue();
            let mut times = std::iter::once(deadline);
            assert_eq!(
                verifier.verify_with_clock(&response, session, || Ok(times.next().unwrap())),
                Err(AuthError::Rejected)
            );
        }
    }
}
