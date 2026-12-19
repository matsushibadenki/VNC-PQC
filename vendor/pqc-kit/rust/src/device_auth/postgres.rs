//! PostgreSQL-backed enrolled-device authentication. Install SCHEMA_SQL once per database.
use super::{AuthError, Challenge, MAX_PENDING, Response, TTL, valid_name};
use crate::{signer_key_id, verify};
use ::postgres::{Client, IsolationLevel, Transaction};
use aws_lc_rs::rand;
use std::fmt;

pub const SCHEMA_SQL: &str = include_str!("postgres.sql");

/// Reclaim up to `limit` expired sessions across all accounts in one committed batch.
/// Busy account/audience pairs are skipped. A zero count can therefore be temporary.
/// The count excludes challenges removed by the foreign-key cascade.
pub fn reap_expired_sessions(db: &mut Client, limit: u8) -> Result<u64, Error> {
    if limit == 0 {
        return Ok(0);
    }
    Ok(db.execute(
        "WITH batch AS MATERIALIZED (
             SELECT s.scope, s.id FROM pqc_device_auth.sessions s
             JOIN pqc_device_auth.scopes a ON a.id=s.scope
             WHERE s.expires_at <= statement_timestamp()
             ORDER BY s.expires_at, s.scope, s.id LIMIT $1
             FOR UPDATE OF a SKIP LOCKED
         )
         DELETE FROM pqc_device_auth.sessions s USING batch
         WHERE s.scope=batch.scope AND s.id=batch.id",
        &[&i64::from(limit)],
    )?)
}

#[derive(Debug)]
pub enum Error {
    Auth(AuthError),
    Storage(::postgres::Error),
}

impl From<AuthError> for Error {
    fn from(e: AuthError) -> Self {
        Self::Auth(e)
    }
}
impl From<::postgres::Error> for Error {
    fn from(e: ::postgres::Error) -> Self {
        Self::Storage(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auth(e) => e.fmt(f),
            Self::Storage(e) => write!(f, "device authentication database error: {e}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Auth(e) => Some(e),
            Self::Storage(e) => Some(e),
        }
    }
}

/// Store these bytes with the host's login session; resolve them from trusted session state on each request.
#[derive(Clone)]
pub struct SessionId([u8; 32]);

impl SessionId {
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

/// A synchronous connection scoped to the exact UTF-8 bytes of one account and audience.
pub struct PostgresDeviceVerifier {
    db: Client,
    scope: i64,
    account: String,
    audience: String,
}

impl PostgresDeviceVerifier {
    pub fn new(mut db: Client, account: &str, audience: &str) -> Result<Self, Error> {
        if !valid_name(account) || !valid_name(audience) {
            return Err(AuthError::InvalidContext.into());
        }
        let params: &[&(dyn ::postgres::types::ToSql + Sync)] =
            &[&account.as_bytes(), &audience.as_bytes()];
        // A provisioned scope needs only a read on the usual connection path.
        let existing = db.query_opt(
            "SELECT id FROM pqc_device_auth.scopes WHERE account=$1 AND audience=$2",
            params,
        )?;
        let scope = match existing {
            Some(row) => row.try_get(0)?,
            None => db.query_one(
                "INSERT INTO pqc_device_auth.scopes(account,audience) VALUES ($1,$2)
                 ON CONFLICT (account,audience) DO UPDATE SET account=EXCLUDED.account RETURNING id",
                params,
            )?.try_get(0)?,
        };
        Ok(Self {
            db,
            scope,
            account: account.into(),
            audience: audience.into(),
        })
    }

    /// Register a signing public key through the host's trusted enrollment path.
    pub fn enroll(&mut self, public_key: &[u8]) -> Result<[u8; 32], Error> {
        let id = signer_key_id(public_key).map_err(|_| AuthError::InvalidContext)?;
        let scope = self.scope;
        let mut tx = locked_transaction(&mut self.db, scope)?;
        tx.execute(
            "INSERT INTO pqc_device_auth.keys(scope,key_id,public_key) VALUES ($1,$2,$3)
                    ON CONFLICT (scope,key_id) DO NOTHING",
            &[&scope, &id.as_slice(), &public_key],
        )?;
        tx.commit()?;
        Ok(id)
    }

    pub fn remove_key(&mut self, key_id: &[u8; 32]) -> Result<(), Error> {
        let scope = self.scope;
        let mut tx = locked_transaction(&mut self.db, scope)?;
        tx.execute(
            "DELETE FROM pqc_device_auth.keys WHERE scope=$1 AND key_id=$2",
            &[&scope, &key_id.as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Starts a login with a fixed five-minute deadline on the PostgreSQL clock.
    pub fn start_session(&mut self) -> Result<SessionId, Error> {
        let mut id = [0; 32];
        rand::fill(&mut id).map_err(|_| AuthError::Unavailable)?;
        let scope = self.scope;
        let mut tx = locked_transaction(&mut self.db, scope)?;
        prune_expired_sessions(&mut tx, scope)?;
        tx.execute(
            "INSERT INTO pqc_device_auth.sessions(scope,id) VALUES ($1,$2)",
            &[&scope, &id.as_slice()],
        )?;
        tx.commit()?;
        Ok(SessionId(id))
    }

    /// Also discards challenges issued to this session on other hosts.
    pub fn end_session(&mut self, session: &SessionId) -> Result<(), Error> {
        let scope = self.scope;
        let mut tx = locked_transaction(&mut self.db, scope)?;
        tx.execute(
            "DELETE FROM pqc_device_auth.sessions WHERE scope=$1 AND id=$2",
            &[&scope, &session.0.as_slice()],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn issue_for_session(
        &mut self,
        key_id: [u8; 32],
        session: &SessionId,
    ) -> Result<Challenge, Error> {
        let scope = self.scope;
        let mut tx = locked_transaction(&mut self.db, scope)?;
        let eligible: bool = tx
            .query_one(
                "SELECT EXISTS (SELECT FROM pqc_device_auth.keys WHERE scope=$1 AND key_id=$2)
                AND EXISTS (SELECT FROM pqc_device_auth.sessions
                            WHERE scope=$1 AND id=$3 AND expires_at > statement_timestamp())",
                &[&scope, &key_id.as_slice(), &session.0.as_slice()],
            )?
            .try_get(0)?;
        if !eligible {
            return Err(AuthError::Rejected.into());
        }
        prune_expired_sessions(&mut tx, scope)?;
        let now: i64 = tx
            .query_one(
                "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint",
                &[],
            )?
            .try_get(0)?;
        let ttl = TTL as i64;
        // Expired sessions beyond the foreground cleanup batch must not occupy challenge slots.
        tx.execute(
            "DELETE FROM pqc_device_auth.challenges c WHERE c.scope=$1 AND
             (c.issued_at <= $2 OR EXISTS (
                 SELECT FROM pqc_device_auth.sessions s WHERE s.scope=c.scope AND s.id=c.session
                   AND s.expires_at <= statement_timestamp()
             ))",
            &[&scope, &(now - ttl)],
        )?;
        let count: i64 = tx
            .query_one(
                "SELECT count(*) FROM pqc_device_auth.challenges WHERE scope=$1",
                &[&scope],
            )?
            .try_get(0)?;
        if count >= MAX_PENDING as i64 {
            return Err(AuthError::Capacity.into());
        }
        let challenge = Challenge::issue(
            key_id,
            now.try_into().map_err(|_| AuthError::Unavailable)?,
            &self.account,
            &self.audience,
        )?;
        let inserted = tx.execute(
            "INSERT INTO pqc_device_auth.challenges(scope,nonce,key_id,session,issued_at)
             SELECT scope,$2,$3,id,$5 FROM pqc_device_auth.sessions
             WHERE scope=$1 AND id=$4 AND expires_at > clock_timestamp()",
            &[
                &scope,
                &challenge.nonce.as_slice(),
                &key_id.as_slice(),
                &session.0.as_slice(),
                &now,
            ],
        )?;
        if inserted == 0 {
            return Err(AuthError::Rejected.into());
        }
        tx.commit()?;
        Ok(challenge)
    }

    pub fn verify_for_session(
        &mut self,
        response: &Response,
        session: &SessionId,
    ) -> Result<(), Error> {
        let scope = self.scope;
        let params: &[&(dyn ::postgres::types::ToSql + Sync)] =
            &[&scope, &response.nonce.as_slice(), &session.0.as_slice()];
        // Read without holding a write lock during the two signature checks.
        let row = self
            .db
            .query_opt(
                "SELECT c.issued_at, c.key_id, k.public_key FROM pqc_device_auth.challenges c
                 JOIN pqc_device_auth.keys k USING (scope,key_id)
                 JOIN pqc_device_auth.sessions s ON s.scope=c.scope AND s.id=c.session
                 WHERE c.scope=$1 AND c.nonce=$2 AND c.session=$3
                   AND s.expires_at > statement_timestamp()",
                params,
            )?
            .ok_or(AuthError::Rejected)?;
        let issued_at: i64 = row.try_get(0)?;
        let key_id: &[u8] = row.try_get(1)?;
        let challenge = Challenge::from_issuance(
            response.nonce,
            key_id.try_into().map_err(|_| AuthError::Unavailable)?,
            issued_at.try_into().map_err(|_| AuthError::Unavailable)?,
            &self.account,
            &self.audience,
        )?;
        if !verify(
            row.try_get(2)?,
            &challenge.signing_bytes()?,
            &response.signature,
        ) {
            return Err(AuthError::Rejected.into());
        }
        let mut tx = locked_transaction(&mut self.db, scope)?;
        // Session/key removal cascades to challenges while holding the same scope lock.
        // Check the database clock *after* acquiring that lock, including time spent verifying.
        let consumed = tx
            .query_opt(
                "WITH observed AS (SELECT clock_timestamp() AS now)
             DELETE FROM pqc_device_auth.challenges c USING observed, pqc_device_auth.sessions s
             WHERE c.scope=$1 AND c.nonce=$2 AND c.session=$3 AND c.key_id=$4
               AND c.issued_at=$5 AND c.issued_at <= extract(epoch FROM observed.now)
               AND s.scope=c.scope AND s.id=c.session
             RETURNING observed.now < s.expires_at
                   AND extract(epoch FROM observed.now) < c.issued_at + $6::bigint",
                &[
                    &scope,
                    &response.nonce.as_slice(),
                    &session.0.as_slice(),
                    &key_id,
                    &issued_at,
                    &(TTL as i64),
                ],
            )?
            .ok_or(AuthError::Rejected)?;
        let timely: bool = consumed.try_get(0)?;
        tx.commit()?;
        if timely {
            Ok(())
        } else {
            Err(AuthError::Rejected.into())
        }
    }
}

fn prune_expired_sessions(tx: &mut Transaction<'_>, scope: i64) -> Result<(), Error> {
    // Login requests already hold the scope lock. Leave larger backlogs to the maintenance worker.
    tx.execute(
        "WITH batch AS MATERIALIZED (
             SELECT id FROM pqc_device_auth.sessions WHERE scope=$1 AND expires_at <= statement_timestamp()
             ORDER BY expires_at, id LIMIT 32
         )
         DELETE FROM pqc_device_auth.sessions s USING batch WHERE s.scope=$1 AND s.id=batch.id",
        &[&scope],
    )?;
    Ok(())
}

fn locked_transaction(db: &mut Client, scope: i64) -> Result<Transaction<'_>, Error> {
    let mut tx = db
        .build_transaction()
        .isolation_level(IsolationLevel::ReadCommitted)
        .start()?;
    tx.batch_execute("SET LOCAL synchronous_commit = on")?;
    tx.query_one(
        "SELECT id FROM pqc_device_auth.scopes WHERE id=$1 FOR UPDATE",
        &[&scope],
    )?;
    Ok(tx)
}
