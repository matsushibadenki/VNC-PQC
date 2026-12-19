BEGIN;
CREATE SCHEMA IF NOT EXISTS pqc_device_auth;
CREATE TABLE IF NOT EXISTS pqc_device_auth.scopes (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    account bytea NOT NULL CHECK (octet_length(account) BETWEEN 1 AND 255),
    audience bytea NOT NULL CHECK (octet_length(audience) BETWEEN 1 AND 255),
    UNIQUE (account, audience)
);
CREATE TABLE IF NOT EXISTS pqc_device_auth.keys (
    scope bigint NOT NULL REFERENCES pqc_device_auth.scopes(id),
    key_id bytea NOT NULL CHECK (octet_length(key_id) = 32),
    public_key bytea NOT NULL,
    PRIMARY KEY (scope, key_id)
);
CREATE TABLE IF NOT EXISTS pqc_device_auth.sessions (
    scope bigint NOT NULL REFERENCES pqc_device_auth.scopes(id),
    id bytea NOT NULL CHECK (octet_length(id) = 32),
    PRIMARY KEY (scope, id)
);
-- Existing login attempts have no trusted start time. Expire them on upgrade.
ALTER TABLE pqc_device_auth.sessions ADD COLUMN IF NOT EXISTS expires_at
    timestamptz NOT NULL DEFAULT '-infinity';
ALTER TABLE pqc_device_auth.sessions ALTER COLUMN expires_at
    SET DEFAULT (clock_timestamp() + interval '5 minutes');
CREATE INDEX IF NOT EXISTS sessions_expiry ON pqc_device_auth.sessions (scope, expires_at);
CREATE INDEX IF NOT EXISTS sessions_global_expiry
    ON pqc_device_auth.sessions (expires_at, scope, id);
CREATE TABLE IF NOT EXISTS pqc_device_auth.challenges (
    scope bigint NOT NULL,
    nonce bytea NOT NULL CHECK (octet_length(nonce) = 32),
    key_id bytea NOT NULL,
    session bytea NOT NULL,
    issued_at bigint NOT NULL CHECK (issued_at >= 0),
    PRIMARY KEY (scope, nonce),
    FOREIGN KEY (scope, key_id) REFERENCES pqc_device_auth.keys(scope, key_id) ON DELETE CASCADE,
    FOREIGN KEY (scope, session) REFERENCES pqc_device_auth.sessions(scope, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS challenges_expiry ON pqc_device_auth.challenges (scope, issued_at);
CREATE INDEX IF NOT EXISTS challenges_key ON pqc_device_auth.challenges (scope, key_id);
CREATE INDEX IF NOT EXISTS challenges_session ON pqc_device_auth.challenges (scope, session);
COMMIT;
