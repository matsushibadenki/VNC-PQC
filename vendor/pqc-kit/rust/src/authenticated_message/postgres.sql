BEGIN;
CREATE SCHEMA IF NOT EXISTS pqc_inbox;

CREATE TABLE IF NOT EXISTS pqc_inbox.receipts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    purpose bytea NOT NULL CHECK (octet_length(purpose) BETWEEN 1 AND 255),
    sender_key_id bytea NOT NULL CHECK (octet_length(sender_key_id) = 32),
    message_id bytea NOT NULL CHECK (octet_length(message_id) = 32),
    UNIQUE (purpose, sender_key_id, message_id)
);

CREATE TABLE IF NOT EXISTS pqc_inbox.documents (
    receipt_id bigint PRIMARY KEY REFERENCES pqc_inbox.receipts(id),
    body bytea NOT NULL
);
COMMIT;
