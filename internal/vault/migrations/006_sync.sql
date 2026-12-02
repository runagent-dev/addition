-- The local op log: every synced write, sealed under the master key with AAD naming its author and seq.
-- Only the author device id and its seq are plain, so the log names no account, provider or secret.
CREATE TABLE IF NOT EXISTS sync_ops (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    author         TEXT NOT NULL,
    seq            INTEGER NOT NULL,
    body_encrypted TEXT NOT NULL,
    UNIQUE (author, seq)
);

-- Records that lost an alias or a client to another device's, kept sealed until a person picks one.
CREATE TABLE IF NOT EXISTS sync_conflicts (
    record_id      TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);

-- Every credential the vault held, one row per connection, sealed; no secret is in the body.
CREATE TABLE IF NOT EXISTS credential_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id  TEXT NOT NULL UNIQUE,
    body_encrypted TEXT NOT NULL
);

-- Refresh tokens that stay on this device (their provider rotates them), by connection and issuing
-- client. They outlive their account row, so a record that wins its alias back gets its token again.
CREATE TABLE IF NOT EXISTS home_refresh_tokens (
    connection_id    TEXT PRIMARY KEY,
    issuer_client_id TEXT NOT NULL,
    token_encrypted  TEXT NOT NULL
);
