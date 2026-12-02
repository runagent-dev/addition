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
-- group_key is the opaque key of the alias or root they lost in.
CREATE TABLE IF NOT EXISTS sync_conflicts (
    kind           TEXT NOT NULL,
    group_key      TEXT NOT NULL,
    record_id      TEXT NOT NULL,
    body_encrypted TEXT NOT NULL,
    PRIMARY KEY (kind, group_key, record_id)
);

CREATE INDEX IF NOT EXISTS sync_conflicts_by_group ON sync_conflicts (group_key);

-- The merge state of each alias, identity root and default, sealed, so a new op is applied to the
-- groups it touches. group_key is a keyed hash, so no name is plain.
CREATE TABLE IF NOT EXISTS sync_groups (
    group_key      TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);

-- Which group holds each account record's merge state.
CREATE TABLE IF NOT EXISTS sync_record_groups (
    record_id TEXT PRIMARY KEY,
    group_key TEXT NOT NULL
);

-- Every credential the vault held, one row per connection, sealed; no secret is in the body.
CREATE TABLE IF NOT EXISTS credential_history (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    connection_id  TEXT NOT NULL UNIQUE,
    body_encrypted TEXT NOT NULL
);

-- Refresh tokens that stay on this device (their provider rotates them), by connection, account and
-- issuing client. They outlive their account row, so a record that wins its alias back gets its token again.
CREATE TABLE IF NOT EXISTS home_refresh_tokens (
    connection_id  TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);

-- The account record and (keyed-hash) provider each connection id was first seen with; an op that reuses
-- the id for another account is refused.
CREATE TABLE IF NOT EXISTS sync_connection_owners (
    connection_id TEXT PRIMARY KEY,
    record_id     TEXT NOT NULL,
    provider_key  TEXT NOT NULL
);

-- Legacy rows the upgrade could not carry in an op, kept sealed by record id.
CREATE TABLE IF NOT EXISTS upgrade_parked (
    record_id      TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);
