-- The broker (addition serve) and the thin client's remote login. All device-local: never exported or synced.
-- Each value is sealed under the master key with AAD naming its table and key.
CREATE TABLE IF NOT EXISTS broker_state (
    key            TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS broker_clients (
    key            TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS broker_invites (
    key            TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);

-- Nonces of accepted requests, kept past the date window so a restart cannot take one again.
CREATE TABLE IF NOT EXISTS broker_nonces (
    client  TEXT NOT NULL,
    nonce   TEXT NOT NULL,
    date_ms INTEGER NOT NULL,
    PRIMARY KEY (client, nonce)
);
