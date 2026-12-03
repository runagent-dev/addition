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

-- A thin client's vault takes no account, credential, sync state or logged call, whichever code writes it. An upsert
-- fires these too.
CREATE TRIGGER IF NOT EXISTS thin_client_accounts BEFORE INSERT ON accounts
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_oauth_clients BEFORE INSERT ON oauth_clients
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_credentials BEFORE INSERT ON credentials
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_home_refresh_tokens BEFORE INSERT ON home_refresh_tokens
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_credential_history BEFORE INSERT ON credential_history
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_client_history BEFORE INSERT ON client_history
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_upgrade_parked BEFORE INSERT ON upgrade_parked
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_state BEFORE INSERT ON sync_state
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_headers BEFORE INSERT ON sync_headers
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_outbox BEFORE INSERT ON sync_outbox
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_seen BEFORE INSERT ON sync_seen
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_ops BEFORE INSERT ON sync_ops
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_conflicts BEFORE INSERT ON sync_conflicts
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_groups BEFORE INSERT ON sync_groups
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_record_groups BEFORE INSERT ON sync_record_groups
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_sync_connection_owners BEFORE INSERT ON sync_connection_owners
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
CREATE TRIGGER IF NOT EXISTS thin_client_call_log BEFORE INSERT ON call_log
WHEN EXISTS (SELECT 1 FROM meta WHERE key = 'remote_login') BEGIN SELECT RAISE(ABORT, 'thin-client-vault'); END;
