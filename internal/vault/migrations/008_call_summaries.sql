-- Every write to a table that holds a secret bumps secrets_version in its own transaction, so a reader can
-- tell when the set of secrets changed without rereading them; the call log's own writes never bump it.
-- call_log.summary is added by the migration code, which adds a column only once.
CREATE TABLE IF NOT EXISTS secrets_version (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL
);
INSERT OR IGNORE INTO secrets_version (id, version) VALUES (1, 0);

CREATE TRIGGER IF NOT EXISTS secrets_changed_credentials_insert AFTER INSERT ON credentials
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_credentials_update AFTER UPDATE ON credentials
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_credentials_delete AFTER DELETE ON credentials
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_oauth_clients_insert AFTER INSERT ON oauth_clients
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_oauth_clients_update AFTER UPDATE ON oauth_clients
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_oauth_clients_delete AFTER DELETE ON oauth_clients
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_ops_insert AFTER INSERT ON sync_ops
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_ops_update AFTER UPDATE ON sync_ops
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_ops_delete AFTER DELETE ON sync_ops
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_home_refresh_tokens_insert AFTER INSERT ON home_refresh_tokens
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_home_refresh_tokens_update AFTER UPDATE ON home_refresh_tokens
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_home_refresh_tokens_delete AFTER DELETE ON home_refresh_tokens
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_conflicts_insert AFTER INSERT ON sync_conflicts
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_conflicts_update AFTER UPDATE ON sync_conflicts
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_sync_conflicts_delete AFTER DELETE ON sync_conflicts
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_upgrade_parked_insert AFTER INSERT ON upgrade_parked
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_upgrade_parked_update AFTER UPDATE ON upgrade_parked
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_upgrade_parked_delete AFTER DELETE ON upgrade_parked
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_credential_history_insert AFTER INSERT ON credential_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_credential_history_update AFTER UPDATE ON credential_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_credential_history_delete AFTER DELETE ON credential_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_client_history_insert AFTER INSERT ON client_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_client_history_update AFTER UPDATE ON client_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
CREATE TRIGGER IF NOT EXISTS secrets_changed_client_history_delete AFTER DELETE ON client_history
BEGIN UPDATE secrets_version SET version = version + 1 WHERE id = 1; END;
