-- Every API call, append-only. Plain columns filter without decrypting; sealed holds the request,
-- response and caller details, sealed with AAD naming its row. row_hash chains each row to prev_hash.
-- A purged row names the rows a purge removed and the row_hash of the last one.
CREATE TABLE IF NOT EXISTS call_log (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id            TEXT NOT NULL,
    event              TEXT NOT NULL,
    account_id         INTEGER NOT NULL DEFAULT 0,
    provider           TEXT NOT NULL DEFAULT '',
    operation_id       TEXT NOT NULL DEFAULT '',
    method             TEXT NOT NULL DEFAULT '',
    host               TEXT NOT NULL DEFAULT '',
    status             INTEGER NOT NULL DEFAULT 0,
    duration_ms        INTEGER NOT NULL DEFAULT 0,
    request_bytes      INTEGER NOT NULL DEFAULT 0,
    response_bytes     INTEGER NOT NULL DEFAULT 0,
    request_truncated  INTEGER NOT NULL DEFAULT 0,
    response_truncated INTEGER NOT NULL DEFAULT 0,
    claimed_agent      TEXT NOT NULL DEFAULT '',
    created_at         TEXT NOT NULL,
    purged_through     TEXT NOT NULL DEFAULT '',
    purged_rows        INTEGER NOT NULL DEFAULT 0,
    sealed             TEXT NOT NULL DEFAULT '',
    prev_hash          TEXT NOT NULL DEFAULT '',
    row_hash           TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS call_log_by_call ON call_log (call_id);
CREATE INDEX IF NOT EXISTS call_log_by_time ON call_log (created_at);

-- The head is sealed with a MAC once the vault is unlocked; until then it awaits its genesis value.
INSERT INTO meta (key, value) VALUES ('call_log_head', 'pending') ON CONFLICT (key) DO NOTHING;
