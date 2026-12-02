-- Every API call, append-only. Plain columns filter without decrypting; sealed holds the request,
-- response and caller details, sealed with AAD naming its row. row_hash chains each row to prev_hash.
-- A purged row names the rows a purge removed and the row_hash of the last one. Each column keeps one
-- storage class, so a value swapped to another class cannot slip past filters that compare it.
CREATE TABLE IF NOT EXISTS call_log (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    call_id            TEXT NOT NULL CHECK (typeof(call_id) = 'text'),
    event              TEXT NOT NULL CHECK (typeof(event) = 'text'),
    account_id         INTEGER NOT NULL DEFAULT 0 CHECK (typeof(account_id) = 'integer'),
    provider           TEXT NOT NULL DEFAULT '' CHECK (typeof(provider) = 'text'),
    operation_id       TEXT NOT NULL DEFAULT '' CHECK (typeof(operation_id) = 'text'),
    method             TEXT NOT NULL DEFAULT '' CHECK (typeof(method) = 'text'),
    host               TEXT NOT NULL DEFAULT '' CHECK (typeof(host) = 'text'),
    status             INTEGER NOT NULL DEFAULT 0 CHECK (typeof(status) = 'integer'),
    duration_ms        INTEGER NOT NULL DEFAULT 0 CHECK (typeof(duration_ms) = 'integer'),
    request_bytes      INTEGER NOT NULL DEFAULT 0 CHECK (typeof(request_bytes) = 'integer'),
    response_bytes     INTEGER NOT NULL DEFAULT 0 CHECK (typeof(response_bytes) = 'integer'),
    request_truncated  INTEGER NOT NULL DEFAULT 0 CHECK (typeof(request_truncated) = 'integer'),
    response_truncated INTEGER NOT NULL DEFAULT 0 CHECK (typeof(response_truncated) = 'integer'),
    claimed_agent      TEXT NOT NULL DEFAULT '' CHECK (typeof(claimed_agent) = 'text'),
    created_at         TEXT NOT NULL CHECK (typeof(created_at) = 'text'),
    purged_through     TEXT NOT NULL DEFAULT '' CHECK (typeof(purged_through) = 'text'),
    purged_rows        INTEGER NOT NULL DEFAULT 0 CHECK (typeof(purged_rows) = 'integer'),
    details_withheld   INTEGER NOT NULL DEFAULT 0 CHECK (typeof(details_withheld) = 'integer'),
    sealed             TEXT NOT NULL DEFAULT '' CHECK (typeof(sealed) = 'text'),
    prev_hash          TEXT NOT NULL DEFAULT '' CHECK (typeof(prev_hash) = 'text'),
    row_hash           TEXT NOT NULL DEFAULT '' CHECK (typeof(row_hash) = 'text')
);

CREATE INDEX IF NOT EXISTS call_log_by_call ON call_log (call_id);
CREATE INDEX IF NOT EXISTS call_log_by_time ON call_log (created_at);
