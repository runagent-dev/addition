-- Sync engine state of this device: the mailbox it uses, the membership chain, group keys, invites.
-- Each value is sealed under the master key with AAD naming its key.
CREATE TABLE IF NOT EXISTS sync_state (
    key            TEXT PRIMARY KEY,
    body_encrypted TEXT NOT NULL
);

-- Op headers this device accepted, signed by their device. They are what the mailbox already sees:
-- device ids, seqs, epochs and hashes, never an account.
CREATE TABLE IF NOT EXISTS sync_headers (
    device TEXT NOT NULL,
    seq    INTEGER NOT NULL,
    hash   TEXT NOT NULL,
    header TEXT NOT NULL,
    sig    TEXT NOT NULL,
    PRIMARY KEY (device, seq)
);

-- This device's ops as sealed for the mailbox, kept byte for byte until an upload succeeds.
CREATE TABLE IF NOT EXISTS sync_outbox (
    device         TEXT NOT NULL,
    seq            INTEGER NOT NULL,
    name           TEXT NOT NULL,
    blob_encrypted TEXT NOT NULL,
    uploaded       INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (device, seq)
);

-- Mailbox blobs this device has handled for good.
CREATE TABLE IF NOT EXISTS sync_seen (
    name TEXT PRIMARY KEY
);

-- credentials.refresh_home (the device that keeps a rotating refresh token, when it is another one) is
-- added by the migration's Go step, so the migration stays idempotent.
