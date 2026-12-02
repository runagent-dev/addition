package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/crypto"
)

// syncColumns are added by Go rather than SQL, so the migration also runs on a vault that has some of them.
var syncColumns = []struct{ table, column, decl string }{
	{"oauth_clients", "record_id", `TEXT NOT NULL DEFAULT ''`},
	{"accounts", "record_id", `TEXT NOT NULL DEFAULT ''`},
	{"accounts", "connection_id", `TEXT NOT NULL DEFAULT ''`},
	{"credentials", "issuer_client_id", `TEXT NOT NULL DEFAULT ''`},
	{"credentials", "refresh_portable", `INTEGER NOT NULL DEFAULT 0`},
}

// migrateForSync gives every record a stable id and, in an initialised vault, makes the device keys and
// seeds an empty op log from the data already there. Existing credentials stay unstamped, and their
// refresh tokens stay home until they are reconnected: the vault cannot tell which ones rotate.
func migrateForSync(ctx context.Context, tx *sql.Tx, unlockKey func(initRecords) (crypto.Key, error), now func() time.Time) error {
	for _, c := range syncColumns {
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, c.table, c.column).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			if _, err := tx.ExecContext(ctx, fmt.Sprintf(`ALTER TABLE %s ADD COLUMN %s %s`, c.table, c.column, c.decl)); err != nil {
				return fmt.Errorf("apply migration %03d: %w", syncMigration, err)
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS accounts_by_record ON accounts (record_id) WHERE record_id != ''`); err != nil {
		return fmt.Errorf("apply migration %03d: %w", syncMigration, err)
	}
	if _, err := getMeta(ctx, tx, metaVaultID); errors.Is(err, ErrNotFound) {
		return nil // an empty vault: init makes the device
	} else if err != nil {
		return err
	}
	rec, found, err := loadInitRecords(ctx, tx)
	if err != nil || !found {
		return err
	}
	key, err := unlockKey(rec)
	if err != nil {
		return fmt.Errorf("upgrading the vault needs its master key: %w", err)
	}
	o := ops{q: tx, key: key, vaultID: rec.vaultID, now: now, journal: newJournal()}
	if err := o.assignRecordIDs(ctx); err != nil {
		return err
	}
	if err := o.normaliseLegacyRows(ctx); err != nil {
		return err
	}
	if err := o.ensureDevice(ctx); err != nil {
		return err
	}
	if err := o.parkMigratedRefreshTokens(ctx); err != nil {
		return err
	}
	if err := o.seedOpLog(ctx); err != nil {
		return err
	}
	return o.rebuild(ctx)
}

// parkMigratedRefreshTokens parks every refresh token that is not known to be portable, and leaves a
// mark for ClassifyRefreshTokens, since only the catalog knows which providers rotate theirs.
func (o ops) parkMigratedRefreshTokens(ctx context.Context) error {
	accounts, err := o.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	pending := false
	for _, a := range accounts {
		cred, err := o.GetCredential(ctx, a.ID)
		if errors.Is(err, ErrNotFound) || err == nil && (cred.RefreshToken == "" || cred.RefreshPortable || cred.Kind == KindAPIKey) {
			continue
		}
		if err != nil {
			return err
		}
		if err := o.parkHomeRefreshToken(ctx, a, a.ConnectionID, cred); err != nil {
			return err
		}
		pending = true
	}
	if !pending {
		return nil
	}
	return setMeta(ctx, o.q, metaRefreshUnclassified, "1")
}

const metaRefreshUnclassified = "sync_refresh_unclassified"

// RefreshClassificationPending reports whether an upgrade left refresh tokens for ClassifyRefreshTokens.
func (s *Store) RefreshClassificationPending(ctx context.Context) (bool, error) {
	_, err := getMeta(ctx, s.q, metaRefreshUnclassified)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// ClassifyRefreshTokens marks portable every OAuth refresh token kept home whose provider portable says does
// not rotate, so it syncs; the others stay home. A token whose op would be too large stays home too, with an
// upgrade note, so classification never fails on a legacy row. It runs once after an upgrade.
// refreshable, if set, says whether the provider refreshes at all: one that does not keeps only its access token,
// which then is the credential and syncs.
func (s *Store) ClassifyRefreshTokens(ctx context.Context, portable, refreshable func(provider string) bool) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		var notes []string
		accounts, err := tx.ListAccounts(ctx, "")
		if err != nil {
			return err
		}
		for _, a := range accounts {
			cred, err := tx.GetCredential(ctx, a.ID)
			if errors.Is(err, ErrNotFound) || err == nil && (cred.RefreshToken == "" || cred.Kind == KindAPIKey) {
				continue
			}
			if err != nil {
				return err
			}
			if refreshable != nil && !refreshable(a.Provider) {
				cred.RefreshToken, cred.RefreshPortable = "", false
				if err := tx.RefreshCredential(ctx, a.ID, cred); err != nil {
					return err
				}
				continue
			}
			if cred.RefreshPortable || !portable(a.Provider) {
				continue
			}
			cred.RefreshPortable = true
			if !connectionFits(a, cred, true) {
				notes = append(notes, fmt.Sprintf("%s:%s has a refresh token too large to sync; it stays on this device", a.Provider, a.Alias))
				continue
			}
			if err := tx.RefreshCredential(ctx, a.ID, cred); err != nil {
				return err
			}
		}
		if err := tx.addUpgradeNotes(ctx, notes); err != nil {
			return err
		}
		_, err = tx.q.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaRefreshUnclassified)
		return err
	})
}

// addUpgradeNotes appends notes to what the upgrade has to tell doctor.
func (o ops) addUpgradeNotes(ctx context.Context, notes []string) error {
	if len(notes) == 0 {
		return nil
	}
	held, err := o.upgradeNotes(ctx)
	if err != nil {
		return err
	}
	data, err := json.Marshal(append(held, notes...))
	if err != nil {
		return err
	}
	return setMeta(ctx, o.q, metaUpgradeNotes, string(data))
}

func (o ops) assignRecordIDs(ctx context.Context) error {
	for _, q := range []struct{ table, key, column string }{
		{"oauth_clients", "provider", "record_id"},
		{"accounts", "id", "record_id"},
		{"accounts", "id", "connection_id"},
	} {
		rows, err := o.q.QueryContext(ctx, fmt.Sprintf(`SELECT %s FROM %s WHERE %s = ''`, q.key, q.table, q.column))
		if err != nil {
			return err
		}
		var keys []any
		for rows.Next() {
			var k any
			if err := rows.Scan(&k); err != nil {
				_ = rows.Close()
				return err
			}
			keys = append(keys, k)
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, k := range keys {
			if _, err := o.q.ExecContext(ctx, fmt.Sprintf(`UPDATE %s SET %s = ? WHERE %s = ?`, q.table, q.column, q.key), newUUID(), k); err != nil {
				return err
			}
		}
	}
	return nil
}

// seedOpLog writes one op per client, account and default, so the log alone holds the vault's state.
func (o ops) seedOpLog(ctx context.Context) error {
	var held int
	if err := o.q.QueryRowContext(ctx, `SELECT count(*) FROM sync_ops`).Scan(&held); err != nil || held > 0 {
		return err
	}
	clients, err := o.ListOAuthClients(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		if err := o.noteClient(c.Provider, ""); err != nil {
			return err
		}
	}
	accounts, err := o.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	for _, a := range accounts {
		entry, err := o.noteAccount(a.ID)
		if err != nil {
			return err
		}
		entry.connection = true
	}
	defaults, err := readDefaults(ctx, o.q)
	if err != nil {
		return err
	}
	for _, provider := range slices.Sorted(maps.Keys(defaults)) {
		if err := o.noteDefault(provider); err != nil {
			return err
		}
	}
	_, err = o.flushJournal(ctx)
	return err
}

const metaUpgradeNotes = "sync_upgrade_notes"

// normaliseLegacyRows makes every row one an op can carry. Token types become a known one and long display
// names are cut; a client, subject, scope or token too large to sync is dropped, the account needs a
// reconnect, and a note says why, so the upgrade never leaves a vault that will not open.
func (o ops) normaliseLegacyRows(ctx context.Context) error {
	var notes []string
	clients, err := o.ListOAuthClients(ctx)
	if err != nil {
		return err
	}
	for _, c := range clients {
		if clientFits(c) {
			continue
		}
		if err := o.parkLegacy(ctx, c.RecordID, parkedLegacy{Client: &c}); err != nil {
			return err
		}
		if _, err := o.q.ExecContext(ctx, `DELETE FROM oauth_clients WHERE provider = ?`, c.Provider); err != nil {
			return err
		}
		notes = append(notes, fmt.Sprintf("the %s OAuth client was too large to keep; run `addition client add %s` again", c.Provider, c.Provider))
	}
	accounts, err := o.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	for _, a := range accounts {
		cred, err := o.GetCredential(ctx, a.ID)
		held := err == nil
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if held && canonicalTokenType(cred.TokenType) != cred.TokenType {
			cred.TokenType = canonicalTokenType(cred.TokenType)
			if _, err := o.q.ExecContext(ctx, `UPDATE credentials SET token_type = ? WHERE account_id = ?`, cred.TokenType, a.ID); err != nil {
				return err
			}
		}
		if len(a.Identity) > maxOpText {
			a.Identity = a.Identity[:maxOpText]
			if err := o.updateLegacyAccount(ctx, a); err != nil {
				return err
			}
		}
		if held && echoes(ConnectionFields{Identity: a.Identity, Subject: a.Subject, Scopes: a.Scopes}, cred.AccessToken, cred.RefreshToken) {
			if err := o.parkLegacy(ctx, a.RecordID, parkedLegacy{Account: &a, Credential: &cred}); err != nil {
				return err
			}
			a.Identity, a.Subject, a.Scopes, a.Status = "", "", []string{}, AccountNeedsReauth
			if err := o.updateLegacyAccount(ctx, a); err != nil {
				return err
			}
			notes = append(notes, fmt.Sprintf("%s:%s had names that repeat its token; they were kept aside and it needs a reconnect: run `addition connect %s --as %s`",
				a.Provider, a.Alias, a.Provider, a.Alias))
			continue
		}
		if connectionFits(a, cred, held) {
			continue
		}
		legacy := parkedLegacy{Account: &a}
		if held {
			legacy.Credential = &cred
		}
		if err := o.parkLegacy(ctx, a.RecordID, legacy); err != nil {
			return err
		}
		a.Subject, a.Scopes, a.Status = "", []string{}, AccountNeedsReauth
		if held && !connectionFits(a, cred, true) {
			if _, err := o.q.ExecContext(ctx, `DELETE FROM credentials WHERE account_id = ?`, a.ID); err != nil {
				return err
			}
		}
		if err := o.updateLegacyAccount(ctx, a); err != nil {
			return err
		}
		notes = append(notes, fmt.Sprintf("%s:%s held more than one sync op can carry; it was kept aside and needs a reconnect: run `addition connect %s --as %s`",
			a.Provider, a.Alias, a.Provider, a.Alias))
	}
	return o.addUpgradeNotes(ctx, notes)
}

// clientFits reports whether the client's op, as the seed will write it, passes validation once encoded.
func clientFits(c OAuthClient) bool {
	data, err := json.Marshal(ClientFields{Root: c.Provider, ClientID: c.ClientID, ClientSecret: c.ClientSecret})
	if err != nil {
		return false
	}
	_, err = canonicalOp(Op{Author: newUUID(), Seq: 1, Body: OpBody{Version: OpVersion, Origin: newUUID(), Record: newUUID(), Kind: OpClient, Fields: data}})
	return err == nil
}

// connectionFits reports whether the account's connection op, as the seed will write it, passes validation.
func connectionFits(a Account, cred Credential, held bool) bool {
	conn := ConnectionFields{Provider: a.Provider, Alias: a.Alias, ConnectionID: newUUID(), Identity: a.Identity, Subject: a.Subject,
		Scopes: nonNil(a.Scopes), Status: a.Status}
	if held {
		conn.Credential = syncedCredential(cred, newUUID())
	}
	data, err := json.Marshal(conn)
	if err != nil {
		return false
	}
	_, err = canonicalOp(Op{Author: newUUID(), Seq: 1, Body: OpBody{Version: OpVersion, Origin: newUUID(), Record: newUUID(), Kind: OpConnection, Fields: data}})
	return err == nil
}

func (o ops) updateLegacyAccount(ctx context.Context, a Account) error {
	scopes, err := json.Marshal(nonNil(a.Scopes))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `UPDATE accounts SET identity = ?, subject = ?, scopes = ?, status = ? WHERE id = ?`,
		a.Identity, a.Subject, string(scopes), a.Status, a.ID)
	return err
}

// parkedLegacy is a legacy row as it was before the upgrade changed it, kept sealed so nothing is lost.
type parkedLegacy struct {
	Account    *Account     `json:"account,omitempty"`
	Credential *Credential  `json:"credential,omitempty"`
	Client     *OAuthClient `json:"client,omitempty"`
}

func (o ops) parkLegacy(ctx context.Context, record string, legacy parkedLegacy) error {
	data, err := json.Marshal(legacy)
	if err != nil {
		return err
	}
	sealed, err := o.seal(slot{"upgrade_parked", record, "body_encrypted"}, string(data))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO upgrade_parked (record_id, body_encrypted) VALUES (?, ?)
		ON CONFLICT (record_id) DO UPDATE SET body_encrypted = excluded.body_encrypted`, record, sealed)
	return err
}

// UpgradeNotes says what the upgrade to sync had to drop and what to do about it.
func (s *Store) UpgradeNotes(ctx context.Context) ([]string, error) { return s.upgradeNotes(ctx) }

func (o ops) upgradeNotes(ctx context.Context) ([]string, error) {
	raw, err := getMeta(ctx, o.q, metaUpgradeNotes)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var notes []string
	if err := json.Unmarshal([]byte(raw), &notes); err != nil {
		return nil, fmt.Errorf("%w: the upgrade notes are malformed", ErrCorrupt)
	}
	return notes, nil
}
