package vault

import (
	"context"
	"database/sql"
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
	if err := o.ensureDevice(ctx); err != nil {
		return err
	}
	return o.seedOpLog(ctx)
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
		entry.connection, entry.newHistory = true, true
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
	return o.flushJournal(ctx)
}
