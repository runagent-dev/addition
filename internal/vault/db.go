package vault

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"modernc.org/sqlite"
	sqlite3 "modernc.org/sqlite/lib"

	"github.com/runagent-dev/addition/internal/crypto"
)

const dbFile = "addition.db"

// busyTimeout is how long a connection waits for another process's write lock.
var busyTimeout = 10 * time.Second

// dsn is a file: URI for the existing database; mode=rw stops SQLite creating it with its own permissions.
// Every transaction is BEGIN IMMEDIATE, so a writer takes the lock before it reads.
// readOnlyDSN opens the database so that no statement can change it and reads never take the writer lock.
func readOnlyDSN(home string) string {
	u, _ := url.Parse(dsn(home))
	q := u.Query()
	q.Set("_txlock", "deferred")
	q.Set("_pragma", "query_only(1)")
	u.RawQuery = q.Encode()
	return u.String()
}

func dsn(home string) string {
	path := filepath.ToSlash(filepath.Join(home, dbFile))
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	params := url.Values{
		"mode":          {"rw"},
		"_busy_timeout": {strconv.FormatInt(busyTimeout.Milliseconds(), 10)},
		"_journal_mode": {"WAL"},
		"_foreign_keys": {"1"},
		"_synchronous":  {"NORMAL"},
		"_txlock":       {"immediate"},
	}
	return (&url.URL{Scheme: "file", Path: path, RawQuery: params.Encode()}).String()
}

//go:embed migrations/*.sql
var migrationFiles embed.FS

type migration struct {
	version int
	sql     string
}

var migrations = mustLoadMigrations()

// SchemaVersion is the newest schema this binary understands.
var SchemaVersion = migrations[len(migrations)-1].version

func mustLoadMigrations() []migration {
	entries, err := migrationFiles.ReadDir("migrations")
	if err != nil {
		panic(err)
	}
	var out []migration
	for _, e := range entries {
		prefix, _, ok := strings.Cut(e.Name(), "_")
		version, err := strconv.Atoi(prefix)
		if !ok || err != nil {
			panic("migration name must be NNN_name.sql: " + e.Name())
		}
		body, err := migrationFiles.ReadFile("migrations/" + e.Name())
		if err != nil {
			panic(err)
		}
		out = append(out, migration{version: version, sql: string(body)})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].version < out[j].version })
	for i, m := range out {
		if m.version != i+1 {
			panic(fmt.Sprintf("migrations must be numbered 1..n without gaps; found %d at position %d", m.version, i+1))
		}
	}
	return out
}

func openDB(ctx context.Context, home *homeDir, env Env) (*sql.DB, error) {
	db, err := sql.Open("sqlite", dsn(home.path))
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, db, func(rec initRecords) (crypto.Key, error) { return unlock(env, home, rec) }, env.Now); err != nil {
		_ = db.Close()
		return nil, err
	}
	return db, nil
}

// beforeWriterLock lets tests act just before a process waits for the SQLite writer lock.
var beforeWriterLock = func() {}

// beginWriterTx takes the SQLite writer lock (BEGIN IMMEDIATE) that every write and key publication holds.
// The wait ignores caller cancellation: database/sql would otherwise roll back and release the lock mid-work.
func beginWriterTx(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	beforeWriterLock()
	tx, err := db.BeginTx(context.WithoutCancel(ctx), nil)
	return tx, writerLockError(err)
}

// beginInterruptibleWriterTx is beginWriterTx for callers that would rather give up than wait: cancelling
// ctx stops the wait, and a lock granted after that is released at once. A lock already held is never released.
func beginInterruptibleWriterTx(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	beforeWriterLock()
	type acquisition struct {
		tx  *sql.Tx
		err error
	}
	acquired := make(chan acquisition, 1)
	go func() {
		tx, err := beginRetryingBusy(context.WithoutCancel(ctx), db)
		acquired <- acquisition{tx, err}
	}()
	select {
	case got := <-acquired:
		return got.tx, writerLockError(got.err)
	case <-ctx.Done():
		go func() {
			if got := <-acquired; got.tx != nil {
				_ = got.tx.Rollback()
			}
		}()
		return nil, ctx.Err()
	}
}

// beginRetryingBusy begins a writer transaction, retrying the SQLITE_BUSY that SQLite returns at once, without
// its busy handler, while another connection is still switching a new database to WAL; it gives up after busyTimeout.
func beginRetryingBusy(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	deadline := time.Now().Add(busyTimeout)
	for wait := time.Millisecond; ; wait = min(2*wait, 50*time.Millisecond) {
		tx, err := db.BeginTx(ctx, nil)
		if err == nil || !errors.Is(writerLockError(err), ErrBusy) || time.Now().Add(wait).After(deadline) {
			return tx, err
		}
		time.Sleep(wait)
	}
}

// writerLockError names a busy database with addition's own error, so the driver's text never reaches the user.
func writerLockError(err error) error {
	var driverErr *sqlite.Error
	if errors.As(err, &driverErr) && driverErr.Code()&0xff == sqlite3.SQLITE_BUSY {
		return ErrBusy
	}
	return err
}

// withWriterLock runs fn while holding the writer lock, and commits nothing. Cancelling ctx stops the wait for the lock, not fn.
func withWriterLock(ctx context.Context, db *sql.DB, fn func() error) error {
	tx, err := beginInterruptibleWriterTx(ctx, db)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	return fn()
}

// callLogMigration creates the call log, whose genesis head needs the master key.
const callLogMigration = 5

// syncMigration adds stable ids and the op log, which it seeds from the existing data with the master key.
const syncMigration = 6

// migrate applies pending migrations forward-only, inside one immediate transaction. The call log's genesis
// head is sealed in the same transaction, with the key unlockKey resolves for an initialised vault; a vault
// whose key cannot be had is not migrated. Cancelling ctx stops the wait for the lock; a migration that holds it runs to its commit.
func migrate(ctx context.Context, db *sql.DB, unlockKey func(initRecords) (crypto.Key, error), now func() time.Time) error {
	tx, err := beginInterruptibleWriterTx(ctx, db)
	if err != nil {
		return fmt.Errorf("open vault database: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	ctx = context.WithoutCancel(ctx) // a started migration commits whole; it is forward-only and idempotent

	if _, err := tx.ExecContext(ctx, `CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)`); err != nil {
		return fmt.Errorf("bootstrap meta: %w", err)
	}
	current, err := schemaVersion(ctx, tx)
	if err != nil {
		return err
	}
	if current > SchemaVersion {
		return fmt.Errorf("%w: database is at version %d, this version supports up to %d; upgrade Addition", ErrSchemaTooNew, current, SchemaVersion)
	}
	if current == SchemaVersion {
		return nil
	}
	unlockKey = unlockOnce(unlockKey)
	for _, m := range migrations[current:] {
		if _, err := tx.ExecContext(ctx, m.sql); err != nil {
			return fmt.Errorf("apply migration %03d: %w", m.version, err)
		}
		var err error
		switch m.version {
		case callLogMigration:
			err = sealMigratedGenesis(ctx, tx, unlockKey)
		case syncMigration:
			// The seeding reads credentials as this binary stores them, so schema 7's column exists before it.
			if err = addColumnIfMissing(ctx, tx, "credentials", "refresh_home", refreshHomeColumn); err == nil {
				err = migrateForSync(ctx, tx, unlockKey, now)
			}
		case summaryMigration:
			err = addColumnIfMissing(ctx, tx, "call_log", "summary", "TEXT NOT NULL DEFAULT '' CHECK (typeof(summary) = 'text')")
		case grantMigration:
			err = addColumnIfMissing(ctx, tx, "pending_auth", "broker_grant", "TEXT NOT NULL DEFAULT ''")
			if err == nil {
				err = addColumnIfMissing(ctx, tx, "pending_auth", "broker_binding", "TEXT NOT NULL DEFAULT ''")
			}
		case mailboxMigration:
			err = addColumnIfMissing(ctx, tx, "credentials", "refresh_home", refreshHomeColumn)
			if err == nil {
				err = addColumnIfMissing(ctx, tx, "pending_auth", "purpose", "TEXT NOT NULL DEFAULT ''")
			}
		}
		if err != nil {
			return err
		}
	}
	if err := setMeta(ctx, tx, metaSchemaVersion, strconv.Itoa(SchemaVersion)); err != nil {
		return err
	}
	return tx.Commit()
}

const mailboxMigration = 7

// grantMigration ties a pending authorization to the broker grant that started it.
const grantMigration = 10

// summaryMigration adds each call-log row's sealed summary and the secrets version.
const summaryMigration = 8

const refreshHomeColumn = "TEXT NOT NULL DEFAULT ''"

// addColumnIfMissing adds a column once, so rerunning a migration over an upgraded table changes nothing.
func addColumnIfMissing(ctx context.Context, tx *sql.Tx, table, column, definition string) error {
	var n int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n); err != nil || n > 0 {
		return err
	}
	_, err := tx.ExecContext(ctx, `ALTER TABLE `+table+` ADD COLUMN `+column+` `+definition)
	return err
}

// unlockOnce resolves the master key at most once for all the migrations that need it.
func unlockOnce(unlockKey func(initRecords) (crypto.Key, error)) func(initRecords) (crypto.Key, error) {
	var key crypto.Key
	var err error
	done := false
	return func(rec initRecords) (crypto.Key, error) {
		if !done {
			key, err = unlockKey(rec)
			done = true
		}
		return key, err
	}
}

// sealMigratedGenesis starts an initialised vault's new call log: its genesis head and retention record.
// A head already present is left for verify to judge. An empty vault has no key yet; init seals them.
func sealMigratedGenesis(ctx context.Context, tx *sql.Tx, unlockKey func(initRecords) (crypto.Key, error)) error {
	if _, err := getMeta(ctx, tx, metaCallLogHead); err == nil || !errors.Is(err, ErrNotFound) {
		return err
	}
	if _, err := getMeta(ctx, tx, metaVaultID); errors.Is(err, ErrNotFound) {
		return nil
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
	return ops{q: tx, key: key, vaultID: rec.vaultID}.sealGenesis(ctx)
}

func schemaVersion(ctx context.Context, q querier) (int, error) {
	raw, err := getMeta(ctx, q, metaSchemaVersion)
	if errors.Is(err, ErrNotFound) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 {
		return 0, fmt.Errorf("%w: schema_version is not a valid version", ErrCorrupt)
	}
	return v, nil
}

const (
	metaSchemaVersion = "schema_version"
	metaVaultID       = "vault_id"
	metaKeySource     = "key_source"
	metaKeyCanary     = "key_canary"
)

func getMeta(ctx context.Context, q querier, key string) (string, error) {
	var v string
	err := q.QueryRowContext(ctx, `SELECT value FROM meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	return v, err
}

func setMeta(ctx context.Context, q querier, key, value string) error {
	_, err := q.ExecContext(ctx, `INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value`, key, value)
	return err
}

// querier is satisfied by both *sql.DB and *sql.Tx.
type querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}
