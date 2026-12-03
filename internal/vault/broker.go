package vault

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io/fs"
	"strconv"
	"strings"
	"time"
)

// BrokerKind is which of the broker's sealed tables a value lives in.
type BrokerKind string

const (
	BrokerState  BrokerKind = "broker_state"
	BrokerClient BrokerKind = "broker_clients"
	BrokerInvite BrokerKind = "broker_invites"
)

// ErrRemoteLogin refuses to store an account, credential or sync state on a machine that uses a broker.
var ErrRemoteLogin = errors.New("this machine uses a broker and holds no accounts of its own; run `addition remote logout` first")

const (
	metaRemoteLogin = "remote_login"
	replayFloorKey  = "replay_floor"
)

func (k BrokerKind) valid() bool { return k == BrokerState || k == BrokerClient || k == BrokerInvite }

func brokerSlot(kind BrokerKind, key string) slot { return slot{string(kind), key, "body_encrypted"} }

// BrokerValue reads a sealed value; found is false when there is none.
func (o ops) BrokerValue(ctx context.Context, kind BrokerKind, key string) (value string, found bool, err error) {
	sealed, found, err := o.SealedBrokerValue(ctx, kind, key)
	if err != nil || !found {
		return "", false, err
	}
	value, err = o.OpenBrokerValue(kind, key, sealed)
	return value, err == nil, err
}

// SealedBrokerValue reads a value as stored, which differs after every write of it.
func (o ops) SealedBrokerValue(ctx context.Context, kind BrokerKind, key string) (sealed string, found bool, err error) {
	if !kind.valid() {
		return "", false, fmt.Errorf("unknown broker table %q", kind)
	}
	err = o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM `+string(kind)+` WHERE key = ?`, key).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	return sealed, err == nil, err
}

// OpenBrokerValue opens what SealedBrokerValue read.
func (o ops) OpenBrokerValue(kind BrokerKind, key, sealed string) (string, error) {
	return o.open(brokerSlot(kind, key), sealed)
}

func (o ops) SetBrokerValue(ctx context.Context, kind BrokerKind, key, value string) error {
	if !kind.valid() {
		return fmt.Errorf("unknown broker table %q", kind)
	}
	sealed, err := o.seal(brokerSlot(kind, key), value)
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO `+string(kind)+` (key, body_encrypted) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET body_encrypted = excluded.body_encrypted`, key, sealed)
	return err
}

func (o ops) DeleteBrokerValue(ctx context.Context, kind BrokerKind, key string) error {
	if !kind.valid() {
		return fmt.Errorf("unknown broker table %q", kind)
	}
	_, err := o.q.ExecContext(ctx, `DELETE FROM `+string(kind)+` WHERE key = ?`, key)
	return err
}

// BrokerKeys lists the keys of kind, sorted.
func (o ops) BrokerKeys(ctx context.Context, kind BrokerKind) ([]string, error) {
	if !kind.valid() {
		return nil, fmt.Errorf("unknown broker table %q", kind)
	}
	rows, err := o.q.QueryContext(ctx, `SELECT key FROM `+string(kind)+` ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var keys []string
	for rows.Next() {
		var k string
		if err := rows.Scan(&k); err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, rows.Err()
}

func (o ops) replayFloor(ctx context.Context) (int64, error) {
	value, found, err := o.BrokerValue(ctx, BrokerState, replayFloorKey)
	if err != nil || !found {
		return 0, err
	}
	return strconv.ParseInt(value, 10, 64)
}

// NonceFresh reports a request dated after every pruned nonce, whose nonce the client has not used.
func (o ops) NonceFresh(ctx context.Context, client, nonce string, date time.Time) (bool, error) {
	floor, err := o.replayFloor(ctx)
	if err != nil || date.UnixMilli() <= floor {
		return false, err
	}
	var n int
	err = o.q.QueryRowContext(ctx, `SELECT count(*) FROM broker_nonces WHERE client = ? AND nonce = ?`, client, nonce).Scan(&n)
	return err == nil && n == 0, err
}

// SpendNonce records a fresh request's nonce and forgets those dated before keep, raising the floor to the
// newest it forgets, so a clock set back never reopens one. It reports false for a request that is not fresh.
func (t *Tx) SpendNonce(ctx context.Context, client, nonce string, date, keep time.Time) (bool, error) {
	var newest sql.NullInt64
	if err := t.q.QueryRowContext(ctx, `SELECT max(date_ms) FROM broker_nonces WHERE date_ms < ?`, keep.UnixMilli()).Scan(&newest); err != nil {
		return false, err
	}
	if newest.Valid {
		floor, err := t.replayFloor(ctx)
		if err != nil {
			return false, err
		}
		if err := t.SetBrokerValue(ctx, BrokerState, replayFloorKey, strconv.FormatInt(max(floor, newest.Int64), 10)); err != nil {
			return false, err
		}
		if _, err := t.q.ExecContext(ctx, `DELETE FROM broker_nonces WHERE date_ms < ?`, keep.UnixMilli()); err != nil {
			return false, err
		}
	}
	fresh, err := t.NonceFresh(ctx, client, nonce, date)
	if err != nil || !fresh {
		return false, err
	}
	_, err = t.q.ExecContext(ctx, `INSERT INTO broker_nonces (client, nonce, date_ms) VALUES (?, ?, ?)`, client, nonce, date.UnixMilli())
	return err == nil, err
}

// SetRemoteLogin marks or unmarks the vault as a thin client's; the mark is readable without the master key.
func (t *Tx) SetRemoteLogin(ctx context.Context, on bool) error {
	if on {
		return setMeta(ctx, t.q, metaRemoteLogin, "1")
	}
	_, err := t.q.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaRemoteLogin)
	return err
}

// thinClientRefusal is what migration 009's triggers raise.
const thinClientRefusal = "thin-client-vault"

// thinClientGuard names a write those triggers refused as ErrRemoteLogin.
type thinClientGuard struct{ querier }

func (g thinClientGuard) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	res, err := g.querier.ExecContext(ctx, query, args...)
	if err != nil && strings.Contains(err.Error(), thinClientRefusal) {
		return res, ErrRemoteLogin
	}
	return res, err
}

// historyTables keep what a vault once held or did, tokens included, after the accounts are gone.
var historyTables = []string{"sync_ops", "sync_conflicts", "credential_history", "client_history",
	"home_refresh_tokens", "upgrade_parked", "call_log"}

// HasHistory reports a vault that has held an account or recorded a call.
func (o ops) HasHistory(ctx context.Context) (bool, error) {
	for _, table := range historyTables {
		var used bool
		if err := o.q.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM `+table+`)`).Scan(&used); err != nil || used {
			return used, err
		}
	}
	return false, nil
}

// LocalState is what a data dir holds of its own, read without the master key.
type LocalState struct {
	Initialized  bool
	Accounts     int
	Clients      int
	Synced       bool
	RemoteMarked bool
	// RemoteLogin is the stored broker login as sealed, which tells it from any later one.
	RemoteLogin string
	// Broker says `addition serve` has listened on it; the keys of a start that failed do not count.
	Broker bool
	// History says it once held an account or recorded a call.
	History bool
}

// Empty reports a data dir with no account, OAuth client, sync group or broker, which may become a thin client's.
func (s LocalState) Empty() bool { return s.Accounts == 0 && s.Clients == 0 && !s.Synced && !s.Broker }

// Inspect reads the data dir's LocalState without unlocking, migrating or creating anything; a data dir that
// does not exist, or cannot be located, holds nothing.
func Inspect(ctx context.Context, env Env) (LocalState, error) {
	env = env.withDefaults()
	var state LocalState
	if _, err := ResolveHome(env); err != nil {
		return state, nil
	}
	home, err := openHome(env, false)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrNotInitialized) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	defer home.Close()
	if err := checkDBFiles(home); errors.Is(err, fs.ErrNotExist) {
		return state, nil
	} else if err != nil {
		return state, err
	}
	db, err := sql.Open("sqlite", readOnlyDSN(home.path))
	if err != nil {
		return state, err
	}
	defer db.Close()
	// One read transaction, so no part of the answer comes from a later state than another.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return state, err
	}
	defer func() { _ = tx.Rollback() }()
	return inspect(ctx, tx)
}

// afterRemoteMarkRead lets tests commit a change between the reads of an inspection.
var afterRemoteMarkRead = func() {}

func inspect(ctx context.Context, db querier) (LocalState, error) {
	var state LocalState
	count := func(table, query string, args ...any) (int, error) {
		var exists, n int
		err := db.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, table).Scan(&exists)
		if err != nil || exists == 0 {
			return 0, err
		}
		err = db.QueryRowContext(ctx, query, args...).Scan(&n)
		return n, err
	}
	vaultID, err := count("meta", `SELECT count(*) FROM meta WHERE key = ?`, metaVaultID)
	if err != nil {
		return state, err
	}
	marked, err := count("meta", `SELECT count(*) FROM meta WHERE key = ?`, metaRemoteLogin)
	if err != nil {
		return state, err
	}
	if state.Accounts, err = count("accounts", `SELECT count(*) FROM accounts`); err != nil {
		return state, err
	}
	if state.Clients, err = count("oauth_clients", `SELECT count(*) FROM oauth_clients`); err != nil {
		return state, err
	}
	synced, err := count("sync_state", `SELECT count(*) FROM sync_state WHERE key = 'config'`)
	if err != nil {
		return state, err
	}
	broker, err := count("broker_state", `SELECT count(*) FROM broker_state WHERE key = 'public_url'`)
	if err != nil {
		return state, err
	}
	state.Initialized, state.RemoteMarked, state.Synced, state.Broker = vaultID > 0, marked > 0, synced > 0, broker > 0
	afterRemoteMarkRead()
	if state.RemoteMarked {
		err := db.QueryRowContext(ctx, `SELECT coalesce((SELECT body_encrypted FROM broker_state WHERE key = 'remote'), '')`).
			Scan(&state.RemoteLogin)
		if err != nil {
			return state, err
		}
	}
	for _, table := range historyTables {
		rows, err := count(table, `SELECT EXISTS (SELECT 1 FROM `+table+`)`)
		if err != nil {
			return state, err
		}
		state.History = state.History || rows > 0
	}
	return state, nil
}
