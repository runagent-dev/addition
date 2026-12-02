package vault

import (
	"context"
	"database/sql"
	"errors"
	"strings"
)

// Snapshot is the vault data a report needs, read in one transaction so it never mixes two states.
type Snapshot struct {
	KeySource   KeySource
	Clients     []OAuthClient
	Accounts    []Account
	Credentials map[int64]Credential
	// Defaults maps a provider to its default alias.
	Defaults map[string]string
}

// afterSnapshotClients lets tests commit a change between the reads of a Snapshot.
var afterSnapshotClients = func() {}

// Snapshot reads the key source, OAuth clients, accounts and credentials in one deferred read
// transaction: a writer that commits meanwhile is either wholly in the snapshot or wholly out of it.
func (s *Store) Snapshot(ctx context.Context) (Snapshot, error) {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return Snapshot{}, err
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	reader := s.ops
	reader.q = conn

	snap := Snapshot{Credentials: map[int64]Credential{}, Defaults: map[string]string{}}
	if snap.Clients, err = reader.ListOAuthClients(ctx); err != nil {
		return Snapshot{}, err
	}
	afterSnapshotClients()
	if snap.Accounts, err = reader.ListAccounts(ctx, ""); err != nil {
		return Snapshot{}, err
	}
	for _, acct := range snap.Accounts {
		cred, err := reader.GetCredential(ctx, acct.ID)
		if errors.Is(err, ErrNotFound) {
			continue
		}
		if err != nil {
			return Snapshot{}, err
		}
		snap.Credentials[acct.ID] = cred
	}
	if snap.Defaults, err = readDefaults(ctx, conn); err != nil {
		return Snapshot{}, err
	}
	source, err := getMeta(ctx, conn, metaKeySource)
	if err != nil {
		return Snapshot{}, err
	}
	snap.KeySource = KeySource(source)
	return snap, nil
}

func readDefaults(ctx context.Context, q querier) (map[string]string, error) {
	rows, err := q.QueryContext(ctx, `SELECT key, value FROM meta WHERE key LIKE ?`, defaultAccountKey("")+"%")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var key, alias string
		if err := rows.Scan(&key, &alias); err != nil {
			return nil, err
		}
		out[strings.TrimPrefix(key, defaultAccountKey(""))] = alias
	}
	return out, rows.Err()
}

// AccountWithCredential reads an account and its credential in one read transaction, so the credential is the
// one of the connection the account row names; found is false when it has no credential.
func (s *Store) AccountWithCredential(ctx context.Context, provider, alias string) (acct Account, cred Credential, found bool, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return Account{}, Credential{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	reader := s.ops
	reader.q = tx
	if acct, err = reader.GetAccount(ctx, provider, alias); err != nil {
		return Account{}, Credential{}, false, err
	}
	cred, err = reader.GetCredential(ctx, acct.ID)
	if errors.Is(err, ErrNotFound) {
		return acct, Credential{}, false, nil
	}
	return acct, cred, err == nil, err
}
