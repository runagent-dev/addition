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
	return s.RecordWithCredential(ctx, provider, alias, "")
}

// RecordWithCredential is AccountWithCredential only while the alias still names record: otherwise it is
// ErrAccountReplaced, and neither the other account nor its credential is read.
func (s *Store) RecordWithCredential(ctx context.Context, provider, alias, record string) (acct Account, cred Credential, found bool, err error) {
	err = s.readTx(ctx, func(reader ops) error {
		if acct, err = reader.AccountOfRecord(ctx, provider, alias, record); err != nil {
			return err
		}
		cred, found, err = reader.credentialIfAny(ctx, acct.ID)
		return err
	})
	if err != nil {
		return Account{}, Credential{}, false, err
	}
	return acct, cred, found, nil
}

// AccountState is an account and its credential as one read saw them; Connected is false when it has none.
type AccountState struct {
	Account    Account
	Credential Credential
	Connected  bool
}

// RecordStates reads those records' accounts and credentials in one read transaction, by record id; a record
// that is gone is absent, and no other account is read.
func (s *Store) RecordStates(ctx context.Context, records []string) (map[string]AccountState, error) {
	states := map[string]AccountState{}
	err := s.readTx(ctx, func(reader ops) error {
		accts, err := reader.AccountsByRecord(ctx, records)
		if err != nil {
			return err
		}
		for _, acct := range accts {
			cred, found, err := reader.credentialIfAny(ctx, acct.ID)
			if err != nil {
				return err
			}
			states[acct.RecordID] = AccountState{Account: acct, Credential: cred, Connected: found}
		}
		return nil
	})
	return states, err
}

func (s *Store) readTx(ctx context.Context, read func(reader ops) error) error {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	reader := s.ops
	reader.q = tx
	return read(reader)
}

func (o ops) credentialIfAny(ctx context.Context, accountID int64) (Credential, bool, error) {
	cred, err := o.GetCredential(ctx, accountID)
	if errors.Is(err, ErrNotFound) {
		return Credential{}, false, nil
	}
	return cred, err == nil, err
}
