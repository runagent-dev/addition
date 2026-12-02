package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sort"
)

// ErrInvalidOp refuses an op from another device that this binary cannot store; it never echoes the op.
var ErrInvalidOp = errors.New("invalid op")

// RebuildFromLog recreates the clients, accounts, credentials, defaults and conflicts from the op log.
// What only this device holds (refreshable access tokens, refresh tokens that stay home) is kept for
// each connection that is still current.
func (s *Store) RebuildFromLog(ctx context.Context) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.rebuild(ctx) })
}

// MergeOps adds other devices' ops to the log, skipping any it already has, and rebuilds the state.
func (s *Store) MergeOps(ctx context.Context, incoming []Op) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		for _, op := range incoming {
			if err := checkOp(op); err != nil {
				return err
			}
			var held int
			if err := tx.q.QueryRowContext(ctx, `SELECT count(*) FROM sync_ops WHERE author = ? AND seq = ?`, op.Author, op.Seq).Scan(&held); err != nil {
				return err
			}
			if held > 0 {
				continue
			}
			if err := tx.insertOp(ctx, op); err != nil {
				return err
			}
			if err := tx.observeHLC(ctx, op.Body.HLC); err != nil {
				return err
			}
			if op.Body.Kind == OpConnection {
				if err := tx.recordHistory(ctx, op); err != nil {
					return err
				}
			}
		}
		return tx.rebuild(ctx)
	})
}

func checkOp(op Op) error {
	known := map[OpKind]bool{OpClient: true, OpConnection: true, OpStatus: true, OpTombstone: true, OpDefault: true}
	if op.Author == "" || op.Seq < 1 || op.Body.Version != OpVersion || op.Body.Origin == "" || op.Body.Record == "" || !known[op.Body.Kind] {
		return fmt.Errorf("%w: it lacks an author, seq, origin or record, or has an unknown version or kind", ErrInvalidOp)
	}
	return nil
}

func (o ops) rebuild(ctx context.Context) error {
	all, err := o.loadOps(ctx)
	if err != nil {
		return err
	}
	return o.materialize(ctx, Derive(all))
}

// materialize makes the tables hold st, writing only rows that differ.
func (o ops) materialize(ctx context.Context, st State) error {
	home, err := o.deviceID(ctx)
	if err != nil {
		return err
	}
	if err := o.materializeClients(ctx, st.Clients); err != nil {
		return err
	}
	if err := o.materializeAccounts(ctx, st.Accounts, home); err != nil {
		return err
	}
	if err := o.materializeDefaults(ctx, st.Defaults); err != nil {
		return err
	}
	return o.materializeConflicts(ctx, st.Conflicts)
}

func (o ops) materializeClients(ctx context.Context, want map[string]ClientRecord) error {
	current, err := o.ListOAuthClients(ctx)
	if err != nil {
		return err
	}
	have := map[string]OAuthClient{}
	for _, c := range current {
		if _, keep := want[c.Provider]; !keep {
			if _, err := o.q.ExecContext(ctx, `DELETE FROM oauth_clients WHERE provider = ?`, c.Provider); err != nil {
				return err
			}
		}
		have[c.Provider] = c
	}
	for _, root := range slices.Sorted(maps.Keys(want)) {
		w := want[root]
		if c, ok := have[root]; ok && c.RecordID == w.RecordID && c.ClientID == w.ClientID && c.ClientSecret == w.ClientSecret {
			continue
		}
		secret, err := o.seal(clientSecretSlot(root), w.ClientSecret)
		if err != nil {
			return err
		}
		now := o.timestamp()
		if _, err := o.q.ExecContext(ctx, `
			INSERT INTO oauth_clients (provider, client_id, client_secret_encrypted, created_at, updated_at, record_id)
			VALUES (?, ?, ?, ?, ?, ?)
			ON CONFLICT (provider) DO UPDATE SET client_id = excluded.client_id, client_secret_encrypted = excluded.client_secret_encrypted,
				updated_at = excluded.updated_at, record_id = excluded.record_id`,
			root, w.ClientID, secret, now, now, w.RecordID); err != nil {
			return err
		}
	}
	return nil
}

func (o ops) materializeAccounts(ctx context.Context, want map[string]AccountRecord, home string) error {
	current, err := o.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	have := map[string]Account{}
	for _, a := range current {
		if _, keep := want[a.RecordID]; !keep {
			if _, err := o.q.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, a.ID); err != nil {
				return err
			}
			continue
		}
		have[a.RecordID] = a
	}
	for _, record := range slices.Sorted(maps.Keys(want)) {
		w := want[record]
		scopes, err := json.Marshal(nonNil(w.Scopes))
		if err != nil {
			return err
		}
		a, exists := have[record]
		sameConnection := exists && a.ConnectionID == w.ConnectionID
		switch {
		case !exists:
			now := o.timestamp()
			res, err := o.q.ExecContext(ctx, `
				INSERT INTO accounts (provider, alias, identity, subject, scopes, status, created_at, updated_at, record_id, connection_id)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
				w.Provider, w.Alias, w.Identity, w.Subject, string(scopes), w.Status, now, now, record, w.ConnectionID)
			if err != nil {
				return err
			}
			if a.ID, err = res.LastInsertId(); err != nil {
				return err
			}
		case a.Provider != w.Provider || a.Alias != w.Alias || a.Identity != w.Identity || a.Subject != w.Subject ||
			!slices.Equal(nonNil(a.Scopes), nonNil(w.Scopes)) || a.Status != w.Status || a.ConnectionID != w.ConnectionID:
			if _, err := o.q.ExecContext(ctx, `
				UPDATE accounts SET provider = ?, alias = ?, identity = ?, subject = ?, scopes = ?, status = ?, connection_id = ?, updated_at = ?
				WHERE id = ?`,
				w.Provider, w.Alias, w.Identity, w.Subject, string(scopes), w.Status, w.ConnectionID, o.timestamp(), a.ID); err != nil {
				return err
			}
		}
		if err := o.materializeCredential(ctx, a.ID, w.Credential, sameConnection, home); err != nil {
			return err
		}
	}
	return nil
}

// materializeCredential stores the synced credential f, keeping this device's cache of the same connection.
func (o ops) materializeCredential(ctx context.Context, accountID int64, f *CredentialFields, sameConnection bool, home string) error {
	existing, err := o.GetCredential(ctx, accountID)
	held := err == nil
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	if f == nil {
		if !held {
			return nil
		}
		_, err := o.q.ExecContext(ctx, `DELETE FROM credentials WHERE account_id = ?`, accountID)
		return err
	}
	cached := held && sameConnection
	next := Credential{Kind: f.Kind, TokenType: f.TokenType, IssuerClientID: f.IssuerClientID}
	switch {
	case !f.refreshable():
		next.AccessToken, next.ExpiresAt = f.AccessToken, f.ExpiresAt
	case f.RefreshToken != "":
		next.RefreshToken, next.RefreshPortable = f.RefreshToken, true
	case f.RefreshHome == home && cached:
		next.RefreshToken = existing.RefreshToken
	}
	if f.refreshable() && cached {
		next.AccessToken, next.ExpiresAt = existing.AccessToken, existing.ExpiresAt
	}
	if held && sameCredential(existing, next) {
		return nil
	}
	quiet := o
	quiet.journal = newJournal() // state derived from the log is not a new write
	return quiet.RefreshCredential(ctx, accountID, next)
}

func sameCredential(a, b Credential) bool {
	return a.Kind == b.Kind && a.TokenType == b.TokenType && a.AccessToken == b.AccessToken && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.RefreshToken == b.RefreshToken && a.IssuerClientID == b.IssuerClientID && a.RefreshPortable == b.RefreshPortable
}

func (o ops) materializeDefaults(ctx context.Context, want map[string]string) error {
	have, err := readDefaults(ctx, o.q)
	if err != nil || maps.Equal(have, want) {
		return err
	}
	if _, err := o.q.ExecContext(ctx, `DELETE FROM meta WHERE key LIKE ?`, defaultAccountKey("")+"%"); err != nil {
		return err
	}
	for provider, alias := range want {
		if err := setMeta(ctx, o.q, defaultAccountKey(provider), alias); err != nil {
			return err
		}
	}
	return nil
}

type conflictBody struct {
	Kind     string          `json:"kind"`
	Provider string          `json:"provider"`
	Alias    string          `json:"alias,omitempty"`
	Fields   json.RawMessage `json:"fields"`
}

func conflictSlot(record string) slot { return slot{"sync_conflicts", record, "body_encrypted"} }

func (o ops) materializeConflicts(ctx context.Context, conflicts []Conflict) error {
	if _, err := o.q.ExecContext(ctx, `DELETE FROM sync_conflicts`); err != nil {
		return err
	}
	for _, c := range conflicts {
		body, err := json.Marshal(conflictBody{Kind: c.Kind, Provider: c.Provider, Alias: c.Alias, Fields: c.fields})
		if err != nil {
			return err
		}
		sealed, err := o.seal(conflictSlot(c.RecordID), string(body))
		if err != nil {
			return err
		}
		if _, err := o.q.ExecContext(ctx, `INSERT INTO sync_conflicts (record_id, body_encrypted) VALUES (?, ?)`, c.RecordID, sealed); err != nil {
			return err
		}
	}
	return nil
}

// Conflicts lists the records kept aside because another device's took their alias or client.
func (s *Store) Conflicts(ctx context.Context) ([]Conflict, error) { return s.conflicts(ctx) }

func (o ops) conflicts(ctx context.Context) ([]Conflict, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT record_id, body_encrypted FROM sync_conflicts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conflict
	for rows.Next() {
		var record, sealed string
		if err := rows.Scan(&record, &sealed); err != nil {
			return nil, err
		}
		plain, err := o.open(conflictSlot(record), sealed)
		if err != nil {
			return nil, err
		}
		var body conflictBody
		if err := json.Unmarshal([]byte(plain), &body); err != nil {
			return nil, fmt.Errorf("%w: a sync conflict is malformed", ErrCorrupt)
		}
		out = append(out, Conflict{Kind: body.Kind, RecordID: record, Provider: body.Provider, Alias: body.Alias, fields: body.Fields})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RecordID < out[j].RecordID })
	return out, rows.Err()
}

// AliasInConflict reports whether another device's account also claims provider:alias.
func (s *Store) AliasInConflict(ctx context.Context, provider, alias string) (bool, error) {
	conflicts, err := s.conflicts(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(conflicts, func(c Conflict) bool {
		return c.Kind == ConflictAlias && c.Provider == provider && c.Alias == alias
	}), nil
}
