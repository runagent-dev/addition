package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"
)

// ErrInvalidOp refuses an op from another device that this binary cannot store; it never echoes the op.
var ErrInvalidOp = errors.New("invalid op")

// RebuildFromLog recreates the clients, accounts, credentials, defaults, conflicts and merge state from the
// whole op log; it is the reference the incremental application of each new op must agree with. What only
// this device holds (refreshable access tokens, parked refresh tokens) is kept for each current connection.
func (s *Store) RebuildFromLog(ctx context.Context) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.rebuild(ctx) })
}

// RotationPolicy reports whether a provider's refresh tokens rotate; an unknown provider must count as rotating.
type RotationPolicy func(provider string) bool

// maxClockSkew is how far ahead of this device's clock another device's op may be.
const maxClockSkew = 24 * time.Hour

// MergeOps adds other devices' ops to the log, skipping any it already has, and applies them to the
// records they touch. One op that is malformed, dated too far ahead, or carries a refresh token of a
// provider that rotates refuses the whole batch before anything is stored.
func (s *Store) MergeOps(ctx context.Context, incoming []Op, rotates RotationPolicy) error {
	return s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.MergeOps(ctx, incoming, rotates) })
}

// MergeOps is Store.MergeOps inside a transaction the caller holds, so other sync state commits with it.
func (t *Tx) MergeOps(ctx context.Context, incoming []Op, rotates RotationPolicy) error {
	if rotates == nil {
		return fmt.Errorf("%w: merging needs the providers' rotation policy", ErrInvalidOp)
	}
	limit := t.now().Add(maxClockSkew).UnixMilli()
	canonical := make([]Op, len(incoming))
	for i, op := range incoming {
		var err error
		if canonical[i], err = validateForeignOp(op, limit, rotates); err != nil {
			return err
		}
	}
	incoming = canonical
	clients, err := t.ListOAuthClients(ctx)
	if err != nil {
		return err
	}
	for _, op := range incoming {
		if err := refuseEchoedClientSecret(op, clients); err != nil {
			return err
		}
	}
	var fresh []Op
	for _, op := range incoming {
		var held int
		if err := t.q.QueryRowContext(ctx, `SELECT count(*) FROM sync_ops WHERE author = ? AND seq = ?`, op.Author, op.Seq).Scan(&held); err != nil {
			return err
		}
		if held > 0 || slices.ContainsFunc(fresh, func(f Op) bool { return f.Author == op.Author && f.Seq == op.Seq }) {
			continue
		}
		if err := t.bindConnection(ctx, op); err != nil {
			return err
		}
		if err := t.insertOp(ctx, op); err != nil {
			return err
		}
		if err := t.observeHLC(ctx, op.Body.HLC); err != nil {
			return err
		}
		if op.Body.Kind == OpConnection {
			if err := t.recordHistory(ctx, op); err != nil {
				return err
			}
		}
		fresh = append(fresh, op)
	}
	return t.applyOps(ctx, fresh)
}

// validateForeignOp checks an op from another device and returns it in its canonical encoding.
// refuseEchoedClientSecret refuses a connection op whose names repeat a client secret this vault knows.
func refuseEchoedClientSecret(op Op, clients []OAuthClient) error {
	if op.Body.Kind != OpConnection {
		return nil
	}
	var f ConnectionFields
	if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
		return invalidOp("its fields are malformed")
	}
	for _, c := range clients {
		if echoes(f, c.ClientSecret) {
			return invalidOp("a connection's identity, subject or scopes repeat a client secret")
		}
	}
	return nil
}

func validateForeignOp(op Op, wallLimit int64, rotates RotationPolicy) (Op, error) {
	op, err := canonicalOp(op)
	if err != nil {
		return Op{}, err
	}
	if op.Body.HLC.Wall > wallLimit {
		return Op{}, invalidOp("it is dated too far ahead of this device's clock")
	}
	if op.Body.Kind != OpConnection {
		return op, nil
	}
	var f ConnectionFields
	if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
		return Op{}, invalidOp("its fields are malformed")
	}
	if f.Credential != nil && f.Credential.RefreshToken != "" && rotates(f.Provider) {
		return Op{}, invalidOp("it carries a refresh token of a provider that rotates them")
	}
	return op, nil
}

// rebuild derives the whole state from the log, replacing the stored merge state and every synced row.
func (o ops) rebuild(ctx context.Context) error {
	all, err := o.loadOps(ctx)
	if err != nil {
		return err
	}
	var r Replica
	for _, op := range all {
		r.Apply(op)
	}
	r.init()
	if err := o.rebindConnections(ctx, all); err != nil {
		return err
	}
	for _, table := range []string{"sync_groups", "sync_record_groups"} {
		if _, err := o.q.ExecContext(ctx, `DELETE FROM `+table); err != nil {
			return err
		}
	}
	if _, err := o.saveReplica(ctx, &r, nil); err != nil {
		return err
	}
	return o.materialize(ctx, r.State(), scope{all: true})
}

// rebindConnections derives which account each connection id belongs to from the ops in the log alone, so
// an op dropped from the log no longer holds a connection id against the op that replaces it.
func (o ops) rebindConnections(ctx context.Context, all []Op) error {
	if _, err := o.q.ExecContext(ctx, `DELETE FROM sync_connection_owners`); err != nil {
		return err
	}
	for _, op := range all {
		if err := o.bindConnection(ctx, op); err != nil && !errors.Is(err, ErrInvalidOp) {
			return err
		}
	}
	return nil
}

// scope is the part of the tables a materialization may change: all of it, or what a set of groups covers.
type scope struct {
	all          bool
	records      map[string]bool
	aliases      map[[2]string]bool
	roots        map[string]bool
	defaults     map[string]bool
	conflictKeys map[string]bool
}

// materialize makes the tables in sc hold st, writing only rows that differ.
func (o ops) materialize(ctx context.Context, st State, sc scope) error {
	home, err := o.ownDeviceIDs(ctx)
	if err != nil {
		return err
	}
	if err := o.materializeClients(ctx, st.Clients, sc); err != nil {
		return err
	}
	if err := o.materializeAccounts(ctx, st.Accounts, sc, home); err != nil {
		return err
	}
	if err := o.materializeDefaults(ctx, st.Defaults, sc); err != nil {
		return err
	}
	return o.materializeConflicts(ctx, st.Conflicts, sc)
}

func (o ops) materializeClients(ctx context.Context, want map[string]ClientRecord, sc scope) error {
	current, err := o.ListOAuthClients(ctx)
	if err != nil {
		return err
	}
	have := map[string]OAuthClient{}
	for _, c := range current {
		if _, keep := want[c.Provider]; !keep && (sc.all || sc.roots[c.Provider]) {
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

// materializeAccounts frees every alias that changes hands before taking any, so a batch that swaps or
// moves aliases never trips over the unique alias of a row it is about to change.
func (o ops) materializeAccounts(ctx context.Context, want map[string]AccountRecord, sc scope, home map[string]bool) error {
	current, err := o.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	have := map[string]Account{}
	for _, a := range current {
		inScope := sc.all || sc.records[a.RecordID] || sc.aliases[[2]string{a.Provider, a.Alias}]
		if _, keep := want[a.RecordID]; !keep && inScope {
			if _, err := o.q.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, a.ID); err != nil {
				return err
			}
			continue
		}
		have[a.RecordID] = a
	}
	records := slices.Sorted(maps.Keys(want))
	for _, record := range records {
		if a, ok := have[record]; ok && (a.Provider != want[record].Provider || a.Alias != want[record].Alias) {
			if _, err := o.q.ExecContext(ctx, `UPDATE accounts SET alias = ? WHERE id = ?`, "~"+record, a.ID); err != nil {
				return err
			}
		}
	}
	for _, record := range records {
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
		if err := o.materializeCredential(ctx, a.ID, w, sameConnection, home); err != nil {
			return err
		}
	}
	return nil
}

// materializeCredential stores the synced credential f of connection. This device's cached access token is
// kept while the connection stays current; a refresh token kept home comes from the parked ones, and only
// under the stamp it was issued with.
func (o ops) materializeCredential(ctx context.Context, accountID int64, w AccountRecord, sameConnection bool, home map[string]bool) error {
	f := w.Credential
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
	next := Credential{Kind: f.Kind, TokenType: f.TokenType, IssuerClientID: f.IssuerClientID}
	switch {
	case !f.refreshable():
		next.AccessToken, next.ExpiresAt = f.AccessToken, f.ExpiresAt
	case f.RefreshToken != "":
		next.RefreshToken, next.RefreshPortable = f.RefreshToken, true
	case !home[f.RefreshHome]:
		next.RefreshHome = f.RefreshHome
		if err := o.supersedeParkedFor(ctx, w.RecordID); err != nil {
			return err
		}
	default:
		token, found, err := o.homeRefreshToken(ctx, w.RecordID, w.Provider, w.ConnectionID, f.IssuerClientID)
		if err != nil {
			return err
		}
		if found {
			next.RefreshToken = token
		}
	}
	if f.refreshable() && held && sameConnection && existing.RefreshToken == next.RefreshToken {
		next.AccessToken, next.ExpiresAt = existing.AccessToken, existing.ExpiresAt
	}
	if held && sameConnection && sameCredential(existing, next) {
		return nil // a new connection always gets a new revision, even with the same token
	}
	next, err = normalizeCredential(next)
	if err != nil {
		return err
	}
	return o.writeCredentialRow(ctx, accountID, next)
}

func sameCredential(a, b Credential) bool {
	return a.Kind == b.Kind && a.TokenType == b.TokenType && a.AccessToken == b.AccessToken && a.ExpiresAt.Equal(b.ExpiresAt) &&
		a.RefreshToken == b.RefreshToken && a.IssuerClientID == b.IssuerClientID && a.RefreshPortable == b.RefreshPortable &&
		a.RefreshHome == b.RefreshHome
}

func (o ops) materializeDefaults(ctx context.Context, want map[string]string, sc scope) error {
	have, err := readDefaults(ctx, o.q)
	if err != nil {
		return err
	}
	providers := maps.Clone(sc.defaults)
	if sc.all {
		providers = map[string]bool{}
		for p := range have {
			providers[p] = true
		}
		for p := range want {
			providers[p] = true
		}
	}
	for _, provider := range slices.Sorted(maps.Keys(providers)) {
		alias, ok := want[provider]
		switch {
		case ok && have[provider] != alias:
			err = setMeta(ctx, o.q, defaultAccountKey(provider), alias)
		case !ok:
			_, err = o.q.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, defaultAccountKey(provider))
		}
		if err != nil {
			return err
		}
	}
	return nil
}

type conflictBody struct {
	Provider string          `json:"provider"`
	Alias    string          `json:"alias,omitempty"`
	Fields   json.RawMessage `json:"fields"`
}

func conflictSlot(kind, group, record string) slot {
	return slot{"sync_conflicts", kind + "/" + group + "/" + record, "body_encrypted"}
}

// conflictGroup is the name of the group a conflict was lost in.
func conflictGroup(c Conflict) string {
	if c.Kind == ConflictClient {
		return clientGroup(c.Provider)
	}
	return aliasGroup(c.Provider, c.Alias)
}

func (o ops) materializeConflicts(ctx context.Context, conflicts []Conflict, sc scope) error {
	if sc.all {
		if _, err := o.q.ExecContext(ctx, `DELETE FROM sync_conflicts`); err != nil {
			return err
		}
	}
	for key := range sc.conflictKeys {
		if _, err := o.q.ExecContext(ctx, `DELETE FROM sync_conflicts WHERE group_key = ?`, key); err != nil {
			return err
		}
	}
	for _, c := range conflicts {
		body, err := json.Marshal(conflictBody{Provider: c.Provider, Alias: c.Alias, Fields: c.fields})
		if err != nil {
			return err
		}
		group := o.groupKey(conflictGroup(c))
		sealed, err := o.seal(conflictSlot(c.Kind, group, c.RecordID), string(body))
		if err != nil {
			return err
		}
		if _, err := o.q.ExecContext(ctx, `INSERT INTO sync_conflicts (kind, record_id, group_key, body_encrypted) VALUES (?, ?, ?, ?)`,
			c.Kind, c.RecordID, group, sealed); err != nil {
			return err
		}
	}
	return nil
}

// Conflicts lists the records kept aside because another device's took their alias or client.
func (s *Store) Conflicts(ctx context.Context) ([]Conflict, error) { return s.conflicts(ctx) }

func (o ops) conflicts(ctx context.Context) ([]Conflict, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT kind, group_key, record_id, body_encrypted FROM sync_conflicts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Conflict
	for rows.Next() {
		var kind, group, record, sealed string
		if err := rows.Scan(&kind, &group, &record, &sealed); err != nil {
			return nil, err
		}
		plain, err := o.open(conflictSlot(kind, group, record), sealed)
		if err != nil {
			return nil, err
		}
		var body conflictBody
		if err := json.Unmarshal([]byte(plain), &body); err != nil {
			return nil, fmt.Errorf("%w: a sync conflict is malformed", ErrCorrupt)
		}
		out = append(out, Conflict{Kind: kind, RecordID: record, Provider: body.Provider, Alias: body.Alias, fields: body.Fields})
	}
	sortConflicts(out)
	return out, rows.Err()
}

// AliasInConflict reports whether another device's account also claims provider:alias.
func (o ops) AliasInConflict(ctx context.Context, provider, alias string) (bool, error) {
	conflicts, err := o.conflicts(ctx)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(conflicts, func(c Conflict) bool {
		return c.Kind == ConflictAlias && c.Provider == provider && c.Alias == alias
	}), nil
}
