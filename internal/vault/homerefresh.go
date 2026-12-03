package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

func homeRefreshSlot(connectionID string) slot {
	return slot{"home_refresh_tokens", connectionID, "body_encrypted"}
}

// parkedToken is a refresh token kept on this device and what it belongs to: it is handed back only to
// the same account record, provider, connection and issuing client.
type parkedToken struct {
	Token    string `json:"token"`
	Record   string `json:"record"`
	Provider string `json:"provider"`
	Issuer   string `json:"issuer"`
	// Superseded marks a token whose account's home moved to another device; it is kept, sealed and
	// redacted, so a rebuild that voids the move hands it back.
	Superseded bool `json:"superseded,omitempty"`
	// Revoking marks a superseded token whose revocation is in flight: no rebuild hands it back any more.
	Revoking bool `json:"revoking,omitempty"`
}

// parkHomeRefreshToken keeps a refresh token that stays on this device under its connection, apart from the
// account row; any other credential clears what the connection had parked.
func (o ops) parkHomeRefreshToken(ctx context.Context, acct Account, connectionID string, c Credential) error {
	if c.Kind == KindAPIKey || c.RefreshToken == "" || c.RefreshPortable {
		_, err := o.q.ExecContext(ctx, `DELETE FROM home_refresh_tokens WHERE connection_id = ?`, connectionID)
		return err
	}
	return o.storeParked(ctx, connectionID, parkedToken{Token: c.RefreshToken, Record: acct.RecordID, Provider: acct.Provider, Issuer: c.IssuerClientID})
}

func (o ops) parked(ctx context.Context, connectionID string) (parkedToken, bool, error) {
	var sealed string
	err := o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM home_refresh_tokens WHERE connection_id = ?`, connectionID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return parkedToken{}, false, nil
	}
	if err != nil {
		return parkedToken{}, false, err
	}
	body, err := o.open(homeRefreshSlot(connectionID), sealed)
	if err != nil {
		return parkedToken{}, false, err
	}
	var p parkedToken
	if err := json.Unmarshal([]byte(body), &p); err != nil {
		return parkedToken{}, false, fmt.Errorf("%w: a parked refresh token is malformed", ErrCorrupt)
	}
	return p, true, nil
}

// homeRefreshToken returns the refresh token parked for the connection, only if it belongs to the same
// account record and provider and the same client issued it.
func (o ops) homeRefreshToken(ctx context.Context, record, provider, connectionID, issuer string) (string, bool, error) {
	p, found, err := o.parked(ctx, connectionID)
	if err != nil || !found || p.Record != record || p.Provider != provider || p.Issuer != issuer || p.Revoking {
		return "", false, err
	}
	if p.Superseded { // the connection is current here again: the move that superseded it was voided
		p.Superseded = false
		if err := o.storeParked(ctx, connectionID, p); err != nil {
			return "", false, err
		}
	}
	return p.Token, true, nil
}

func (o ops) parkedRefreshTokens(ctx context.Context) ([]string, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT connection_id FROM home_refresh_tokens`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	var out []string
	for _, id := range ids {
		p, _, err := o.parked(ctx, id)
		if err != nil {
			return nil, err
		}
		out = append(out, p.Token)
	}
	return out, nil
}

// secretsInLog is every token and client secret the op log and the upgrade's parked rows still hold.
func (o ops) secretsInLog(ctx context.Context) ([]string, error) {
	ops, err := o.loadOps(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, op := range ops {
		switch op.Body.Kind {
		case OpConnection:
			var f ConnectionFields
			if json.Unmarshal(op.Body.Fields, &f) == nil && f.Credential != nil {
				out = append(out, f.Credential.AccessToken, f.Credential.RefreshToken)
			}
		case OpClient:
			var f ClientFields
			if json.Unmarshal(op.Body.Fields, &f) == nil {
				out = append(out, f.ClientSecret)
			}
		}
	}
	rows, err := o.q.QueryContext(ctx, `SELECT record_id, body_encrypted FROM upgrade_parked`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var record, sealed string
		if err := rows.Scan(&record, &sealed); err != nil {
			return nil, err
		}
		plain, err := o.open(slot{"upgrade_parked", record, "body_encrypted"}, sealed)
		if err != nil {
			return nil, err
		}
		var legacy parkedLegacy
		if err := json.Unmarshal([]byte(plain), &legacy); err != nil {
			return nil, fmt.Errorf("%w: a parked legacy row is malformed", ErrCorrupt)
		}
		if legacy.Credential != nil {
			out = append(out, legacy.Credential.AccessToken, legacy.Credential.RefreshToken)
		}
		if legacy.Client != nil {
			out = append(out, legacy.Client.ClientSecret)
		}
	}
	return slices.DeleteFunc(out, func(s string) bool { return s == "" }), rows.Err()
}

// supersedeParkedFor marks every refresh token this device parked for an account whose home moved elsewhere.
func (o ops) supersedeParkedFor(ctx context.Context, record string) error {
	ids, err := o.parkedConnections(ctx)
	if err != nil {
		return err
	}
	for _, id := range ids {
		p, found, err := o.parked(ctx, id)
		if err != nil {
			return err
		}
		if found && p.Record == record && !p.Superseded {
			p.Superseded = true
			if err := o.storeParked(ctx, id, p); err != nil {
				return err
			}
		}
	}
	return nil
}

func (o ops) storeParked(ctx context.Context, connectionID string, p parkedToken) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	sealed, err := o.seal(homeRefreshSlot(connectionID), string(body))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `
		INSERT INTO home_refresh_tokens (connection_id, body_encrypted) VALUES (?, ?)
		ON CONFLICT (connection_id) DO UPDATE SET body_encrypted = excluded.body_encrypted`, connectionID, sealed)
	return err
}

func (o ops) parkedConnections(ctx context.Context) ([]string, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT connection_id FROM home_refresh_tokens`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// SupersededToken is a refresh token this device kept for an account whose home moved to another device.
type SupersededToken struct {
	ConnectionID string
	Provider     string
	Record       string
	Token        string
}

// SupersededRefreshTokens lists the refresh tokens parked here whose account's home moved elsewhere.
func (s *Store) SupersededRefreshTokens(ctx context.Context) ([]SupersededToken, error) {
	ids, err := s.parkedConnections(ctx)
	if err != nil {
		return nil, err
	}
	var out []SupersededToken
	for _, id := range ids {
		p, found, err := s.parked(ctx, id)
		if err != nil {
			return nil, err
		}
		if found && p.Superseded {
			out = append(out, SupersededToken{ConnectionID: id, Provider: p.Provider, Record: p.Record, Token: p.Token})
		}
	}
	return out, nil
}

// DropSupersededRefreshToken deletes the parked token t names, only while it is still that token and still
// superseded, and audits a revocation when the provider revoked it. It reports whether it dropped it.
func (t *Tx) DropSupersededRefreshToken(ctx context.Context, st SupersededToken, revoked bool) (bool, error) {
	p, found, err := t.parked(ctx, st.ConnectionID)
	if err != nil || !found || !p.Superseded || p.Token != st.Token {
		return false, err
	}
	if _, err := t.q.ExecContext(ctx, `DELETE FROM home_refresh_tokens WHERE connection_id = ?`, st.ConnectionID); err != nil {
		return false, err
	}
	if !revoked {
		return true, nil
	}
	var accountID int64
	err = t.q.QueryRowContext(ctx, `SELECT id FROM accounts WHERE record_id = ?`, p.Record).Scan(&accountID)
	if errors.Is(err, sql.ErrNoRows) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return true, t.Audit(ctx, RevokeEvent{AccountID: accountID})
}

// ClientOpIsCurrent reports whether the OAuth client the op at (author, seq) set is still this vault's client for
// its root with the same secret; false when the op is gone or the client was replaced or given a new secret.
func (o ops) ClientOpIsCurrent(ctx context.Context, author string, seq int64) (bool, error) {
	op, found, err := o.OpAt(ctx, author, seq)
	if err != nil || !found || op.Body.Kind != OpClient {
		return false, err
	}
	var f ClientFields
	if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
		return false, fmt.Errorf("%w: a client op is malformed", ErrCorrupt)
	}
	current, err := o.GetOAuthClient(ctx, f.Root)
	if errors.Is(err, ErrNotFound) {
		return false, nil
	}
	return err == nil && current.ClientID == f.ClientID && current.ClientSecret == f.ClientSecret, err
}

// MarkParkedRevoking marks the superseded token parked for a connection as being revoked, so a rebuild that
// voids the move meanwhile cannot hand it back; ok is false when it is no longer parked and superseded.
func (t *Tx) MarkParkedRevoking(ctx context.Context, connectionID string) (SupersededToken, bool, error) {
	p, found, err := t.parked(ctx, connectionID)
	if err != nil || !found || !p.Superseded {
		return SupersededToken{}, false, err
	}
	p.Revoking = true
	if err := t.storeParked(ctx, connectionID, p); err != nil {
		return SupersededToken{}, false, err
	}
	return SupersededToken{ConnectionID: connectionID, Provider: p.Provider, Record: p.Record, Token: p.Token}, true, nil
}

// ClearParkedRevoking takes back MarkParkedRevoking after a revocation that did not happen.
func (t *Tx) ClearParkedRevoking(ctx context.Context, connectionID string) error {
	p, found, err := t.parked(ctx, connectionID)
	if err != nil || !found || !p.Revoking {
		return err
	}
	p.Revoking = false
	return t.storeParked(ctx, connectionID, p)
}

// SupersededFor returns the superseded token parked for a connection, if it is still parked and superseded.
func (o ops) SupersededFor(ctx context.Context, connectionID string) (SupersededToken, bool, error) {
	p, found, err := o.parked(ctx, connectionID)
	if err != nil || !found || !p.Superseded {
		return SupersededToken{}, false, err
	}
	return SupersededToken{ConnectionID: connectionID, Provider: p.Provider, Record: p.Record, Token: p.Token}, true, nil
}

// RestoreParked takes back MarkParkedRevoking and rebuilds, so a connection whose move was voided while its
// revocation was pending gets its refresh token back.
func (t *Tx) RestoreParked(ctx context.Context, connectionID string) error {
	if err := t.ClearParkedRevoking(ctx, connectionID); err != nil {
		return err
	}
	return t.rebuild(ctx)
}

// revokeLockKey holds the revocations in flight on this device and what each reaches.
const revokeLockKey = "revoke-in-progress"

// RevokeLock is one revocation attempt in flight: the account records it reaches and, for a grant-wide one, the
// identity root and subject whose every grant it takes down. Attempts coexist; each clears only its own.
type RevokeLock struct {
	Attempt string   `json:"attempt"`
	Records []string `json:"records"`
	Root    string   `json:"root,omitempty"`
	Subject string   `json:"subject,omitempty"`
}

// RevokeLocks lists the revocations in flight here.
func (o ops) RevokeLocks(ctx context.Context) ([]RevokeLock, error) {
	raw, found, err := o.SyncValue(ctx, revokeLockKey)
	if err != nil || !found {
		return nil, err
	}
	var locks []RevokeLock
	if err := json.Unmarshal([]byte(raw), &locks); err != nil {
		return nil, fmt.Errorf("%w: the revocation locks are malformed", ErrCorrupt)
	}
	return locks, nil
}

// SetRevokeLocks stores the revocations in flight, all of them.
func (o ops) SetRevokeLocks(ctx context.Context, locks []RevokeLock) error {
	if len(locks) == 0 {
		return o.DeleteSyncValue(ctx, revokeLockKey)
	}
	data, err := json.Marshal(locks)
	if err != nil {
		return err
	}
	return o.SetSyncValue(ctx, revokeLockKey, string(data))
}

// RevokeLocked reports whether a revocation in flight reaches the account record.
func (o ops) RevokeLocked(ctx context.Context, record string) (bool, error) {
	locks, err := o.RevokeLocks(ctx)
	return slices.ContainsFunc(locks, func(l RevokeLock) bool { return slices.Contains(l.Records, record) }), err
}

// RevokeLockedIdentity reports whether a grant-wide revocation in flight reaches every grant of subject under root.
func (o ops) RevokeLockedIdentity(ctx context.Context, root, subject string) (bool, error) {
	locks, err := o.RevokeLocks(ctx)
	return subject != "" && slices.ContainsFunc(locks, func(l RevokeLock) bool { return l.Root == root && l.Subject == subject }), err
}
