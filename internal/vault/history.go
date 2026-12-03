package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"
)

// HistoryEntry is one credential the vault held: enough to find it at the provider, never the secret.
type HistoryEntry struct {
	ConnectionID    string    `json:"connection_id"`
	AccountRecordID string    `json:"account"`
	Provider        string    `json:"provider"`
	Alias           string    `json:"alias"`
	Kind            string    `json:"kind"`
	Identity        string    `json:"identity"`
	Subject         string    `json:"subject"`
	IssuerClientID  string    `json:"issuer_client_id"`
	Scopes          []string  `json:"scopes"`
	ConnectedAt     time.Time `json:"connected_at"`
	// RefreshHomes are the devices that ever kept this connection's rotating refresh token.
	RefreshHomes []string `json:"refresh_homes,omitempty"`
}

func historySlot(connectionID string) slot {
	return slot{"credential_history", connectionID, "body_encrypted"}
}

// historyRecord is a history entry with the merge positions that make it independent of arrival order:
// ConnectedAt is the earliest op's time, the other fields the newest op's, the issuer the newest one known.
// Positions order as derivation does: HLC, original author, then the op's hash.
type historyRecord struct {
	Entry  HistoryEntry `json:"entry"`
	First  position     `json:"first"`
	Latest position     `json:"latest"`
	Issuer *position    `json:"issuer,omitempty"`
}

// recordHistory merges the credential a connection op carries into its connection's history entry.
func (o ops) recordHistory(ctx context.Context, op Op) error {
	var conn ConnectionFields
	if err := json.Unmarshal(op.Body.Fields, &conn); err != nil {
		return fmt.Errorf("%w: a connection op is malformed", ErrCorrupt)
	}
	if conn.Credential == nil || conn.ConnectionID == "" {
		return nil
	}
	at := positionOf(op)
	rec, found, err := o.historyRecord(ctx, conn.ConnectionID)
	if err != nil {
		return err
	}
	if !found || at.less(rec.First) {
		rec.First, rec.Entry.ConnectedAt = at, time.UnixMilli(at.HLC.Wall).UTC()
	}
	if !found || rec.Latest.less(at) {
		rec.Entry = HistoryEntry{ConnectionID: conn.ConnectionID, AccountRecordID: op.Body.Record, Provider: conn.Provider, Alias: conn.Alias,
			Kind: conn.Credential.Kind, Identity: conn.Identity, Subject: conn.Subject, IssuerClientID: rec.Entry.IssuerClientID,
			Scopes: nonNil(conn.Scopes), ConnectedAt: rec.Entry.ConnectedAt, RefreshHomes: rec.Entry.RefreshHomes}
		rec.Latest = at
	}
	if home := conn.Credential.RefreshHome; home != "" && !slices.Contains(rec.Entry.RefreshHomes, home) {
		rec.Entry.RefreshHomes = append(rec.Entry.RefreshHomes, home)
		slices.Sort(rec.Entry.RefreshHomes)
	}
	if issuer := conn.Credential.IssuerClientID; issuer != "" && (rec.Issuer == nil || rec.Issuer.less(at)) {
		rec.Entry.IssuerClientID, rec.Issuer = issuer, &at
	}
	body, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	sealed, err := o.seal(historySlot(conn.ConnectionID), string(body))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO credential_history (connection_id, body_encrypted) VALUES (?, ?)
		ON CONFLICT (connection_id) DO UPDATE SET body_encrypted = excluded.body_encrypted`, conn.ConnectionID, sealed)
	return err
}

func (o ops) historyRecord(ctx context.Context, connectionID string) (historyRecord, bool, error) {
	var sealed string
	err := o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM credential_history WHERE connection_id = ?`, connectionID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return historyRecord{}, false, nil
	}
	if err != nil {
		return historyRecord{}, false, err
	}
	body, err := o.open(historySlot(connectionID), sealed)
	if err != nil {
		return historyRecord{}, false, err
	}
	var rec historyRecord
	if err := json.Unmarshal([]byte(body), &rec); err != nil {
		return historyRecord{}, false, fmt.Errorf("%w: a credential history entry is malformed", ErrCorrupt)
	}
	return rec, true, nil
}

// CredentialHistory lists every credential the vault held, oldest connection first, including removed and replaced ones.
func (s *Store) CredentialHistory(ctx context.Context) ([]HistoryEntry, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT connection_id FROM credential_history`)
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
	var recs []historyRecord
	for _, id := range ids {
		rec, _, err := s.historyRecord(ctx, id)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}
	sort.Slice(recs, func(i, j int) bool {
		if recs[i].First != recs[j].First {
			return recs[i].First.less(recs[j].First)
		}
		return recs[i].Entry.ConnectionID < recs[j].Entry.ConnectionID
	})
	out := make([]HistoryEntry, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.Entry)
	}
	return out, nil
}

// bindConnection records which account record and provider a connection op's connection id belongs to, the
// first time it is seen, and refuses an op that names the same connection for another account.
func (o ops) bindConnection(ctx context.Context, op Op) error {
	if op.Body.Kind != OpConnection {
		return nil
	}
	var conn ConnectionFields
	if err := json.Unmarshal(op.Body.Fields, &conn); err != nil {
		return invalidOp("its fields are malformed")
	}
	provider := o.groupKey("provider\x00" + conn.Provider)
	var record, owner string
	err := o.q.QueryRowContext(ctx, `SELECT record_id, provider_key FROM sync_connection_owners WHERE connection_id = ?`, conn.ConnectionID).Scan(&record, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = o.q.ExecContext(ctx, `INSERT INTO sync_connection_owners (connection_id, record_id, provider_key) VALUES (?, ?, ?)`,
			conn.ConnectionID, op.Body.Record, provider)
		return err
	}
	if err != nil {
		return err
	}
	if record != op.Body.Record || owner != provider {
		return invalidOp("it reuses a connection id that belongs to another account")
	}
	return nil
}
