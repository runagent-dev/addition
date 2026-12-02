package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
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
}

func historySlot(connectionID string) slot {
	return slot{"credential_history", connectionID, "body_encrypted"}
}

// historyRecord is a history entry with the merge positions that make it independent of arrival order:
// ConnectedAt is the earliest op's time, the other fields the newest op's, the issuer the newest one known.
type historyRecord struct {
	Entry        HistoryEntry `json:"entry"`
	First        HLC          `json:"first"`
	FirstOrigin  string       `json:"first_origin"`
	Latest       HLC          `json:"latest"`
	LatestOrigin string       `json:"latest_origin"`
	Issuer       HLC          `json:"issuer"`
	IssuerOrigin string       `json:"issuer_origin"`
}

func before(h HLC, origin string, than HLC, thanOrigin string) bool {
	if h != than {
		return h.Less(than)
	}
	return origin < thanOrigin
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
	at, origin := op.Body.HLC, op.Body.Origin
	rec, found, err := o.historyRecord(ctx, conn.ConnectionID)
	if err != nil {
		return err
	}
	if !found {
		rec = historyRecord{First: at, FirstOrigin: origin, Latest: at, LatestOrigin: origin}
		rec.Entry.ConnectedAt = time.UnixMilli(at.Wall).UTC()
	}
	if before(at, origin, rec.First, rec.FirstOrigin) {
		rec.First, rec.FirstOrigin, rec.Entry.ConnectedAt = at, origin, time.UnixMilli(at.Wall).UTC()
	}
	if !found || !before(at, origin, rec.Latest, rec.LatestOrigin) {
		issuer := rec.Entry.IssuerClientID
		rec.Entry = HistoryEntry{ConnectionID: conn.ConnectionID, AccountRecordID: op.Body.Record, Provider: conn.Provider, Alias: conn.Alias,
			Kind: conn.Credential.Kind, Identity: conn.Identity, Subject: conn.Subject, IssuerClientID: issuer,
			Scopes: nonNil(conn.Scopes), ConnectedAt: rec.Entry.ConnectedAt}
		rec.Latest, rec.LatestOrigin = at, origin
	}
	if issuer := conn.Credential.IssuerClientID; issuer != "" && (rec.Entry.IssuerClientID == "" || !before(at, origin, rec.Issuer, rec.IssuerOrigin)) {
		rec.Entry.IssuerClientID, rec.Issuer, rec.IssuerOrigin = issuer, at, origin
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
		if recs[i].First != recs[j].First || recs[i].FirstOrigin != recs[j].FirstOrigin {
			return before(recs[i].First, recs[i].FirstOrigin, recs[j].First, recs[j].FirstOrigin)
		}
		return recs[i].Entry.ConnectionID < recs[j].Entry.ConnectionID
	})
	out := make([]HistoryEntry, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.Entry)
	}
	return out, nil
}
