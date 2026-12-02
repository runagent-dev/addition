package vault

import (
	"context"
	"encoding/json"
	"fmt"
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

// recordHistory adds the credential a connection op carries, once per connection.
func (o ops) recordHistory(ctx context.Context, op Op) error {
	var conn ConnectionFields
	if err := json.Unmarshal(op.Body.Fields, &conn); err != nil {
		return fmt.Errorf("%w: a connection op is malformed", ErrCorrupt)
	}
	if conn.Credential == nil || conn.ConnectionID == "" {
		return nil
	}
	entry := HistoryEntry{ConnectionID: conn.ConnectionID, AccountRecordID: op.Body.Record, Provider: conn.Provider, Alias: conn.Alias,
		Kind: conn.Credential.Kind, Identity: conn.Identity, Subject: conn.Subject, IssuerClientID: conn.Credential.IssuerClientID,
		Scopes: nonNil(conn.Scopes), ConnectedAt: time.UnixMilli(op.Body.HLC.Wall).UTC()}
	body, err := json.Marshal(entry)
	if err != nil {
		return err
	}
	sealed, err := o.seal(historySlot(conn.ConnectionID), string(body))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO credential_history (connection_id, body_encrypted) VALUES (?, ?) ON CONFLICT (connection_id) DO NOTHING`,
		conn.ConnectionID, sealed)
	return err
}

// CredentialHistory lists every credential the vault held, oldest first, including removed and replaced ones.
func (s *Store) CredentialHistory(ctx context.Context) ([]HistoryEntry, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT connection_id, body_encrypted FROM credential_history ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HistoryEntry
	for rows.Next() {
		var id, sealed string
		if err := rows.Scan(&id, &sealed); err != nil {
			return nil, err
		}
		body, err := s.open(historySlot(id), sealed)
		if err != nil {
			return nil, err
		}
		var entry HistoryEntry
		if err := json.Unmarshal([]byte(body), &entry); err != nil {
			return nil, fmt.Errorf("%w: a credential history entry is malformed", ErrCorrupt)
		}
		out = append(out, entry)
	}
	return out, rows.Err()
}
