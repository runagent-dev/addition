package vault

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

func syncStateSlot(key string) slot { return slot{"sync_state", key, "body_encrypted"} }

// SyncValue reads a sealed value of the sync engine's own state.
func (o ops) SyncValue(ctx context.Context, key string) (string, bool, error) {
	var sealed string
	err := o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM sync_state WHERE key = ?`, key).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	value, err := o.open(syncStateSlot(key), sealed)
	return value, err == nil, err
}

func (o ops) SetSyncValue(ctx context.Context, key, value string) error {
	sealed, err := o.seal(syncStateSlot(key), value)
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO sync_state (key, body_encrypted) VALUES (?, ?)
		ON CONFLICT (key) DO UPDATE SET body_encrypted = excluded.body_encrypted`, key, sealed)
	return err
}

// SyncKeys lists the sync-state keys that start with prefix.
func (o ops) SyncKeys(ctx context.Context, prefix string) ([]string, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT key FROM sync_state WHERE substr(key, 1, length(?)) = ? ORDER BY key`, prefix, prefix)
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

func (o ops) DeleteSyncValue(ctx context.Context, key string) error {
	_, err := o.q.ExecContext(ctx, `DELETE FROM sync_state WHERE key = ?`, key)
	return err
}

// SyncHeader is an op header this device accepted: Header is its encoding and Sig its device's signature.
type SyncHeader struct {
	Device string
	Seq    int64
	Hash   string
	Header string
	Sig    string
}

func (o ops) PutSyncHeader(ctx context.Context, h SyncHeader) error {
	_, err := o.q.ExecContext(ctx, `INSERT INTO sync_headers (device, seq, hash, header, sig) VALUES (?, ?, ?, ?, ?)
		ON CONFLICT (device, seq) DO UPDATE SET hash = excluded.hash, header = excluded.header, sig = excluded.sig`,
		h.Device, h.Seq, h.Hash, h.Header, h.Sig)
	return err
}

func (o ops) SyncHeaderAt(ctx context.Context, device string, seq int64) (SyncHeader, bool, error) {
	h := SyncHeader{Device: device, Seq: seq}
	err := o.q.QueryRowContext(ctx, `SELECT hash, header, sig FROM sync_headers WHERE device = ? AND seq = ?`, device, seq).
		Scan(&h.Hash, &h.Header, &h.Sig)
	if errors.Is(err, sql.ErrNoRows) {
		return SyncHeader{}, false, nil
	}
	return h, err == nil, err
}

// LatestSyncHeaders is each device's newest accepted header.
func (o ops) LatestSyncHeaders(ctx context.Context) ([]SyncHeader, error) {
	return o.scanHeaders(ctx, `SELECT h.device, h.seq, h.hash, h.header, h.sig FROM sync_headers h
		JOIN (SELECT device, MAX(seq) AS seq FROM sync_headers GROUP BY device) m ON h.device = m.device AND h.seq = m.seq
		ORDER BY h.device`)
}

// SyncHeadersOf is every header accepted from device, in seq order.
func (o ops) SyncHeadersOf(ctx context.Context, device string) ([]SyncHeader, error) {
	return o.scanHeaders(ctx, `SELECT device, seq, hash, header, sig FROM sync_headers WHERE device = ? ORDER BY seq`, device)
}

func (o ops) scanHeaders(ctx context.Context, query string, args ...any) ([]SyncHeader, error) {
	rows, err := o.q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SyncHeader
	for rows.Next() {
		var h SyncHeader
		if err := rows.Scan(&h.Device, &h.Seq, &h.Hash, &h.Header, &h.Sig); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// DropSyncHeaders forgets device's headers from seq on.
func (o ops) DropSyncHeaders(ctx context.Context, device string, from int64) error {
	_, err := o.q.ExecContext(ctx, `DELETE FROM sync_headers WHERE device = ? AND seq >= ?`, device, from)
	return err
}

// OutboxEntry is one of this device's ops sealed for a group's mailbox.
type OutboxEntry struct {
	Group    string
	Device   string
	Seq      int64
	Name     string
	Blob     []byte
	Uploaded bool
}

func outboxSlot(group, device string, seq int64) slot {
	return slot{"sync_outbox", fmt.Sprintf("%s/%s/%d", group, device, seq), "blob_encrypted"}
}

func (o ops) PutOutbox(ctx context.Context, e OutboxEntry) error {
	sealed, err := o.seal(outboxSlot(e.Group, e.Device, e.Seq), string(e.Blob))
	if err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `INSERT INTO sync_outbox (group_id, device, seq, name, blob_encrypted, uploaded) VALUES (?, ?, ?, ?, ?, 0)`,
		e.Group, e.Device, e.Seq, e.Name, sealed)
	return err
}

// Outbox is device's ops sealed for group, in seq order; pending only leaves out uploaded ones.
func (o ops) Outbox(ctx context.Context, group, device string, pending bool) ([]OutboxEntry, error) {
	query := `SELECT seq, name, blob_encrypted, uploaded FROM sync_outbox WHERE group_id = ? AND device = ?`
	if pending {
		query += ` AND uploaded = 0`
	}
	rows, err := o.q.QueryContext(ctx, query+` ORDER BY seq`, group, device)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OutboxEntry
	for rows.Next() {
		e := OutboxEntry{Group: group, Device: device}
		var sealed string
		if err := rows.Scan(&e.Seq, &e.Name, &sealed, &e.Uploaded); err != nil {
			return nil, err
		}
		blob, err := o.open(outboxSlot(group, device, e.Seq), sealed)
		if err != nil {
			return nil, err
		}
		e.Blob = []byte(blob)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (o ops) LastOutboxSeq(ctx context.Context, group, device string) (int64, error) {
	var seq int64
	err := o.q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM sync_outbox WHERE group_id = ? AND device = ?`, group, device).Scan(&seq)
	return seq, err
}

func (o ops) MarkUploaded(ctx context.Context, group, device string, seq int64) error {
	_, err := o.q.ExecContext(ctx, `UPDATE sync_outbox SET uploaded = 1 WHERE group_id = ? AND device = ? AND seq = ?`, group, device, seq)
	return err
}

func (o ops) BlobSeen(ctx context.Context, name string) (bool, error) {
	var n int
	err := o.q.QueryRowContext(ctx, `SELECT count(*) FROM sync_seen WHERE name = ?`, name).Scan(&n)
	return n > 0, err
}

func (o ops) MarkBlobSeen(ctx context.Context, name string) error {
	_, err := o.q.ExecContext(ctx, `INSERT OR IGNORE INTO sync_seen (name) VALUES (?)`, name)
	return err
}

// ForgetSeenBlobs makes every mailbox blob new again, so the next pull reconsiders it.
func (o ops) ForgetSeenBlobs(ctx context.Context) error {
	_, err := o.q.ExecContext(ctx, `DELETE FROM sync_seen`)
	return err
}

// OpsBy is author's ops after seq, in seq order.
func (o ops) OpsBy(ctx context.Context, author string, after int64) ([]Op, error) {
	all, err := o.loadOps(ctx)
	if err != nil {
		return nil, err
	}
	var out []Op
	for _, op := range all {
		if op.Author == author && op.Seq > after {
			out = append(out, op)
		}
	}
	slices.SortFunc(out, func(a, b Op) int { return int(a.Seq - b.Seq) })
	return out, nil
}

// OpAt is the op author appended at seq, if this vault holds it.
func (o ops) OpAt(ctx context.Context, author string, seq int64) (Op, bool, error) {
	var sealed string
	err := o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM sync_ops WHERE author = ? AND seq = ?`, author, seq).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return Op{}, false, nil
	}
	if err != nil {
		return Op{}, false, err
	}
	body, err := o.open(opSlot(author, seq), sealed)
	if err != nil {
		return Op{}, false, err
	}
	op := Op{Author: author, Seq: seq}
	if err := json.Unmarshal([]byte(body), &op.Body); err != nil {
		return Op{}, false, fmt.Errorf("%w: op %s/%d is malformed", ErrCorrupt, author, seq)
	}
	return op, true, nil
}

// DropOps removes author's ops for which drop says so from the log; Rebuild then derives the state without them.
func (t *Tx) DropOps(ctx context.Context, author string, drop func(seq int64) bool) (int, error) {
	rows, err := t.q.QueryContext(ctx, `SELECT seq FROM sync_ops WHERE author = ?`, author)
	if err != nil {
		return 0, err
	}
	var seqs []int64
	for rows.Next() {
		var seq int64
		if err := rows.Scan(&seq); err != nil {
			rows.Close()
			return 0, err
		}
		if drop(seq) {
			seqs = append(seqs, seq)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, seq := range seqs {
		if _, err := t.q.ExecContext(ctx, `DELETE FROM sync_ops WHERE author = ? AND seq = ?`, author, seq); err != nil {
			return 0, err
		}
	}
	return len(seqs), nil
}

// Rebuild derives the state from the log as it now stands.
func (t *Tx) Rebuild(ctx context.Context) error { return t.rebuild(ctx) }

// Republish appends bodies, unchanged, as this device's new ops: their origin and time stay the first
// writer's, so they merge exactly where the originals did.
func (t *Tx) Republish(ctx context.Context, bodies []OpBody) ([]Op, error) {
	author, err := t.deviceID(ctx)
	if err != nil {
		return nil, err
	}
	var last int64
	if err := t.q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM sync_ops WHERE author = ?`, author).Scan(&last); err != nil {
		return nil, err
	}
	var appended []Op
	for _, body := range bodies {
		last++
		op, err := canonicalOp(Op{Author: author, Seq: last, Body: body})
		if err != nil {
			return nil, err
		}
		if err := t.bindConnection(ctx, op); err != nil {
			return nil, err
		}
		if err := t.insertOp(ctx, op); err != nil {
			return nil, err
		}
		if op.Body.Kind == OpConnection {
			if err := t.recordHistory(ctx, op); err != nil {
				return nil, err
			}
		}
		appended = append(appended, op)
	}
	return appended, t.applyOps(ctx, appended)
}

const metaFormerDeviceIDs = "device_former_ids"

// RotateDevice gives this vault a new device id and keys, for a device that rejoins a group after being
// removed; its old id is kept as one of its own. It returns the old identity and keys.
func (s *Store) RotateDevice(ctx context.Context) (Device, DeviceKeys, error) {
	old, err := s.Device(ctx)
	if err != nil {
		return Device{}, DeviceKeys{}, err
	}
	oldKeys, err := s.DeviceKeys(ctx)
	if err != nil {
		return Device{}, DeviceKeys{}, err
	}
	err = s.WithImmediateTx(ctx, func(tx *Tx) error {
		former, err := tx.FormerDeviceIDs(ctx)
		if err != nil {
			return err
		}
		data, _ := json.Marshal(append(former, old.ID))
		if err := setMeta(ctx, tx.q, metaFormerDeviceIDs, string(data)); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM meta WHERE key = ?`, metaDeviceID); err != nil {
			return err
		}
		return tx.ensureDevice(ctx)
	})
	return old, oldKeys, err
}

// FormerDeviceIDs are the ids this vault had before it rotated its device keys.
func (o ops) FormerDeviceIDs(ctx context.Context) ([]string, error) {
	raw, err := getMeta(ctx, o.q, metaFormerDeviceIDs)
	if errors.Is(err, ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ids []string
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, fmt.Errorf("%w: the former device ids are malformed", ErrCorrupt)
	}
	return ids, nil
}

// ownDeviceIDs is this device's id and every former one.
func (o ops) ownDeviceIDs(ctx context.Context) (map[string]bool, error) {
	id, err := o.deviceID(ctx)
	if err != nil {
		return nil, err
	}
	former, err := o.FormerDeviceIDs(ctx)
	if err != nil {
		return nil, err
	}
	own := map[string]bool{id: true}
	for _, f := range former {
		own[f] = true
	}
	return own, nil
}

// DeviceID is this vault's current device id, read where the caller stands (a transaction or the store).
func (o ops) DeviceID(ctx context.Context) (string, error) { return o.deviceID(ctx) }
