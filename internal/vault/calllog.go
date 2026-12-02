package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The events a call_log row records.
const (
	CallStarted  = "started"
	CallFinished = "finished"
	CallFailed   = "failed"
	CallRefused  = "refused"
	CallPurged   = "purged"
)

// DefaultCallLogRetentionDays is how long calls are kept until a person sets another retention.
const DefaultCallLogRetentionDays = 90

// MaxCallLogRetentionDays bounds a retention, so its cut-off stays a valid time.
const MaxCallLogRetentionDays = 36500

var (
	// ErrCallLogTampered is a call log whose hash chain does not hold; its text names the first bad row.
	ErrCallLogTampered  = errors.New("the call log was changed outside addition")
	ErrInvalidRetention = fmt.Errorf("the retention must be 1 to %d days", MaxCallLogRetentionDays)
)

const (
	metaCallLogHead      = "call_log_head"
	metaCallLogRetention = "call_log_retention_days"
	callLogChainContext  = "addn-call-log-chain/v1"
)

// CallRecord is one call_log row. Details is the plaintext of the sealed column; everything else is stored plain.
type CallRecord struct {
	ID                int64
	CallID            string
	Event             string
	AccountID         int64
	Provider          string
	OperationID       string
	Method            string
	Host              string
	Status            int
	DurationMS        int64
	RequestBytes      int64
	ResponseBytes     int64
	RequestTruncated  bool
	ResponseTruncated bool
	ClaimedAgent      string
	CreatedAt         time.Time
	// PurgedThrough is, on a purged row, the row_hash of the last row the purge removed.
	PurgedThrough string
	PurgedRows    int64
	Details       []byte
}

func callSlot(id int64) slot { return slot{"call_log", strconv.FormatInt(id, 10), "sealed"} }

// AppendCall writes r as the newest row of the chain. It stops waiting for the writer lock when ctx ends.
func (s *Store) AppendCall(ctx context.Context, r CallRecord) (int64, error) {
	var id int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		var err error
		id, err = tx.appendCall(ctx, r)
		return err
	})
	return id, err
}

type storedCall struct {
	CallRecord
	sealed, prevHash, rowHash string
}

func (o ops) appendCall(ctx context.Context, r CallRecord) (int64, error) {
	prev, err := o.callLogHead(ctx)
	if err != nil {
		return 0, err
	}
	row := storedCall{CallRecord: r, prevHash: prev}
	row.CreatedAt = o.now()
	res, err := o.q.ExecContext(ctx, `INSERT INTO call_log (call_id, event, created_at) VALUES (?, ?, ?)`,
		r.CallID, r.Event, formatSortable(row.CreatedAt))
	if err != nil {
		return 0, err
	}
	if row.ID, err = res.LastInsertId(); err != nil {
		return 0, err
	}
	if r.Details != nil {
		if row.sealed, err = o.seal(callSlot(row.ID), string(r.Details)); err != nil {
			return 0, err
		}
	}
	row.rowHash = o.callRowHash(row)
	_, err = o.q.ExecContext(ctx, `
		UPDATE call_log SET account_id = ?, provider = ?, operation_id = ?, method = ?, host = ?, status = ?,
			duration_ms = ?, request_bytes = ?, response_bytes = ?, request_truncated = ?, response_truncated = ?,
			claimed_agent = ?, purged_through = ?, purged_rows = ?, sealed = ?, prev_hash = ?, row_hash = ?
		WHERE id = ?`,
		r.AccountID, r.Provider, r.OperationID, r.Method, r.Host, r.Status, r.DurationMS, r.RequestBytes, r.ResponseBytes,
		r.RequestTruncated, r.ResponseTruncated, r.ClaimedAgent, r.PurgedThrough, r.PurgedRows, row.sealed, row.prevHash, row.rowHash, row.ID)
	if err != nil {
		return 0, err
	}
	return row.ID, setMeta(ctx, o.q, metaCallLogHead, strconv.FormatInt(row.ID, 10)+":"+row.rowHash)
}

// callLogHead is the row_hash of the newest row ever appended, "" for an empty log.
func (o ops) callLogHead(ctx context.Context) (string, error) {
	head, err := getMeta(ctx, o.q, metaCallLogHead)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	_, hash, _ := strings.Cut(head, ":")
	return hash, err
}

// callRowHash is an HMAC keyed from the master key, so only a holder of the key can forge a row.
func (o ops) callRowHash(r storedCall) string {
	mac := hmac.New(sha256.New, o.callChainKey())
	for _, part := range []string{
		r.prevHash, strconv.FormatInt(r.ID, 10), r.CallID, r.Event, strconv.FormatInt(r.AccountID, 10), r.Provider,
		r.OperationID, r.Method, r.Host, strconv.Itoa(r.Status), strconv.FormatInt(r.DurationMS, 10),
		strconv.FormatInt(r.RequestBytes, 10), strconv.FormatInt(r.ResponseBytes, 10),
		strconv.FormatBool(r.RequestTruncated), strconv.FormatBool(r.ResponseTruncated), r.ClaimedAgent,
		formatSortable(r.CreatedAt), r.PurgedThrough, strconv.FormatInt(r.PurgedRows, 10), r.sealed,
	} {
		mac.Write(binary.AppendUvarint(nil, uint64(len(part))))
		mac.Write([]byte(part))
	}
	return hex.EncodeToString(mac.Sum(nil))
}

func (o ops) callChainKey() []byte {
	mac := hmac.New(sha256.New, o.key[:])
	mac.Write([]byte(callLogChainContext))
	mac.Write([]byte(o.vaultID))
	return mac.Sum(nil)
}

// CallQuery selects call_log rows; zero fields match everything. AccountIDs, when not nil, must contain the row's account.
type CallQuery struct {
	CallID      string
	Provider    string
	AccountIDs  []int64
	Agent       string
	Since       time.Time
	Until       time.Time
	AfterID     int64
	Ascending   bool
	WithDetails bool
}

const callColumns = `id, call_id, event, account_id, provider, operation_id, method, host, status, duration_ms,
	request_bytes, response_bytes, request_truncated, response_truncated, claimed_agent, created_at,
	purged_through, purged_rows, sealed, prev_hash, row_hash`

// CallEvents passes each matching row to fn, newest first unless q.Ascending, until fn returns false.
func (s *Store) CallEvents(ctx context.Context, q CallQuery, fn func(CallRecord) bool) error {
	where, args := q.filter()
	order := "DESC"
	if q.Ascending {
		order = "ASC"
	}
	rows, err := s.q.QueryContext(ctx, `SELECT `+callColumns+` FROM call_log WHERE `+where+` ORDER BY id `+order, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		r, err := scanCall(rows)
		if err != nil {
			return err
		}
		if q.WithDetails && r.sealed != "" {
			plaintext, err := s.open(callSlot(r.ID), r.sealed)
			if err != nil {
				return fmt.Errorf("%w: call log row %d does not open", ErrCorrupt, r.ID)
			}
			r.Details = []byte(plaintext)
		}
		if !fn(r.CallRecord) {
			return nil
		}
	}
	return rows.Err()
}

func (q CallQuery) filter() (string, []any) {
	clauses, args := []string{"1 = 1"}, []any{}
	add := func(clause string, values ...any) {
		clauses = append(clauses, clause)
		args = append(args, values...)
	}
	if q.CallID != "" {
		add("call_id = ?", q.CallID)
	}
	if q.Provider != "" {
		add("provider = ?", q.Provider)
	}
	if q.AccountIDs != nil {
		placeholders := strings.TrimSuffix(strings.Repeat("?,", len(q.AccountIDs)), ",")
		if placeholders == "" {
			placeholders = "NULL"
		}
		ids := make([]any, len(q.AccountIDs))
		for i, id := range q.AccountIDs {
			ids[i] = id
		}
		add("account_id IN ("+placeholders+")", ids...)
	}
	if q.Agent != "" {
		add("claimed_agent = ?", q.Agent)
	}
	if !q.Since.IsZero() {
		add("created_at >= ?", formatSortable(q.Since))
	}
	if !q.Until.IsZero() {
		add("created_at <= ?", formatSortable(q.Until))
	}
	if q.AfterID > 0 {
		add("id > ?", q.AfterID)
	}
	return strings.Join(clauses, " AND "), args
}

func scanCall(row scanner) (storedCall, error) {
	var r storedCall
	var created string
	err := row.Scan(&r.ID, &r.CallID, &r.Event, &r.AccountID, &r.Provider, &r.OperationID, &r.Method, &r.Host, &r.Status,
		&r.DurationMS, &r.RequestBytes, &r.ResponseBytes, &r.RequestTruncated, &r.ResponseTruncated, &r.ClaimedAgent,
		&created, &r.PurgedThrough, &r.PurgedRows, &r.sealed, &r.prevHash, &r.rowHash)
	if err != nil {
		return r, err
	}
	if r.CreatedAt, err = parseTime(created); err != nil {
		return r, fmt.Errorf("%w: call log row %d has a bad time", ErrCorrupt, r.ID)
	}
	return r, nil
}

// LastCallID is the id of the newest row, 0 for an empty log.
func (s *Store) LastCallID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := s.q.QueryRowContext(ctx, `SELECT max(id) FROM call_log`).Scan(&id)
	return id.Int64, err
}

// VerifyCallLog walks the hash chain without decrypting anything and returns how many rows it holds.
// The first row links to the last row the latest purge removed, or to nothing if no purge ever did.
func (s *Store) VerifyCallLog(ctx context.Context) (int, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	o := ops{q: tx, key: s.key, vaultID: s.vaultID, now: s.now}
	var prev string
	err = tx.QueryRowContext(ctx, `SELECT purged_through FROM call_log WHERE event = ? ORDER BY id DESC LIMIT 1`, CallPurged).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT `+callColumns+` FROM call_log ORDER BY id`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count, last := 0, ""
	for rows.Next() {
		r, err := scanCall(rows)
		if err != nil {
			return count, err
		}
		if r.prevHash != prev || o.callRowHash(r) != r.rowHash {
			return count, fmt.Errorf("%w (row %d)", ErrCallLogTampered, r.ID)
		}
		prev, last = r.rowHash, strconv.FormatInt(r.ID, 10)+":"+r.rowHash
		count++
	}
	if err := rows.Err(); err != nil {
		return count, err
	}
	head, err := getMeta(ctx, tx, metaCallLogHead)
	if errors.Is(err, ErrNotFound) {
		head, err = "", nil
	}
	if err != nil {
		return count, err
	}
	if head != last {
		return count, fmt.Errorf("%w (its newest rows are missing)", ErrCallLogTampered)
	}
	return count, nil
}

// CallLogRetention is how many days calls are kept.
func (s *Store) CallLogRetention(ctx context.Context) (int, error) {
	return callLogRetention(ctx, s.q)
}

func callLogRetention(ctx context.Context, q querier) (int, error) {
	raw, err := getMeta(ctx, q, metaCallLogRetention)
	if errors.Is(err, ErrNotFound) {
		return DefaultCallLogRetentionDays, nil
	}
	if err != nil {
		return 0, err
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > MaxCallLogRetentionDays {
		return 0, fmt.Errorf("%w: the call log retention is not a valid number of days", ErrCorrupt)
	}
	return days, nil
}

func (s *Store) SetCallLogRetention(ctx context.Context, days int) error {
	if days < 1 || days > MaxCallLogRetentionDays {
		return ErrInvalidRetention
	}
	return s.WithImmediateTx(ctx, func(tx *Tx) error {
		return setMeta(ctx, tx.q, metaCallLogRetention, strconv.Itoa(days))
	})
}

// PurgeCalls removes every row up to the newest one written before the cut-off, and records that in a purged row.
func (s *Store) PurgeCalls(ctx context.Context, before time.Time) (int64, error) {
	var removed int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		var err error
		removed, err = tx.purgeCalls(ctx, before)
		return err
	})
	return removed, err
}

// PruneCalls purges the rows older than the retention.
func (s *Store) PruneCalls(ctx context.Context) (int64, error) {
	var removed int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		days, err := callLogRetention(ctx, tx.q)
		if err != nil {
			return err
		}
		removed, err = tx.purgeCalls(ctx, tx.now().AddDate(0, 0, -days))
		return err
	})
	return removed, err
}

func (o ops) purgeCalls(ctx context.Context, before time.Time) (int64, error) {
	var lastID int64
	var lastHash string
	err := o.q.QueryRowContext(ctx, `SELECT id, row_hash FROM call_log WHERE id = (SELECT max(id) FROM call_log WHERE created_at < ?)`,
		formatSortable(before)).Scan(&lastID, &lastHash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	res, err := o.q.ExecContext(ctx, `DELETE FROM call_log WHERE id <= ?`, lastID)
	if err != nil {
		return 0, err
	}
	removed, err := res.RowsAffected()
	if err != nil {
		return 0, err
	}
	_, err = o.appendCall(ctx, CallRecord{Event: CallPurged, PurgedThrough: lastHash, PurgedRows: removed})
	return removed, err
}
