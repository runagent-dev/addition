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
	"math"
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
	// DetailsWithheld marks a row stored without its sealed details, because they could not be made safe to keep.
	DetailsWithheld bool
	Details         []byte
	// Summary is the small part of Details a listing needs, sealed apart so a listing never opens the details.
	Summary []byte
}

func callSlot(id int64) slot { return slot{"call_log", strconv.FormatInt(id, 10), "sealed"} }

func summarySlot(id int64) slot { return slot{"call_log", strconv.FormatInt(id, 10), "summary"} }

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

// AppendCallIf is AppendCall that writes nothing, and returns check's error, when check fails under the same
// writer lock.
func (s *Store) AppendCallIf(ctx context.Context, r CallRecord, check func(context.Context, *Tx) error) (int64, error) {
	var id int64
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		err := check(ctx, tx)
		if err == nil {
			id, err = tx.appendCall(ctx, r)
		}
		return err
	})
	return id, err
}

type storedCall struct {
	CallRecord
	createdAt, sealed, prevHash, rowHash string
}

// appendCall extends the chain only after checking that its head is authentic and names the newest row.
func (o ops) appendCall(ctx context.Context, r CallRecord) (int64, error) {
	prev, err := o.checkedHead(ctx)
	if err != nil {
		return 0, err
	}
	return o.appendRow(ctx, r, prev)
}

func (o ops) appendRow(ctx context.Context, r CallRecord, prev string) (int64, error) {
	row := storedCall{CallRecord: r, prevHash: prev, createdAt: formatSortable(o.now())}
	res, err := o.q.ExecContext(ctx, `INSERT INTO call_log (call_id, event, created_at) VALUES (?, ?, ?)`,
		r.CallID, r.Event, row.createdAt)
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
	var summary string
	if r.Summary != nil {
		if summary, err = o.seal(summarySlot(row.ID), string(r.Summary)); err != nil {
			return 0, err
		}
	}
	row.rowHash = o.callRowHash(row)
	_, err = o.q.ExecContext(ctx, `
		UPDATE call_log SET account_id = ?, provider = ?, operation_id = ?, method = ?, host = ?, status = ?,
			duration_ms = ?, request_bytes = ?, response_bytes = ?, request_truncated = ?, response_truncated = ?,
			claimed_agent = ?, purged_through = ?, purged_rows = ?, details_withheld = ?, sealed = ?, prev_hash = ?, row_hash = ?
		WHERE id = ?`,
		r.AccountID, r.Provider, r.OperationID, r.Method, r.Host, r.Status, r.DurationMS, r.RequestBytes, r.ResponseBytes,
		r.RequestTruncated, r.ResponseTruncated, r.ClaimedAgent, r.PurgedThrough, r.PurgedRows, r.DetailsWithheld,
		row.sealed, row.prevHash, row.rowHash, row.ID)
	if err == nil && summary != "" {
		_, err = o.q.ExecContext(ctx, `UPDATE call_log SET summary = ? WHERE id = ?`, summary, row.ID)
	}
	if err != nil {
		return 0, err
	}
	return row.ID, setMeta(ctx, o.q, metaCallLogHead, o.callLogHeadValue(row.ID, row.rowHash))
}

// callLogHeadValue names the newest row and authenticates that naming, so the head cannot be moved back without the key.
func (o ops) callLogHeadValue(id int64, rowHash string) string {
	ref := strconv.FormatInt(id, 10) + ":" + rowHash
	return ref + ":" + o.chainMAC("head", ref)
}

// genesisHead is the head of a log that never held a row.
func (o ops) genesisHead() string { return o.callLogHeadValue(0, "") }

// sealGenesis starts a call log: the genesis head and the default retention, both authenticated.
func (o ops) sealGenesis(ctx context.Context) error {
	if err := setMeta(ctx, o.q, metaCallLogHead, o.genesisHead()); err != nil {
		return err
	}
	return o.setCallLogRetention(ctx, DefaultCallLogRetentionDays)
}

// checkedHead is the row_hash the next row links to: the newest row's, once the head's MAC holds, the head
// names that row and the row itself is intact. An empty log links to nothing, under the genesis head.
func (o ops) checkedHead(ctx context.Context) (string, error) {
	head, err := getMeta(ctx, o.q, metaCallLogHead)
	if errors.Is(err, ErrNotFound) {
		head, err = "", nil
	}
	if err != nil {
		return "", err
	}
	if head == "" {
		return "", fmt.Errorf("%w (its head is missing)", ErrCallLogTampered)
	}
	newest, err := scanCall(o.q.QueryRowContext(ctx, `SELECT `+callColumns+` FROM call_log ORDER BY id DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		if head != o.genesisHead() {
			return "", fmt.Errorf("%w (its head names rows that are missing)", ErrCallLogTampered)
		}
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if head != o.callLogHeadValue(newest.ID, newest.rowHash) || !o.intact(newest) {
		return "", fmt.Errorf("%w (its newest row or head)", ErrCallLogTampered)
	}
	return newest.rowHash, nil
}

// intact reports a row whose timestamp is canonical and whose hash matches its content.
func (o ops) intact(r storedCall) bool {
	return formatSortable(r.CreatedAt) == r.createdAt && o.callRowHash(r) == r.rowHash
}

// callRowHash is an HMAC keyed from the master key, so only a holder of the key can forge a row.
func (o ops) callRowHash(r storedCall) string {
	return o.chainMAC(
		r.prevHash, strconv.FormatInt(r.ID, 10), r.CallID, r.Event, strconv.FormatInt(r.AccountID, 10), r.Provider,
		r.OperationID, r.Method, r.Host, strconv.Itoa(r.Status), strconv.FormatInt(r.DurationMS, 10),
		strconv.FormatInt(r.RequestBytes, 10), strconv.FormatInt(r.ResponseBytes, 10),
		strconv.FormatBool(r.RequestTruncated), strconv.FormatBool(r.ResponseTruncated), r.ClaimedAgent,
		r.createdAt, r.PurgedThrough, strconv.FormatInt(r.PurgedRows, 10), strconv.FormatBool(r.DetailsWithheld), r.sealed)
}

// chainMAC is an HMAC over length-prefixed parts, keyed by the chain key.
func (o ops) chainMAC(parts ...string) string {
	mac := hmac.New(sha256.New, o.callChainKey())
	for _, part := range parts {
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
	// Events, when set, lists the events to return.
	Events []string
	// Account, when set, is app:alias or alias, matched against the accounts as the query runs.
	Account    string
	CallID     string
	Provider   string
	AccountIDs []int64
	Agent      string
	Since      time.Time
	Until      time.Time
	AfterID    int64
	// BeforeID, when set, keeps rows older than it: a page's cursor.
	BeforeID    int64
	Ascending   bool
	WithDetails bool
}

const callColumns = `id, call_id, event, account_id, provider, operation_id, method, host, status, duration_ms,
	request_bytes, response_bytes, request_truncated, response_truncated, claimed_agent, created_at,
	purged_through, purged_rows, details_withheld, sealed, prev_hash, row_hash`

// plainCallColumns are callColumns without the sealed details, for reads that need only the plain columns.
var plainCallColumns = strings.Replace(callColumns, "sealed,", "'' AS sealed,", 1)

// CallEvents passes each matching row to fn, newest first unless q.Ascending, until fn returns false.
func (o ops) CallEvents(ctx context.Context, q CallQuery, fn func(CallRecord) bool) error {
	where, args := q.filter()
	order := "DESC"
	if q.Ascending {
		order = "ASC"
	}
	columns := plainCallColumns
	if q.WithDetails {
		columns = callColumns
	}
	rows, err := o.q.QueryContext(ctx, `SELECT `+columns+` FROM call_log WHERE `+where+` ORDER BY id `+order, args...)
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
			plaintext, err := o.open(callSlot(r.ID), r.sealed)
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
	if len(q.Events) > 0 {
		events := make([]any, len(q.Events))
		for i, e := range q.Events {
			events[i] = e
		}
		add("event IN ("+strings.TrimSuffix(strings.Repeat("?,", len(events)), ",")+")", events...)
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
	if q.Account != "" {
		add("account_id IN (SELECT id FROM accounts WHERE provider || ':' || alias = ? OR alias = ?)", q.Account, q.Account)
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
	if q.BeforeID > 0 {
		add("id < ?", q.BeforeID)
	}
	return strings.Join(clauses, " AND "), args
}

func scanCall(row scanner) (storedCall, error) {
	var r storedCall
	err := row.Scan(&r.ID, &r.CallID, &r.Event, &r.AccountID, &r.Provider, &r.OperationID, &r.Method, &r.Host, &r.Status,
		&r.DurationMS, &r.RequestBytes, &r.ResponseBytes, &r.RequestTruncated, &r.ResponseTruncated, &r.ClaimedAgent,
		&r.createdAt, &r.PurgedThrough, &r.PurgedRows, &r.DetailsWithheld, &r.sealed, &r.prevHash, &r.rowHash)
	if err != nil {
		return r, err
	}
	if r.CreatedAt, err = parseTime(r.createdAt); err != nil {
		return r, fmt.Errorf("%w: call log row %d has a bad time", ErrCorrupt, r.ID)
	}
	return r, nil
}

// ClosingCall is a call's newest finished or failed row, whatever its time; found is false for none.
func (o ops) ClosingCall(ctx context.Context, callID string) (r CallRecord, found bool, err error) {
	row, err := scanCall(o.q.QueryRowContext(ctx, `SELECT `+plainCallColumns+` FROM call_log WHERE call_id = ? AND event IN (?, ?)
		ORDER BY id DESC LIMIT 1`, callID, CallFinished, CallFailed))
	if errors.Is(err, sql.ErrNoRows) {
		return CallRecord{}, false, nil
	}
	return row.CallRecord, err == nil, err
}

// CallDetails opens the sealed details of one row; a row with none has nil details.
func (o ops) CallDetails(ctx context.Context, id int64) ([]byte, error) {
	var sealed string
	if err := o.q.QueryRowContext(ctx, `SELECT sealed FROM call_log WHERE id = ?`, id).Scan(&sealed); err != nil {
		return nil, err
	}
	if sealed == "" {
		return nil, nil
	}
	plaintext, err := o.open(callSlot(id), sealed)
	if err != nil {
		return nil, fmt.Errorf("%w: call log row %d does not open", ErrCorrupt, id)
	}
	return []byte(plaintext), nil
}

// CallSummary opens one row's sealed summary; found is false for a row stored without one.
func (o ops) CallSummary(ctx context.Context, id int64) (summary []byte, found bool, err error) {
	var sealed string
	if err := o.q.QueryRowContext(ctx, `SELECT summary FROM call_log WHERE id = ?`, id).Scan(&sealed); err != nil {
		return nil, false, err
	}
	if sealed == "" {
		return nil, false, nil
	}
	plaintext, err := o.open(summarySlot(id), sealed)
	if err != nil {
		return nil, false, fmt.Errorf("%w: call log row %d's summary does not open", ErrCorrupt, id)
	}
	return []byte(plaintext), true, nil
}

// callSummaryBatch is the most summaries one backfill transaction writes.
const callSummaryBatch = 100

type lateSummary struct {
	id               int64
	rowHash, summary string
}

// BackfillCallSummaries gives each row stored with details but no summary the summary derive makes of its
// details. Details are read and opened one row at a time outside any transaction, so the writer lock is held
// only to store summaries. A summary is outside the hash chain, so this changes nothing verify checks.
func (s *Store) BackfillCallSummaries(ctx context.Context, derive func(details []byte) []byte) (int, error) {
	total := 0
	var after int64
	for {
		var batch []lateSummary
		for len(batch) < callSummaryBatch {
			next, found, err := s.deriveSummary(ctx, after, derive)
			if err != nil {
				return total, err
			}
			if !found {
				break
			}
			batch, after = append(batch, next), next.id
		}
		if len(batch) == 0 {
			return total, nil
		}
		if err := s.WithImmediateTx(ctx, func(tx *Tx) error { return tx.storeSummaries(ctx, batch) }); err != nil {
			return total, err
		}
		total += len(batch)
	}
}

// deriveSummary makes the sealed summary of the first row after the given one that lacks it.
func (s *Store) deriveSummary(ctx context.Context, after int64, derive func([]byte) []byte) (next lateSummary, found bool, err error) {
	var sealed string
	err = s.q.QueryRowContext(ctx, `SELECT id, sealed, row_hash FROM call_log WHERE id > ? AND summary = '' AND sealed != '' ORDER BY id LIMIT 1`,
		after).Scan(&next.id, &sealed, &next.rowHash)
	if errors.Is(err, sql.ErrNoRows) {
		return next, false, nil
	}
	if err != nil {
		return next, false, err
	}
	details, err := s.open(callSlot(next.id), sealed)
	if err != nil {
		return next, false, fmt.Errorf("%w: call log row %d does not open", ErrCorrupt, next.id)
	}
	next.summary, err = s.seal(summarySlot(next.id), string(derive([]byte(details))))
	return next, err == nil, err
}

// storeSummaries writes each summary to the row it was derived from, if that row is still there.
func (o ops) storeSummaries(ctx context.Context, batch []lateSummary) error {
	for _, l := range batch {
		if _, err := o.q.ExecContext(ctx, `UPDATE call_log SET summary = ? WHERE id = ? AND row_hash = ?`, l.summary, l.id, l.rowHash); err != nil {
			return err
		}
	}
	return nil
}

// SecretsVersion changes, in the same transaction, with every write to a table that holds a secret.
func (o ops) SecretsVersion(ctx context.Context) (int64, error) {
	var v int64
	err := o.q.QueryRowContext(ctx, `SELECT version FROM secrets_version WHERE id = 1`).Scan(&v)
	return v, err
}

// HasStart reports whether a call's started or refused row is still in the log.
func (o ops) HasStart(ctx context.Context, callID string) (bool, error) {
	var n int
	err := o.q.QueryRowContext(ctx, `SELECT count(*) FROM call_log WHERE call_id = ? AND event IN (?, ?)`, callID, CallStarted, CallRefused).Scan(&n)
	return n > 0, err
}

// CallLogView reads the call log inside one read transaction.
type CallLogView struct{ ops }

// ReadCallLog runs fn on one snapshot of the call log: a purge committed meanwhile is wholly in it or wholly out.
func (s *Store) ReadCallLog(ctx context.Context, fn func(CallLogView) error) error {
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `BEGIN DEFERRED`); err != nil {
		return err
	}
	defer func() { _, _ = conn.ExecContext(context.WithoutCancel(ctx), `ROLLBACK`) }()
	view := CallLogView{s.ops}
	view.q = conn
	return fn(view)
}

// AllSecrets is every credential the vault holds anywhere: each account's access and refresh token, each OAuth
// client secret, each refresh token parked on this device, and every token or secret in the op log (which
// covers conflicts and replaced credentials) or kept aside by the upgrade.
func (o ops) AllSecrets(ctx context.Context) ([]string, error) {
	var secrets []string
	rows, err := o.q.QueryContext(ctx, `SELECT account_id, access_token_encrypted, coalesce(refresh_token_encrypted, '') FROM credentials`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var access, refresh string
		if err := rows.Scan(&id, &access, &refresh); err != nil {
			return nil, err
		}
		secret, err := o.open(accessTokenSlot(id), access)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, secret)
		if refresh != "" {
			_, token, err := o.openRefresh(id, refresh)
			if err != nil {
				return nil, err
			}
			secrets = append(secrets, token)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	clients, err := o.ListOAuthClients(ctx)
	if err != nil {
		return nil, err
	}
	for _, c := range clients {
		secrets = append(secrets, c.ClientSecret)
	}
	parked, err := o.parkedRefreshTokens(ctx)
	if err != nil {
		return nil, err
	}
	logged, err := o.secretsInLog(ctx)
	if err != nil {
		return nil, err
	}
	return append(append(secrets, parked...), logged...), nil
}

// LastCallID is the id of the newest row, 0 for an empty log.
func (o ops) LastCallID(ctx context.Context) (int64, error) {
	var id sql.NullInt64
	err := o.q.QueryRowContext(ctx, `SELECT max(id) FROM call_log`).Scan(&id)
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
	count, err := o.walkChain(ctx, math.MaxInt64)
	if err != nil {
		return count, err
	}
	if _, err = o.checkedHead(ctx); err != nil {
		return count, err
	}
	if _, authentic, err := o.callLogRetention(ctx); err != nil || !authentic {
		return count, errors.Join(err, fmt.Errorf("%w (its retention record)", ErrCallLogTampered))
	}
	return count, nil
}

// walkChain checks every row up to id through, from the start of the chain, and counts them.
func (o ops) walkChain(ctx context.Context, through int64) (int, error) {
	var prev string
	err := o.q.QueryRowContext(ctx, `SELECT purged_through FROM call_log WHERE event = ? ORDER BY id DESC LIMIT 1`, CallPurged).Scan(&prev)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	rows, err := o.q.QueryContext(ctx, `SELECT `+callColumns+` FROM call_log WHERE id <= ? ORDER BY id`, through)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	count := 0
	for rows.Next() {
		r, err := scanCall(rows)
		if err != nil {
			return count, err
		}
		if r.prevHash != prev || !o.intact(r) {
			return count, fmt.Errorf("%w (row %d)", ErrCallLogTampered, r.ID)
		}
		prev = r.rowHash
		count++
	}
	if err := rows.Err(); err != nil {
		return count, err
	}
	var next string
	err = o.q.QueryRowContext(ctx, `SELECT prev_hash FROM call_log WHERE id > ? ORDER BY id LIMIT 1`, through).Scan(&next)
	if err == nil && next != prev {
		return count, fmt.Errorf("%w (after row %d)", ErrCallLogTampered, through)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return count, err
	}
	return count, nil
}

// CallLogRetention is how many days calls are kept; a retention record whose MAC fails is reported as tamper.
func (s *Store) CallLogRetention(ctx context.Context) (int, error) {
	days, authentic, err := s.callLogRetention(ctx)
	if err == nil && !authentic {
		err = fmt.Errorf("%w (its retention record)", ErrCallLogTampered)
	}
	return days, err
}

// callLogRetention reads the retention record. One that is missing or whose MAC fails is not authentic and
// reads as the default, which nothing prunes by.
func (o ops) callLogRetention(ctx context.Context) (days int, authentic bool, err error) {
	raw, err := getMeta(ctx, o.q, metaCallLogRetention)
	if errors.Is(err, ErrNotFound) {
		return DefaultCallLogRetentionDays, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	value, mac, _ := strings.Cut(raw, ":")
	days, parseErr := strconv.Atoi(value)
	if parseErr != nil || days < 1 || days > MaxCallLogRetentionDays || !hmac.Equal([]byte(mac), []byte(o.chainMAC("retention", value))) {
		return DefaultCallLogRetentionDays, false, nil
	}
	return days, true, nil
}

func (o ops) setCallLogRetention(ctx context.Context, days int) error {
	value := strconv.Itoa(days)
	return setMeta(ctx, o.q, metaCallLogRetention, value+":"+o.chainMAC("retention", value))
}

// SetCallLogRetention keeps calls for days and purges the ones already older; the setting and the first
// batch of that purge commit together.
func (s *Store) SetCallLogRetention(ctx context.Context, days int) (int64, error) {
	if days < 1 || days > MaxCallLogRetentionDays {
		return 0, ErrInvalidRetention
	}
	return s.purgeInBatches(ctx, func(tx *Tx) (time.Time, error) {
		return tx.now().AddDate(0, 0, -days), tx.setCallLogRetention(ctx, days)
	})
}

// PurgeCalls removes the rows written before the cut-off, as purgeCalls describes.
func (s *Store) PurgeCalls(ctx context.Context, before time.Time) (int64, error) {
	return s.purgeInBatches(ctx, func(*Tx) (time.Time, error) { return before, nil })
}

// PruneCalls purges the rows older than the retention. Without an authentic retention record it prunes
// nothing and reports the record as tampered.
func (s *Store) PruneCalls(ctx context.Context) (int64, error) {
	return s.purgeInBatches(ctx, func(tx *Tx) (time.Time, error) {
		days, authentic, err := tx.callLogRetention(ctx)
		if err == nil && !authentic {
			err = fmt.Errorf("%w (its retention record)", ErrCallLogTampered)
		}
		return tx.now().AddDate(0, 0, -days), err
	})
}

// ExpiredCallsThrough is the last row a prune would remove now, 0 for none, so a read that may not prune
// can still leave those rows out.
func (o ops) ExpiredCallsThrough(ctx context.Context) (int64, error) {
	days, authentic, err := o.callLogRetention(ctx)
	if err != nil || !authentic {
		return 0, err
	}
	end, err := o.purgeEnd(ctx, o.now().AddDate(0, 0, -days))
	if err != nil {
		return 0, err
	}
	var first sql.NullInt64
	if err := o.q.QueryRowContext(ctx, `SELECT min(id) FROM call_log`).Scan(&first); err != nil || !first.Valid || first.Int64 > end {
		return 0, err
	}
	return o.purgeBoundary(ctx, first.Int64, end, end)
}

// PurgeStoppedError is a purge that earlier batches had already advanced, Removed rows, when Err stopped it.
type PurgeStoppedError struct {
	Removed int64
	Err     error
}

func (e *PurgeStoppedError) Error() string {
	return fmt.Sprintf("%v; %d rows were removed before it", e.Err, e.Removed)
}

func (e *PurgeStoppedError) Unwrap() error { return e.Err }

// callPurgeBatch is the most rows one purge transaction removes, so the writer lock is never held for long.
var callPurgeBatch = 1000

// purgeInBatches finds the rows to remove in its first transaction, cutoff giving the cut-off, then removes
// them a batch per transaction, each verified and closed by its own purged row.
func (s *Store) purgeInBatches(ctx context.Context, cutoff func(*Tx) (time.Time, error)) (int64, error) {
	var total, end int64
	more := false
	err := s.WithImmediateTx(ctx, func(tx *Tx) error {
		before, err := cutoff(tx)
		if err != nil {
			return err
		}
		if end, err = tx.purgeEnd(ctx, before); err != nil || end < 1 {
			return err
		}
		removed, next, err := tx.purgeBatch(ctx, end)
		if err == nil {
			total, more = removed, next
		}
		return err
	})
	for err == nil && more {
		err = s.WithImmediateTx(ctx, func(tx *Tx) error {
			removed, next, err := tx.purgeBatch(ctx, end)
			if err == nil {
				total, more = total+removed, next
			}
			return err
		})
	}
	if err != nil && total > 0 {
		err = &PurgeStoppedError{Removed: total, Err: err}
	}
	return total, err
}

// staleIncomplete is how long a started row with no closing row is taken for a call still in flight.
const staleIncomplete = 24 * time.Hour

// purgeEnd is the last row a purge may remove: the one before the first row written at or after the
// cut-off, so a clock that went backwards never removes a newer row; 0 when there is none.
func (o ops) purgeEnd(ctx context.Context, before time.Time) (int64, error) {
	var end sql.NullInt64
	err := o.q.QueryRowContext(ctx, `SELECT coalesce((SELECT min(id) FROM call_log WHERE created_at >= ?) - 1, (SELECT max(id) FROM call_log))`,
		formatSortable(before)).Scan(&end)
	return end.Int64, err
}

// purgeBatch removes the oldest rows up to its boundary, only once those rows and the head verify. more
// reports rows left before end.
func (o ops) purgeBatch(ctx context.Context, end int64) (removed int64, more bool, err error) {
	var first sql.NullInt64
	if err := o.q.QueryRowContext(ctx, `SELECT min(id) FROM call_log`).Scan(&first); err != nil || !first.Valid || first.Int64 > end {
		return 0, false, err
	}
	last, err := o.purgeBoundary(ctx, first.Int64, min(end, first.Int64+int64(callPurgeBatch)-1), end)
	if err != nil || last < first.Int64 {
		return 0, false, err
	}
	var lastHash string
	if err := o.q.QueryRowContext(ctx, `SELECT row_hash FROM call_log WHERE id = (SELECT max(id) FROM call_log WHERE id <= ?)`, last).Scan(&lastHash); err != nil {
		return 0, false, err
	}
	if _, err := o.walkChain(ctx, last); err != nil {
		return 0, false, err
	}
	head, err := o.checkedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	res, err := o.q.ExecContext(ctx, `DELETE FROM call_log WHERE id <= ?`, last)
	if err != nil {
		return 0, false, err
	}
	if removed, err = res.RowsAffected(); err != nil {
		return 0, false, err
	}
	_, err = o.appendRow(ctx, CallRecord{Event: CallPurged, PurgedThrough: lastHash, PurgedRows: removed}, head)
	return removed, last < end, err
}

// purgeBoundary is where a removal of the oldest rows, from first, may end: the furthest row up to limit that
// splits no call, else, to get past a call longer than that, the nearest one up to end. A call in flight keeps
// its start and all after it. The result is below first when no row qualifies.
func (o ops) purgeBoundary(ctx context.Context, first, limit, end int64) (int64, error) {
	var inFlight sql.NullInt64
	if err := o.q.QueryRowContext(ctx, `SELECT min(s.id) FROM call_log s WHERE s.id <= ?1 AND s.event = ?2 AND s.created_at >= ?3
		AND NOT EXISTS (SELECT 1 FROM call_log c WHERE c.call_id = s.call_id AND c.event IN (?4, ?5))`,
		end, CallStarted, formatSortable(o.now().Add(-staleIncomplete)), CallFinished, CallFailed).Scan(&inFlight); err != nil {
		return 0, err
	}
	if inFlight.Valid {
		end = min(end, inFlight.Int64-1)
		limit = min(limit, end)
	}
	rows, err := o.q.QueryContext(ctx, `SELECT min(id), max(id) FROM call_log WHERE call_id IN
		(SELECT call_id FROM call_log WHERE call_id != '' AND id <= ?1) GROUP BY call_id HAVING min(id) < max(id) ORDER BY 1`, end)
	if err != nil {
		return 0, err
	}
	defer func() { _ = rows.Close() }()
	// from and to span the run of overlapping calls reached so far: ending at from..to-1 would split one.
	var from, to int64
	for rows.Next() {
		var start, finish int64
		if err := rows.Scan(&start, &finish); err != nil {
			return 0, err
		}
		if start < to {
			to = max(to, finish)
			continue
		}
		if start > limit {
			break
		}
		from, to = start, finish
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	switch {
	case limit < from || limit >= to:
		return limit, nil
	case from-1 < first && to <= end:
		return to, nil
	}
	return from - 1, nil
}
