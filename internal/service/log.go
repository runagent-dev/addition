package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// DefaultLogLimit is how many calls `addition log` lists without --limit.
const DefaultLogLimit = 50

// Outcomes of a call as the log shows it; incomplete is a call with only its started event.
const (
	OutcomeFinished   = "finished"
	OutcomeFailed     = "failed"
	OutcomeRefused    = "refused"
	OutcomeIncomplete = "incomplete"
)

// LogFilter selects calls. Status is an HTTP status (404), a class (4xx) or an outcome.
type LogFilter struct {
	App     string
	Account string
	Status  string
	Agent   string
	Since   time.Time
	Until   time.Time
	Limit   int
}

// LoggedEvent is one call_log row's plain columns.
type LoggedEvent struct {
	ID                int64     `json:"id"`
	CallID            string    `json:"call_id"`
	Event             string    `json:"event"`
	At                time.Time `json:"at"`
	App               string    `json:"app,omitempty"`
	Account           string    `json:"account,omitempty"`
	AccountID         int64     `json:"account_id,omitempty"`
	Operation         string    `json:"operation,omitempty"`
	Method            string    `json:"method,omitempty"`
	Host              string    `json:"host,omitempty"`
	Status            int       `json:"status,omitempty"`
	DurationMS        int64     `json:"duration_ms,omitempty"`
	RequestBytes      int64     `json:"request_bytes,omitempty"`
	ResponseBytes     int64     `json:"response_bytes,omitempty"`
	RequestTruncated  bool      `json:"request_truncated,omitempty"`
	ResponseTruncated bool      `json:"response_truncated,omitempty"`
	ClaimedAgent      string    `json:"claimed_agent,omitempty"`
	PurgedRows        int64     `json:"purged_rows,omitempty"`
}

// LoggedEventDetail is an event with its sealed details opened.
type LoggedEventDetail struct {
	LoggedEvent
	Details json.RawMessage `json:"details,omitempty"`
}

// CallSummary is one call as `addition log` lists it.
type CallSummary struct {
	CallID        string    `json:"call_id"`
	StartedAt     time.Time `json:"started_at"`
	Outcome       string    `json:"outcome"`
	App           string    `json:"app"`
	Account       string    `json:"account,omitempty"`
	AccountID     int64     `json:"account_id,omitempty"`
	Operation     string    `json:"operation,omitempty"`
	Method        string    `json:"method"`
	Host          string    `json:"host,omitempty"`
	Path          string    `json:"path,omitempty"`
	Status        int       `json:"status,omitempty"`
	Reason        string    `json:"reason,omitempty"`
	DurationMS    int64     `json:"duration_ms"`
	RequestBytes  int64     `json:"request_bytes"`
	ResponseBytes int64     `json:"response_bytes"`
	ClaimedAgent  string    `json:"claimed_agent,omitempty"`
}

// CallDetail is one call with every event, as `addition log show` prints it.
type CallDetail struct {
	CallID  string              `json:"call_id"`
	Outcome string              `json:"outcome"`
	Events  []LoggedEventDetail `json:"events"`
}

// callLogSession is an open vault with the accounts named for display, after pruning past the retention.
type callLogSession struct {
	store    *vault.Store
	accounts map[int64]string
}

func (s *Service) openCallLog(ctx context.Context) (*callLogSession, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := st.PruneCalls(ctx); err != nil && !errors.Is(err, vault.ErrBusy) {
		_ = st.Close()
		return nil, vaultError(err)
	}
	return s.callLogSession(ctx, st)
}

func (s *Service) callLogSession(ctx context.Context, st *vault.Store) (*callLogSession, error) {
	accts, err := st.ListAccounts(ctx, "")
	if err != nil {
		_ = st.Close()
		return nil, vaultError(err)
	}
	names := map[int64]string{}
	for _, a := range accts {
		names[a.ID] = a.Provider + ":" + a.Alias
	}
	return &callLogSession{store: st, accounts: names}, nil
}

func (l *callLogSession) event(r vault.CallRecord) LoggedEvent {
	return LoggedEvent{
		ID: r.ID, CallID: r.CallID, Event: r.Event, At: r.CreatedAt, App: r.Provider, Account: l.accounts[r.AccountID],
		AccountID: r.AccountID, Operation: r.OperationID, Method: r.Method, Host: r.Host, Status: r.Status,
		DurationMS: r.DurationMS, RequestBytes: r.RequestBytes, ResponseBytes: r.ResponseBytes,
		RequestTruncated: r.RequestTruncated, ResponseTruncated: r.ResponseTruncated, ClaimedAgent: r.ClaimedAgent,
		PurgedRows: r.PurgedRows,
	}
}

// query turns the filter's app, account and agent into a vault query.
func (l *callLogSession) query(f LogFilter) vault.CallQuery {
	q := vault.CallQuery{Provider: f.App, Agent: f.Agent, Since: f.Since}
	if f.Account != "" {
		q.AccountIDs = []int64{}
		for id, ref := range l.accounts {
			_, alias, _ := strings.Cut(ref, ":")
			if ref == f.Account || alias == f.Account {
				q.AccountIDs = append(q.AccountIDs, id)
			}
		}
	}
	return q
}

// CallLog lists calls newest first.
func (s *Service) CallLog(ctx context.Context, f LogFilter) ([]CallSummary, error) {
	matches, err := statusMatcher(f.Status)
	if err != nil {
		return nil, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLogLimit
	}
	l, err := s.openCallLog(ctx)
	if err != nil {
		return nil, err
	}
	defer l.store.Close()
	q := l.query(f)
	q.WithDetails = true
	closings := map[string]vault.CallRecord{}
	calls := []CallSummary{}
	err = l.store.CallEvents(ctx, q, func(r vault.CallRecord) bool {
		switch r.Event {
		case vault.CallFinished, vault.CallFailed:
			closings[r.CallID] = r
			return true
		case vault.CallStarted, vault.CallRefused:
		default:
			return true
		}
		if !f.Until.IsZero() && r.CreatedAt.After(f.Until) {
			return true
		}
		call := l.summary(r, closings[r.CallID])
		if matches(call) {
			calls = append(calls, call)
		}
		return len(calls) < limit
	})
	if err != nil {
		return nil, vaultError(err)
	}
	return calls, nil
}

func (l *callLogSession) summary(first, closing vault.CallRecord) CallSummary {
	call := CallSummary{
		CallID: first.CallID, StartedAt: first.CreatedAt, App: first.Provider, Account: l.accounts[first.AccountID],
		AccountID: first.AccountID, Operation: first.OperationID, Method: first.Method, Host: first.Host,
		RequestBytes: first.RequestBytes, ClaimedAgent: first.ClaimedAgent, Outcome: OutcomeIncomplete,
	}
	var opened CallDetails
	_ = json.Unmarshal(first.Details, &opened)
	call.Path = opened.Path
	switch {
	case first.Event == vault.CallRefused:
		call.Outcome, call.Reason = OutcomeRefused, opened.Reason
	case closing.Event != "":
		var closed CallDetails
		_ = json.Unmarshal(closing.Details, &closed)
		call.Outcome, call.Status, call.Reason = closing.Event, closing.Status, closed.Reason
		call.DurationMS, call.ResponseBytes = closing.DurationMS, closing.ResponseBytes
	}
	return call
}

// statusMatcher reads --status: an HTTP status, a class such as 4xx, or an outcome.
func statusMatcher(status string) (func(CallSummary) bool, error) {
	status = strings.ToLower(strings.TrimSpace(status))
	switch {
	case status == "":
		return func(CallSummary) bool { return true }, nil
	case status == OutcomeFinished || status == OutcomeFailed || status == OutcomeRefused || status == OutcomeIncomplete:
		return func(c CallSummary) bool { return c.Outcome == status }, nil
	case len(status) == 3 && status[0] >= '1' && status[0] <= '5' && status[1:] == "xx":
		class := int(status[0] - '0')
		return func(c CallSummary) bool { return c.Status/100 == class }, nil
	}
	if code, err := strconv.Atoi(status); err == nil && code >= 100 && code <= 599 {
		return func(c CallSummary) bool { return c.Status == code }, nil
	}
	return nil, usageError("--status takes an HTTP status (404), a class (4xx) or finished, failed, refused, incomplete")
}

// FollowCallLog passes each new event to emit, in order, until ctx ends. Only app, account and agent filter it.
func (s *Service) FollowCallLog(ctx context.Context, f LogFilter, emit func(LoggedEvent) error) error {
	if f.Status != "" || !f.Since.IsZero() || !f.Until.IsZero() || f.Limit != 0 {
		return usageError("--follow takes only --app, --account and --agent")
	}
	l, err := s.openCallLog(ctx)
	if err != nil {
		return err
	}
	defer l.store.Close()
	q := l.query(f)
	q.Ascending = true
	if q.AfterID, err = l.store.LastCallID(ctx); err != nil {
		return vaultError(err)
	}
	for {
		var failed error
		err := l.store.CallEvents(ctx, q, func(r vault.CallRecord) bool {
			q.AfterID = r.ID
			if r.Event == vault.CallPurged {
				return true
			}
			failed = emit(l.event(r))
			return failed == nil
		})
		if failed != nil {
			return failed
		}
		if err != nil && ctx.Err() == nil {
			return vaultError(err)
		}
		if err := s.sleep(ctx, s.d.PollInterval); err != nil || ctx.Err() != nil {
			return nil
		}
	}
}

func (s *Service) sleep(ctx context.Context, d time.Duration) error {
	if s.d.Sleep != nil {
		return s.d.Sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ShowCall is one call with every event and its sealed details opened.
func (s *Service) ShowCall(ctx context.Context, callID string) (CallDetail, error) {
	l, err := s.openCallLog(ctx)
	if err != nil {
		return CallDetail{}, err
	}
	defer l.store.Close()
	detail := CallDetail{CallID: callID, Outcome: OutcomeIncomplete, Events: []LoggedEventDetail{}}
	if callID != "" {
		err = l.store.CallEvents(ctx, vault.CallQuery{CallID: callID, Ascending: true, WithDetails: true}, func(r vault.CallRecord) bool {
			detail.Events = append(detail.Events, LoggedEventDetail{LoggedEvent: l.event(r), Details: r.Details})
			if r.Event != vault.CallStarted {
				detail.Outcome = r.Event
			}
			return true
		})
	}
	if err != nil {
		return CallDetail{}, vaultError(err)
	}
	if len(detail.Events) == 0 {
		return CallDetail{}, &Error{Code: "unknown-call", Exit: ExitUsage, Message: "no call with that id is in the log; `addition log` lists them"}
	}
	return detail, nil
}

// LogVerification is the result of walking the call log's hash chain.
type LogVerification struct {
	OK   bool `json:"ok"`
	Rows int  `json:"rows"`
}

// VerifyCallLog walks the hash chain; it never prunes or writes anything.
func (s *Service) VerifyCallLog(ctx context.Context) (LogVerification, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return LogVerification{}, err
	}
	defer st.Close()
	rows, err := st.VerifyCallLog(ctx)
	if errors.Is(err, vault.ErrCallLogTampered) {
		return LogVerification{}, &Error{Code: "log-tampered", Exit: ExitInternal, Message: err.Error()}
	}
	if err != nil {
		return LogVerification{}, vaultError(err)
	}
	return LogVerification{OK: true, Rows: rows}, nil
}

// LogRetention is how many days calls are kept, and how many rows a change of it removed.
type LogRetention struct {
	Days    int    `json:"days"`
	Removed *int64 `json:"removed,omitempty"`
}

func (s *Service) CallLogRetention(ctx context.Context) (LogRetention, error) {
	l, err := s.openCallLog(ctx)
	if err != nil {
		return LogRetention{}, err
	}
	defer l.store.Close()
	days, err := l.store.CallLogRetention(ctx)
	if err != nil {
		return LogRetention{}, vaultError(err)
	}
	return LogRetention{Days: days}, nil
}

// SetCallLogRetention keeps calls for days and removes the ones already older.
func (s *Service) SetCallLogRetention(ctx context.Context, days int) (LogRetention, error) {
	if days < 1 || days > vault.MaxCallLogRetentionDays {
		return LogRetention{}, usageError(vault.ErrInvalidRetention.Error())
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return LogRetention{}, err
	}
	defer st.Close()
	removed, err := st.SetCallLogRetention(ctx, days)
	if err != nil {
		return LogRetention{}, vaultError(err)
	}
	return LogRetention{Days: days, Removed: &removed}, nil
}

// LogPurge reports how many rows a purge removed.
type LogPurge struct {
	Removed int64 `json:"removed"`
}

// PurgeCallLog removes the calls logged before the cut-off.
func (s *Service) PurgeCallLog(ctx context.Context, before time.Time) (LogPurge, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return LogPurge{}, err
	}
	defer st.Close()
	removed, err := st.PurgeCalls(ctx, before)
	if err != nil {
		return LogPurge{}, vaultError(err)
	}
	return LogPurge{Removed: removed}, nil
}

// LogExportOptions are the flags of `log export`.
type LogExportOptions struct {
	Output string
	Force  bool
}

// LogExport reports a written export; the file holds the sealed details in plaintext.
type LogExport struct {
	File      string `json:"file"`
	Events    int    `json:"events"`
	Plaintext bool   `json:"plaintext"`
	Notice    string `json:"notice"`
}

// ExportCallLog writes every event, oldest first and with its details opened, as JSON lines to a 0600 file.
func (s *Service) ExportCallLog(ctx context.Context, o LogExportOptions) (LogExport, error) {
	if !s.d.LocalFiles {
		return LogExport{}, &Error{Code: "bad-output", Exit: ExitUsage, Message: "this caller cannot write local files"}
	}
	if o.Output == "" || o.Output == "-" {
		return LogExport{}, usageError("log export needs -o <file>")
	}
	if err := outsideDataDir(s.d.Env, o.Output); err != nil {
		return LogExport{}, err
	}
	if !o.Force {
		if _, err := os.Lstat(o.Output); err == nil {
			return LogExport{}, &Error{Code: "file-exists", Exit: ExitUsage, Message: o.Output + " exists; pass --force to replace it"}
		}
	}
	l, err := s.openCallLog(ctx)
	if err != nil {
		return LogExport{}, err
	}
	defer l.store.Close()
	events := 0
	err = streamPrivateFile(o.Output, o.Force, func(w io.Writer) error {
		var encodeErr error
		err := l.store.CallEvents(ctx, vault.CallQuery{Ascending: true, WithDetails: true}, func(r vault.CallRecord) bool {
			events++
			encodeErr = writeJSON(w, LoggedEventDetail{LoggedEvent: l.event(r), Details: r.Details})
			return encodeErr == nil
		})
		if err != nil {
			return vaultError(err)
		}
		return encodeErr
	})
	if err != nil {
		return LogExport{}, err
	}
	file := o.Output
	if abs, err := filepath.Abs(o.Output); err == nil {
		file = abs
	}
	return LogExport{File: file, Events: events, Plaintext: true, Notice: fmt.Sprintf(
		"%s holds the request and response of every call in plaintext, but never a token; keep it private", file)}, nil
}

// streamPrivateFile has write fill a 0600 temp file beside path, then publishes it: without force by a hard
// link that never replaces a file, with force by a rename over it. Nothing is left behind on failure.
func streamPrivateFile(path string, force bool, write func(io.Writer) error) error {
	fail := func(err error) error {
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "writing " + path + ": " + err.Error()}
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".addition-*")
	if err != nil {
		return fail(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fail(err)
	}
	buffered := bufio.NewWriter(tmp)
	err = write(buffered)
	if err == nil {
		err = buffered.Flush()
	}
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		if typed, ok := errors.AsType[*Error](err); ok {
			return typed
		}
		return fail(err)
	}
	if force {
		if err := os.Rename(tmp.Name(), path); err != nil {
			return fail(err)
		}
		return nil
	}
	if err := os.Link(tmp.Name(), path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return &Error{Code: "file-exists", Exit: ExitUsage, Message: path + " exists; pass --force to replace it"}
		}
		return fail(err)
	}
	return nil
}

// ParseLogTime reads a --since, --until or --before value: RFC 3339, or a date meaning its midnight UTC.
func ParseLogTime(flag, value string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, value); err == nil {
		return t, nil
	}
	if t, err := time.Parse(time.DateOnly, value); err == nil {
		return t, nil
	}
	return time.Time{}, usageError(flag + " takes an RFC 3339 time (2026-11-20T09:00:00Z) or a date (2026-11-20)")
}
