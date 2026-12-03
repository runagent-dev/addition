package service

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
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
	// Before, when set, lists only calls older than this cursor, which a LogPage's Next gives; Seen is that
	// page's Newest.
	Before, Seen int64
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
	// DetailsWithheld marks an event stored without details, because the vault's credentials could not be read to scrub them.
	DetailsWithheld bool `json:"details_withheld,omitempty"`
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
	// Client names the broker client the call was made for.
	Client string `json:"client,omitempty"`
	// Attempts is how many attempts the call made, when it made more than none.
	Attempts int `json:"attempts,omitempty"`
	// StartPurged marks a call whose started row a purge removed; it is described from its closing row.
	StartPurged bool `json:"start_purged,omitempty"`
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
	// expired is the last row past the retention that is still stored, because this session may not prune it.
	expired int64
}

func (s *Service) openCallLog(ctx context.Context) (*callLogSession, error) {
	st, err := s.openForReading(ctx)
	if err != nil {
		return nil, err
	}
	l := &callLogSession{store: st}
	if s.d.ReadOnly {
		if l.expired, err = st.ExpiredCallsThrough(ctx); err != nil {
			_ = st.Close()
			return nil, vaultError(err)
		}
	} else {
		if err := pruneExpiredCalls(ctx, st); err != nil {
			_ = st.Close()
			return nil, err
		}
		// Rows from before summaries are summarised now, so later listings need not open their details.
		_, _ = st.BackfillCallSummaries(ctx, summarizeDetails)
	}
	if err := l.loadAccounts(ctx); err != nil {
		_ = st.Close()
		return nil, err
	}
	return l, nil
}

// pruneExpiredCalls applies the retention. A busy or tampered log is not pruned now; reading it still works,
// and `log verify` reports a tamper.
func pruneExpiredCalls(ctx context.Context, st *vault.Store) error {
	if _, err := st.PruneCalls(ctx); err != nil && !errors.Is(err, vault.ErrBusy) && !errors.Is(err, vault.ErrCallLogTampered) {
		return vaultError(err)
	}
	return nil
}

// loadAccounts names the accounts as they are now, so one connected or re-created since is found.
func (l *callLogSession) loadAccounts(ctx context.Context) error {
	accts, err := l.store.ListAccounts(ctx, "")
	if err != nil {
		return vaultError(err)
	}
	l.accounts = map[int64]string{}
	for _, a := range accts {
		l.accounts[a.ID] = a.Provider + ":" + a.Alias
	}
	return nil
}

// logError reports a tampered call log as such, and any other vault failure as usual.
func logError(err error) *Error {
	if _, partial := errors.AsType[*vault.PurgeStoppedError](err); partial && errors.Is(err, vault.ErrCallLogTampered) {
		return &Error{Code: "log-tampered", Exit: ExitInternal, Message: err.Error()}
	}
	if errors.Is(err, vault.ErrCallLogTampered) {
		return &Error{Code: "log-tampered", Exit: ExitInternal, Message: err.Error() + "; nothing was removed"}
	}
	return vaultError(err)
}

func (l *callLogSession) event(r vault.CallRecord) LoggedEvent {
	return LoggedEvent{
		ID: r.ID, CallID: r.CallID, Event: r.Event, At: r.CreatedAt, App: r.Provider, Account: l.accounts[r.AccountID],
		AccountID: r.AccountID, Operation: r.OperationID, Method: r.Method, Host: r.Host, Status: r.Status,
		DurationMS: r.DurationMS, RequestBytes: r.RequestBytes, ResponseBytes: r.ResponseBytes,
		RequestTruncated: r.RequestTruncated, ResponseTruncated: r.ResponseTruncated, ClaimedAgent: r.ClaimedAgent,
		PurgedRows: r.PurgedRows, DetailsWithheld: r.DetailsWithheld,
	}
}

// query turns the filter's app, account and agent into a vault query.
func (l *callLogSession) query(f LogFilter) vault.CallQuery {
	return vault.CallQuery{Provider: f.App, Account: f.Account, Agent: f.Agent, Since: f.Since, Until: f.Until, BeforeID: f.Before, AfterID: l.expired}
}

// CallLog lists calls newest first.
func (s *Service) CallLog(ctx context.Context, f LogFilter) ([]CallSummary, error) {
	page, err := s.CallLogPage(ctx, f)
	return page.Calls, err
}

// LogPage is one page of calls, newest first; Next is the cursor of the page after it, 0 when there is none,
// and Newest the last row the log held when the page was read.
type LogPage struct {
	Calls        []CallSummary
	Next, Newest int64
}

// CallLogPage lists up to the filter's limit of calls older than its cursor, and the cursor after them.
func (s *Service) CallLogPage(ctx context.Context, f LogFilter) (LogPage, error) {
	matches, err := statusMatcher(f.Status)
	if err != nil {
		return LogPage{}, err
	}
	limit := f.Limit
	if limit <= 0 {
		limit = DefaultLogLimit
	}
	l, err := s.openCallLog(ctx)
	if err != nil {
		return LogPage{}, err
	}
	defer l.store.Close()
	q := l.query(f)
	q.Events = []string{vault.CallStarted, vault.CallRefused, vault.CallFinished, vault.CallFailed}
	var page LogPage
	err = l.store.ReadCallLog(ctx, func(v vault.CallLogView) error {
		var late []listedCall
		var err error
		if f.Before > 0 && f.Seen > 0 {
			if late, err = l.closedAfterTheirStartWasPurged(ctx, v, f, matches); err != nil {
				return err
			}
		}
		// Late calls take places on this page; at least one older call keeps the cursor moving.
		room := max(limit-len(late), 1)
		calls, err := l.listCalls(ctx, v, q, matches, room+1)
		if err != nil {
			return err
		}
		if len(calls) > room {
			calls = calls[:room]
			page.Next = calls[room-1].rowID
		}
		if page.Newest, err = v.LastCallID(ctx); err != nil {
			return err
		}
		calls = append(late, calls...)
		page.Calls = make([]CallSummary, len(calls))
		for i, call := range calls {
			if err := openDetails(ctx, v, &call, s.hooks); err != nil {
				return err
			}
			page.Calls[i] = call.CallSummary
		}
		return nil
	})
	if err != nil {
		return LogPage{}, vaultError(err)
	}
	return page, nil
}

// listCalls picks up to limit calls, newest first, from plain columns only. A closing row whose call still
// has its start is listed with that start; one whose start was purged is listed on its own.
func (l *callLogSession) listCalls(ctx context.Context, v vault.CallLogView, q vault.CallQuery, matches func(CallSummary) bool, limit int) ([]listedCall, error) {
	var calls []listedCall
	var lookupErr error
	err := v.CallEvents(ctx, q, func(r vault.CallRecord) bool {
		var call listedCall
		switch r.Event {
		case vault.CallStarted:
			var closing vault.CallRecord
			if closing, _, lookupErr = v.ClosingCall(ctx, r.CallID); lookupErr != nil {
				return false
			}
			call = l.summary(r, closing)
		case vault.CallRefused:
			call = l.summary(r, vault.CallRecord{})
		default:
			started, err := v.HasStart(ctx, r.CallID)
			if lookupErr = err; err != nil || started {
				return err == nil
			}
			call = l.orphan(r)
		}
		if matches(call.CallSummary) {
			calls = append(calls, call)
		}
		return len(calls) < limit
	})
	return calls, errors.Join(err, lookupErr)
}

// closedAfterTheirStartWasPurged lists the calls that closed since the previous page and have no start left:
// a purge between the pages moved each from below the cursor to its closing row above it.
func (l *callLogSession) closedAfterTheirStartWasPurged(ctx context.Context, v vault.CallLogView, f LogFilter, matches func(CallSummary) bool) ([]listedCall, error) {
	q := l.query(f)
	q.BeforeID, q.AfterID = 0, max(f.Seen, l.expired)
	q.Events = []string{vault.CallFinished, vault.CallFailed}
	return l.listCalls(ctx, v, q, matches, math.MaxInt)
}

// orphan describes a call whose started row a purge removed, from its closing row alone.
func (l *callLogSession) orphan(closing vault.CallRecord) listedCall {
	call := l.summary(vault.CallRecord{CallID: closing.CallID, CreatedAt: closing.CreatedAt, Provider: closing.Provider,
		AccountID: closing.AccountID, OperationID: closing.OperationID, Method: closing.Method, Host: closing.Host,
		ClaimedAgent: closing.ClaimedAgent, Event: vault.CallStarted}, closing)
	call.firstID, call.rowID, call.StartPurged = 0, closing.ID, true
	return call
}

// listedCall is a call to list and the rows whose sealed details complete it.
type listedCall struct {
	CallSummary
	firstID, closingID int64
	// rowID is the row the call was listed from, the cursor for the calls after it.
	rowID int64
}

// summary describes a call from its plain columns: the call's first row (started or refused) and its closing row.
func (l *callLogSession) summary(first, closing vault.CallRecord) listedCall {
	call := listedCall{firstID: first.ID, closingID: closing.ID, rowID: first.ID, CallSummary: CallSummary{
		CallID: first.CallID, StartedAt: first.CreatedAt, App: first.Provider, Account: l.accounts[first.AccountID],
		AccountID: first.AccountID, Operation: first.OperationID, Method: first.Method, Host: first.Host,
		RequestBytes: first.RequestBytes, ClaimedAgent: first.ClaimedAgent, Outcome: OutcomeIncomplete,
	}}
	switch {
	case first.Event == vault.CallRefused:
		call.Outcome = OutcomeRefused
	case closing.Event != "":
		call.Outcome, call.Status = closing.Event, closing.Status
		call.DurationMS, call.ResponseBytes = closing.DurationMS, closing.ResponseBytes
	}
	return call
}

// openDetails adds what only the sealed details hold: the path, and why a call was refused or failed.
func openDetails(ctx context.Context, v vault.CallLogView, call *listedCall, hooks testHooks) error {
	for _, id := range []int64{call.firstID, call.closingID} {
		if id == 0 {
			continue
		}
		raw, found, err := v.CallSummary(ctx, id)
		if err == nil && !found {
			// A row from before summaries, not backfilled yet: derive its summary here, writing nothing.
			hooks.count(hooks.detailsOpened)
			var details []byte
			details, err = v.CallDetails(ctx, id)
			raw = summarizeDetails(details)
		}
		if err != nil {
			return err
		}
		var sum eventSummary
		_ = json.Unmarshal(raw, &sum)
		if sum.Path != "" {
			call.Path = sum.Path
		}
		if sum.Reason != "" {
			call.Reason = sum.Reason
		}
		call.Attempts = max(call.Attempts, sum.Attempts)
		if sum.Client != "" {
			call.Client = sum.Client
		}
	}
	return nil
}

// eventSummary is what a listing shows of one event's sealed details, sealed beside them when it is logged.
type eventSummary struct {
	Path     string `json:"path,omitempty"`
	Reason   string `json:"reason,omitempty"`
	Attempts int    `json:"attempts,omitempty"`
	Client   string `json:"client,omitempty"`
}

func summarize(d CallDetails) []byte {
	sum := eventSummary{Path: d.Path, Reason: d.Reason, Attempts: len(d.Attempts)}
	if d.Client != nil {
		sum.Client = d.Client.Name
	}
	raw, _ := json.Marshal(sum)
	return raw
}

// summarizeDetails is summarize over a row's stored details.
func summarizeDetails(details []byte) []byte {
	var d CallDetails
	_ = json.Unmarshal(details, &d)
	return summarize(d)
}

// ValidLogStatus reports whether status is one a log filter takes.
func ValidLogStatus(status string) bool {
	_, err := statusMatcher(status)
	return err == nil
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

// FollowCallLog passes each new event to emit, in order, until ctx ends; ending that way, at any point, is
// not an error. Only app, account and agent filter it.
func (s *Service) FollowCallLog(ctx context.Context, f LogFilter, emit func(LoggedEvent) error) error {
	if f.Status != "" || !f.Since.IsZero() || !f.Until.IsZero() || f.Limit != 0 || f.Before != 0 || f.Seen != 0 {
		return usageError("--follow takes only --app, --account and --agent")
	}
	if err := s.follow(ctx, f, emit); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

func (s *Service) follow(ctx context.Context, f LogFilter, emit func(LoggedEvent) error) error {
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
		if err := l.loadAccounts(ctx); err != nil {
			return err
		}
		after := q.AfterID
		q = l.query(f)
		q.Ascending, q.AfterID = true, after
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
		err = l.store.CallEvents(ctx, vault.CallQuery{CallID: callID, AfterID: l.expired, Ascending: true, WithDetails: true}, func(r vault.CallRecord) bool {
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

// LastCallLogRow is the id of the newest call_log row, 0 for an empty log; it only grows as calls are logged.
func (s *Service) LastCallLogRow(ctx context.Context) (int64, error) {
	st, err := s.openForReading(ctx)
	if err != nil {
		return 0, err
	}
	defer st.Close()
	id, err := st.LastCallID(ctx)
	if err != nil {
		return 0, vaultError(err)
	}
	return id, nil
}

// LogVerification is the result of walking the call log's hash chain.
type LogVerification struct {
	OK   bool `json:"ok"`
	Rows int  `json:"rows"`
}

// VerifyCallLog walks the hash chain; it never prunes or writes anything.
func (s *Service) VerifyCallLog(ctx context.Context) (LogVerification, error) {
	st, err := s.openForReading(ctx)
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
		return LogRetention{}, logError(err)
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
		return LogPurge{}, logError(err)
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
	dir, name, err := s.exportDir(o.Output)
	if err != nil {
		return LogExport{}, err
	}
	defer dir.Close()
	if _, err := dir.Lstat(name); err == nil && !o.Force {
		return LogExport{}, &Error{Code: "file-exists", Exit: ExitUsage, Message: o.Output + " exists; pass --force to replace it"}
	}
	l, err := s.openCallLog(ctx)
	if err != nil {
		return LogExport{}, err
	}
	defer l.store.Close()
	events := 0
	err = writeInRoot(dir, name, o.Force, s.d.LinkInDirectory, func(w io.Writer) error {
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

// exportDir opens the directory path names as a root, then refuses it when that opened directory is the data
// dir or any directory under it, so no link or swap made before or after the check can redirect the write.
func (s *Service) exportDir(path string) (*os.Root, string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, "", badOutput("bad-output", "cannot resolve %s", path)
	}
	name := filepath.Base(abs)
	if name == "." || name == ".." || name == string(filepath.Separator) {
		return nil, "", badOutput("bad-output", "%s is not a file name", abs)
	}
	root, err := os.OpenRoot(filepath.Dir(abs))
	if err != nil {
		return nil, "", badOutput("bad-output", "cannot open the directory of %s: %v", abs, err)
	}
	if inDataDir(s.d.Env, root) {
		_ = root.Close()
		return nil, "", badOutput("bad-output", "the file cannot go in addition's data dir; write it somewhere else")
	}
	return root, name, nil
}

// inDataDir reports whether root is the data dir or a directory inside it; the data dir is small to walk.
func inDataDir(env vault.Env, root *os.Root) bool {
	opened, err := root.Stat(".")
	if err != nil {
		return true
	}
	home, err := vault.ResolveHome(env)
	if err != nil {
		return false
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	found := false
	_ = filepath.WalkDir(home, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || !d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && os.SameFile(info, opened) {
			found = true
			return filepath.SkipAll
		}
		return nil
	})
	return found
}

// writeInRoot has write fill a 0600 temp file in dir, then publishes it as name: without force by a link
// that never replaces a file, with force by a rename over it. Nothing is left behind on failure.
func writeInRoot(dir *os.Root, name string, force bool, link func(dir *os.Root, oldName, newName string) error, write func(io.Writer) error) error {
	fail := func(err error) error {
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "writing " + name + ": " + err.Error()}
	}
	var tmp *os.File
	var tmpName string
	for range 10 {
		tmpName = ".addition-" + randomSuffix() + ".part"
		f, err := dir.OpenFile(tmpName, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return fail(err)
		}
		tmp = f
		break
	}
	if tmp == nil {
		return fail(errors.New("no free temporary name"))
	}
	defer func() { _ = dir.Remove(tmpName) }()
	buffered := bufio.NewWriter(tmp)
	err := write(buffered)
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
		if err := dir.Rename(tmpName, name); err != nil {
			return fail(err)
		}
		return nil
	}
	if err := link(dir, tmpName, name); err != nil {
		if errors.Is(err, os.ErrExist) {
			return &Error{Code: "file-exists", Exit: ExitUsage, Message: name + " exists; pass --force to replace it"}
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
