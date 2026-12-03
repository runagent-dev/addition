package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// logRow is one call_log row as stored, read without addition.
type logRow struct {
	ID        int64
	CallID    string
	Event     string
	AccountID int64
	Provider  string
	Operation string
	Method    string
	Host      string
	Status    int
	Agent     string
}

func logRows(t *testing.T, home string) []logRow {
	t.Helper()
	rows, err := openRawDB(t, home).Query(`SELECT id, call_id, event, account_id, provider, operation_id, method, host, status, claimed_agent FROM call_log ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []logRow
	for rows.Next() {
		var r logRow
		if err := rows.Scan(&r.ID, &r.CallID, &r.Event, &r.AccountID, &r.Provider, &r.Operation, &r.Method, &r.Host, &r.Status, &r.Agent); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

// eventsByCall lists each call's event kinds in the order they were written.
func eventsByCall(rows []logRow) (order []string, events map[string][]string) {
	events = map[string][]string{}
	for _, r := range rows {
		if _, seen := events[r.CallID]; !seen {
			order = append(order, r.CallID)
		}
		events[r.CallID] = append(events[r.CallID], r.Event)
	}
	return order, events
}

// rawLogText is every value of every call_log row, as text.
func rawLogText(t *testing.T, home string) string {
	t.Helper()
	rows, err := openRawDB(t, home).Query(`SELECT * FROM call_log`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var all strings.Builder
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		for _, v := range vals {
			fmt.Fprintf(&all, "%v\n", v)
		}
	}
	return all.String()
}

func (c *callHarness) atTerminal() { c.deps.prompter = &scriptedPrompter{interactive: true} }

type loggedCall struct {
	CallID        string `json:"call_id"`
	StartedAt     string `json:"started_at"`
	Outcome       string `json:"outcome"`
	App           string `json:"app"`
	Account       string `json:"account"`
	Operation     string `json:"operation"`
	Method        string `json:"method"`
	Host          string `json:"host"`
	Path          string `json:"path"`
	Status        int    `json:"status"`
	Reason        string `json:"reason"`
	ResponseBytes int64  `json:"response_bytes"`
	ClaimedAgent  string `json:"claimed_agent"`
}

func (c *callHarness) logList(args ...string) []loggedCall {
	c.t.Helper()
	c.atTerminal()
	return decodeJSON[[]loggedCall](c.t, c.mustRun(append([]string{"log"}, args...)...))
}

type recordedBody struct {
	Text      string `json:"text"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	Truncated bool   `json:"truncated"`
	ToFile    bool   `json:"to_file"`
}

type shownEvent struct {
	Event             string `json:"event"`
	Status            int    `json:"status"`
	ResponseTruncated bool   `json:"response_truncated"`
	ClaimedAgent      string `json:"claimed_agent"`
	Details           struct {
		Path            string              `json:"path"`
		Query           string              `json:"query"`
		RequestHeaders  map[string][]string `json:"request_headers"`
		RequestBody     *recordedBody       `json:"request_body"`
		ResponseHeaders map[string][]string `json:"response_headers"`
		ResponseBody    *recordedBody       `json:"response_body"`
		Cwd             string              `json:"cwd"`
		ParentProcess   string              `json:"parent_process"`
		ParentPID       int                 `json:"parent_pid"`
		Reason          string              `json:"reason"`
		Attempts        []int               `json:"attempts"`
	} `json:"details"`
}

type shownCall struct {
	CallID  string       `json:"call_id"`
	Outcome string       `json:"outcome"`
	Events  []shownEvent `json:"events"`
}

func (c *callHarness) logShow(callID string) shownCall {
	c.t.Helper()
	c.atTerminal()
	return decodeJSON[shownCall](c.t, c.mustRun("log", "show", callID))
}

// lastCallID is the call_id of the newest call_log row.
func (c *callHarness) lastCallID() string {
	c.t.Helper()
	rows := logRows(c.t, c.home)
	if len(rows) == 0 {
		c.t.Fatal("the call log is empty")
	}
	return rows[len(rows)-1].CallID
}

func TestEveryKindOfAttemptLeavesItsEvents(t *testing.T) {
	cases := map[string]struct {
		handler func(n int, w http.ResponseWriter, r *http.Request)
		target  func(c *callHarness) string
		timeout time.Duration
		exit    int
		events  []string
		outcome string
		status  int
	}{
		"success":       {handler: jsonBody(`{"ok":true}`), exit: ExitOK, events: []string{"started", "finished"}, outcome: "finished", status: 200},
		"4xx":           {handler: status(404, `{"error":"nope"}`), exit: ExitUpstreamClient, events: []string{"started", "finished"}, outcome: "finished", status: 404},
		"5xx":           {handler: status(503, `busy`), exit: ExitUpstreamServer, events: []string{"started", "finished"}, outcome: "finished", status: 503},
		"network error": {handler: dropConnection, exit: ExitUpstreamServer, events: []string{"started", "failed"}, outcome: "failed"},
		"timeout":       {handler: hang, timeout: 50 * time.Millisecond, exit: anyFailure, events: []string{"started", "failed"}, outcome: "failed"},
		"refusal": {target: func(c *callHarness) string { return c.evil.url("/gmail/v1/users/me/profile") },
			exit: ExitUsage, events: []string{"refused"}, outcome: "refused"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newParallelCallHarness(t)
			if tc.handler != nil {
				c.api.respond(tc.handler)
			}
			if tc.timeout > 0 {
				c.deps.httpClient = &http.Client{Transport: c.transport, Timeout: tc.timeout}
			}
			target := "/gmail/v1/users/me/profile"
			if tc.target != nil {
				target = tc.target(c)
			}
			if r := c.call("GET", target); r.code != tc.exit && (tc.exit != anyFailure || r.code == ExitOK) {
				t.Fatalf("exit = %d, want %d\nstderr: %s", r.code, tc.exit, r.stderr)
			}
			order, events := eventsByCall(logRows(t, c.home))
			if len(order) != 1 || strings.Join(events[order[0]], ",") != strings.Join(tc.events, ",") {
				t.Fatalf("events = %v, want one call with %v", events, tc.events)
			}
			listed := c.logList()
			if len(listed) != 1 || listed[0].Outcome != tc.outcome || listed[0].Status != tc.status || listed[0].App != "gmail" {
				t.Errorf("log = %+v, want one gmail call, outcome %s, status %d", listed, tc.outcome, tc.status)
			}
		})
	}
}

// anyFailure accepts any non-zero exit.
const anyFailure = -1

func dropConnection(_ int, w http.ResponseWriter, _ *http.Request) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

func hang(_ int, _ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

func TestStartedIsCommittedBeforeTheRequestLeaves(t *testing.T) {
	c := newCallHarness(t)
	var seenBeforeAnswer []string
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		_, events := eventsByCall(logRows(t, c.home))
		for _, e := range events {
			seenBeforeAnswer = append(seenBeforeAnswer, strings.Join(e, ","))
		}
		jsonBody(`{}`)(n, w, r)
	})
	c.call("GET", "/gmail/v1/users/me/profile")
	if strings.Join(seenBeforeAnswer, ";") != "started" {
		t.Errorf("while the provider answered, the log held %v; want one started event", seenBeforeAnswer)
	}
}

func TestACallIsNotSentWhenItsStartCannotBeLogged(t *testing.T) {
	failures := map[string]func(c *callHarness) (undo func()){
		"write refused": func(c *callHarness) func() {
			rawExec(t, c.home, `CREATE TRIGGER no_log BEFORE INSERT ON call_log BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
			return func() {}
		},
		"writer lock held past the deadline": func(c *callHarness) func() {
			saved := auditTimeout
			auditTimeout = 50 * time.Millisecond
			conn, err := openRawDB(t, c.home).Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			c.deps.beforeCallLog = func() {
				if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
					t.Error(err)
				}
			}
			return func() {
				auditTimeout = saved
				_, _ = conn.ExecContext(context.Background(), `ROLLBACK`)
				_ = conn.Close()
			}
		},
	}
	for name, fail := range failures {
		t.Run(name, func(t *testing.T) {
			c := newParallelCallHarness(t)
			undo := fail(c)
			r := c.call("GET", "/gmail/v1/users/me/profile")
			undo()
			c.wantError(r, ExitInternal, "log-unavailable")
			if n := len(c.api.requests()); n != 0 {
				t.Errorf("the provider received %d requests, want none", n)
			}
		})
	}
}

// Invariant 6: the log guards the API request, never the token refresh before it.
func TestAnUnloggableCallStillCommitsTheRefreshItNeeded(t *testing.T) {
	c := newCallHarness(t)
	c.expireToken()
	rawExec(t, c.home, `CREATE TRIGGER no_log BEFORE INSERT ON call_log BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	c.wantError(c.call("GET", "/gmail/v1/users/me/profile"), ExitInternal, "log-unavailable")
	if n := len(c.google.refreshes); n != 1 {
		t.Fatalf("refreshes = %d, want 1", n)
	}
	rawExec(t, c.home, `DROP TRIGGER no_log`)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	if n := len(c.google.refreshes); n != 1 {
		t.Errorf("refreshes = %d after the next call, want the committed one reused", n)
	}
}

func TestTheLogNeverHoldsAToken(t *testing.T) {
	c := newCallHarness(t)
	c.expireToken()
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		w.Header().Set("X-Echo", token)
		status(400, `{"error":"bad token `+token+`"}`, "Content-Type", "application/json")(n, w, r)
	})
	c.call("GET", "/gmail/v1/users/me/profile", "--query", "q=x")
	c.api.respond(requireToken("never-valid"))
	c.call("GET", "/gmail/v1/users/me/profile")
	c.api.respond(jsonBody(`{"ok":true}`))
	c.call("POST", "/gmail/v1/users/me/messages/send", "--data", `{"raw":"aGk="}`)

	export := filepath.Join(privateTempDir(t), "log.jsonl")
	c.atTerminal()
	c.mustRun("log", "export", "-o", export)
	exported, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	c.google.mu.Lock()
	tokens := append([]string{fakeAccessToken, fakeRefreshToken, refreshedAccessPrefix}, c.google.issued...)
	c.google.mu.Unlock()
	raw := rawLogText(t, c.home)
	for _, token := range tokens {
		if strings.Contains(raw, token) {
			t.Errorf("a call_log row holds token %q", token)
		}
		if strings.Contains(string(exported), token) {
			t.Errorf("the export file holds token %q", token)
		}
	}
	for _, call := range c.logList() {
		for _, e := range c.logShow(call.CallID).Events {
			if _, ok := e.Details.RequestHeaders["Authorization"]; ok {
				t.Errorf("call %s recorded an Authorization header", call.CallID)
			}
		}
	}
	if !strings.Contains(string(exported), "bad token") {
		t.Errorf("the export lacks the scrubbed response body: %s", exported)
	}
}

func TestShowHasTheRequestAsSentAndTheResponse(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(status(200, `{"id":"m1"}`, "Content-Type", "application/json", "X-Request-Id", "r-1"))
	c.mustRun("call", "gmail", "POST", "/gmail/v1/users/me/messages/send", "--query", "alt=json", "-H", "X-Trace: t-9", "--data", `{"raw":"aGk="}`)
	shown := c.logShow(c.lastCallID())
	if shown.Outcome != "finished" || len(shown.Events) != 2 {
		t.Fatalf("show = %+v", shown)
	}
	started, finished := shown.Events[0].Details, shown.Events[1].Details
	if started.Path != "/gmail/v1/users/me/messages/send" || started.Query != "alt=json" {
		t.Errorf("path %q query %q", started.Path, started.Query)
	}
	if got := started.RequestHeaders["X-Trace"]; len(got) != 1 || got[0] != "t-9" {
		t.Errorf("request headers = %v", started.RequestHeaders)
	}
	if started.RequestBody == nil || started.RequestBody.Text != `{"raw":"aGk="}` {
		t.Errorf("request body = %+v", started.RequestBody)
	}
	if finished.ResponseBody == nil || finished.ResponseBody.Text != `{"id":"m1"}` || finished.ResponseHeaders["X-Request-Id"][0] != "r-1" {
		t.Errorf("response = %+v / %v", finished.ResponseBody, finished.ResponseHeaders)
	}
	if shown.Events[1].Status != 200 {
		t.Errorf("finished status = %d", shown.Events[1].Status)
	}
	if rows := logRows(t, c.home); rows[0].Operation != "gmail.users.messages.send" || rows[0].Host != c.api.host() || rows[0].Method != "POST" {
		t.Errorf("plain columns = %+v, want the operation, host and method", rows[0])
	}
}

func TestLargeBodiesAreCappedAndSavedBodiesOnlyHashed(t *testing.T) {
	c := newParallelCallHarness(t)
	big := `"` + strings.Repeat("a", 3<<19) + `"`
	c.api.respond(jsonBody(big))
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	finished := c.logShow(c.lastCallID()).Events[1]
	if !finished.ResponseTruncated || !finished.Details.ResponseBody.Truncated || len(finished.Details.ResponseBody.Text) != 1<<20 {
		t.Errorf("a %d-byte body was recorded with %d bytes, truncated %v", len(big), len(finished.Details.ResponseBody.Text), finished.ResponseTruncated)
	}

	c.api.respond(status(200, "\x89PNG binary", "Content-Type", "image/png"))
	out := filepath.Join(privateTempDir(t), "img.png")
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile", "-o", out)
	body := c.logShow(c.lastCallID()).Events[1].Details.ResponseBody
	if body == nil || !body.ToFile || body.Text != "" || body.Bytes != int64(len("\x89PNG binary")) || body.SHA256 != sha([]byte("\x89PNG binary")) {
		t.Errorf("an -o body was recorded as %+v, want its size and sha256 only", body)
	}
}

func TestAgentIsClaimedAndTheCallerObserved(t *testing.T) {
	c := newCallHarness(t)
	t.Setenv("ADDITION_AGENT", "claude-code")
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	if rows := logRows(t, c.home); rows[0].Agent != "claude-code" {
		t.Errorf("claimed agent = %q", rows[0].Agent)
	}
	started := c.logShow(c.lastCallID()).Events[0]
	wd, _ := os.Getwd()
	if started.ClaimedAgent != "claude-code" || started.Details.Cwd != wd || started.Details.ParentPID != os.Getppid() {
		t.Errorf("started = %+v, want the claimed agent, cwd %s and parent pid %d", started, wd, os.Getppid())
	}
}

func TestLogFilters(t *testing.T) {
	c := newCallHarness(t)
	drive := c.attachApp("google-drive", "work", workSubject)
	drive.respond(jsonBody(`{}`))
	t.Setenv("ADDITION_AGENT", "agent-a")
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.clock.Advance(time.Hour)
	t.Setenv("ADDITION_AGENT", "agent-b")
	c.mustRun("call", "google-drive", "GET", "/drive/v3/files")
	c.api.respond(status(404, `{}`))
	c.call("GET", "/gmail/v1/users/me/labels")

	cases := map[string]struct {
		args []string
		want int
	}{
		"all":         {nil, 3},
		"app":         {[]string{"--app", "gmail"}, 2},
		"account":     {[]string{"--account", "google-drive:work"}, 1},
		"status code": {[]string{"--status", "404"}, 1},
		"status 2xx":  {[]string{"--status", "2xx"}, 2},
		"agent":       {[]string{"--agent", "agent-a"}, 1},
		"since":       {[]string{"--since", c.clock.Now().Add(-time.Minute).Format(time.RFC3339)}, 2},
		"until":       {[]string{"--until", c.clock.Now().Add(-time.Minute).Format(time.RFC3339)}, 1},
		"limit":       {[]string{"--limit", "1"}, 1},
	}
	for name, tc := range cases {
		if got := c.logList(tc.args...); len(got) != tc.want {
			t.Errorf("%s: %d calls, want %d: %+v", name, len(got), tc.want, got)
		}
	}
	if newest := c.logList(); newest[0].Status != 404 || newest[2].App != "gmail" {
		t.Errorf("the list is not newest first: %+v", newest)
	}
}

func TestFollowPrintsNewEventsUntilCancelled(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	ctx, cancel := context.WithCancel(context.Background())
	polls := 0
	c.deps.sleep = func(ctx context.Context, _ time.Duration) error {
		polls++
		switch polls {
		case 1:
			c.run("call", "gmail", "GET", "/gmail/v1/users/me/profile")
		case 3:
			cancel()
		}
		return ctx.Err()
	}
	c.atTerminal()
	r := c.runContext(ctx, nil, "log", "--follow")
	if r.code != ExitOK {
		t.Fatalf("follow: exit %d\n%s", r.code, r.stderr)
	}
	lines := strings.Split(strings.TrimSpace(r.stdout), "\n")
	var events []string
	for _, line := range lines {
		var e struct{ Event string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("not a JSON line: %q", line)
		}
		events = append(events, e.Event)
	}
	if strings.Join(events, ",") != "started,finished" {
		t.Errorf("follow printed %v, want only the new call's started and finished", events)
	}
}

func TestLogNeedsAPersonAtATerminal(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	export := filepath.Join(privateTempDir(t), "log.jsonl")
	commands := [][]string{
		{"log"}, {"log", "--follow"}, {"log", "show", c.lastCallID()}, {"log", "verify"},
		{"log", "retention"}, {"log", "retention", "set", "30"}, {"log", "purge", "--before", "2026-01-01"},
		{"log", "export", "-o", export},
	}
	for _, p := range []secretPrompter{nil, &scriptedPrompter{}} {
		c.deps.prompter = p
		for _, args := range commands {
			c.wantError(c.run(args...), ExitPolicyDenied, "human-only")
		}
	}
	if _, err := os.Stat(export); !os.IsNotExist(err) {
		t.Errorf("a refused export wrote its file: %v", err)
	}
}

func TestVerifyPurgeAndRetention(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.clock.Advance(48 * time.Hour)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.atTerminal()
	if v := decodeSummary(t, c.mustRun("log", "verify").stdout); v["ok"] != true || v["rows"] != float64(4) {
		t.Errorf("verify = %v", v)
	}
	if v := decodeSummary(t, c.mustRun("log", "retention").stdout); v["days"] != float64(90) {
		t.Errorf("retention = %v", v)
	}
	purged := decodeSummary(t, c.mustRun("log", "purge", "--before", c.clock.Now().Add(-24*time.Hour).Format(time.RFC3339)).stdout)
	if purged["removed"] != float64(2) {
		t.Errorf("purge = %v, want the first call's 2 rows removed", purged)
	}
	if v := decodeSummary(t, c.mustRun("log", "verify").stdout); v["ok"] != true {
		t.Errorf("verify after purge = %v", v)
	}
	if got := c.logList(); len(got) != 1 {
		t.Errorf("log after purge lists %d calls, want 1", len(got))
	}

	c.atTerminal()
	if v := decodeSummary(t, c.mustRun("log", "retention", "set", "1").stdout); v["days"] != float64(1) {
		t.Errorf("retention set = %v", v)
	}
	c.wantError(c.run("log", "retention", "set", "0"), ExitUsage, "usage")
	c.clock.Advance(72 * time.Hour)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	if got := c.logList(); len(got) != 1 {
		t.Errorf("calls older than the 1-day retention were kept: %+v", got)
	}
	c.atTerminal()
	c.mustRun("log", "verify")

	rawExec(t, c.home, `UPDATE call_log SET status = 500 WHERE event = 'finished'`)
	c.atTerminal()
	c.wantError(c.run("log", "verify"), ExitInternal, "log-tampered")
}

func TestExportIsPrivateAndNeverReplacesAFileUnlessForced(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	export := filepath.Join(privateTempDir(t), "log.jsonl")
	c.atTerminal()
	summary := decodeSummary(t, c.mustRun("log", "export", "-o", export).stdout)
	if summary["events"] != float64(2) || summary["plaintext"] != true {
		t.Errorf("summary = %v, want 2 events and the plaintext warning", summary)
	}
	info, err := os.Stat(export)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("export file: %v, mode %v", err, info.Mode())
	}
	data, _ := os.ReadFile(export)
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 2 || !strings.Contains(lines[0], `"/gmail/v1/users/me/profile"`) {
		t.Errorf("export = %s", data)
	}
	c.atTerminal()
	c.wantError(c.run("log", "export", "-o", export), ExitUsage, "file-exists")
	c.atTerminal()
	c.mustRun("log", "export", "-o", export, "--force")
	c.atTerminal()
	c.wantError(c.run("log", "show", "no-such-call"), ExitUsage, "unknown-call")
}

func TestConcurrentCallsKeepOneValidChain(t *testing.T) {
	c := newCallHarness(t)
	var wg sync.WaitGroup
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 5 {
				if r := c.run("call", "gmail", "GET", "/gmail/v1/users/me/profile"); r.code != ExitOK {
					t.Errorf("call: exit %d %s", r.code, r.stderr)
				}
			}
		}()
	}
	wg.Wait()
	c.atTerminal()
	if v := decodeSummary(t, c.mustRun("log", "verify").stdout); v["ok"] != true || v["rows"] != float64(20) {
		t.Errorf("verify = %v, want 20 rows in a valid chain", v)
	}
	_, events := eventsByCall(logRows(t, c.home))
	for id, e := range events {
		if strings.Join(e, ",") != "started,finished" {
			t.Errorf("call %s has events %v", id, e)
		}
	}
}
