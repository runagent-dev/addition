package uiserver_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
)

// logFixture is the fixture's vault with a UI server and a signed-in browser, to which calls are logged as
// another addition process would log them.
type logFixture struct {
	*fixture
	srv     *httptest.Server
	b       *browser
	account int64
}

func newLogFixture(t *testing.T, tweaks ...func(*uiserver.Config)) *logFixture {
	t.Helper()
	l := &logFixture{fixture: newFixture(t)}
	st := l.store()
	defer st.Close()
	acct, err := st.GetAccount(context.Background(), "gmail", "work")
	if err != nil {
		t.Fatal(err)
	}
	l.account = acct.ID
	l.srv = l.serve(l.config(tweaks...), false)
	l.b = newBrowser(t, l.srv)
	l.b.login(l.code())
	return l
}

// loggedCall is one call to write to the log: its first row, and a closing row unless closing is empty.
type loggedCall struct {
	id, app, agent, closing, path string
	status                        int
	refused                       bool
	account                       int64
	response                      *service.RecordedBody
	request                       service.CallDetails
}

// log appends call's rows from a second vault handle, as an `addition call` in another process does.
func (l *logFixture) log(call loggedCall) {
	l.t.Helper()
	st := l.store()
	defer st.Close()
	if call.app == "" {
		call.app = "gmail"
	}
	if call.path == "" {
		call.path = "/gmail/v1/users/me/messages"
	}
	first := call.request
	first.Path, first.Cwd, first.ParentProcess, first.ParentPID = call.path, "/work/repo", "claude", 4242
	event := vault.CallStarted
	if call.refused {
		event, first.Reason = vault.CallRefused, "host-not-allowed: evil.example is not one of gmail's hosts"
	}
	l.appendRow(st, vault.CallRecord{CallID: call.id, Event: event, AccountID: call.account, Provider: call.app,
		Method: "GET", Host: "gmail.googleapis.com", ClaimedAgent: call.agent}, first)
	if call.closing == "" {
		return
	}
	closing := service.CallDetails{ResponseHeaders: http.Header{"Content-Type": {"application/json"}}, ResponseBody: call.response, Attempts: []int{call.status}}
	if call.closing == vault.CallFailed {
		closing = service.CallDetails{Reason: "network", Error: "dial tcp: connection refused", Attempts: []int{0}}
	}
	var bytes int64
	if call.response != nil {
		bytes = call.response.Bytes
	}
	l.appendRow(st, vault.CallRecord{CallID: call.id, Event: call.closing, AccountID: call.account, Provider: call.app,
		Method: "GET", Host: "gmail.googleapis.com", Status: call.status, DurationMS: 12, ResponseBytes: bytes, ClaimedAgent: call.agent}, closing)
}

func (l *logFixture) appendRow(st *vault.Store, r vault.CallRecord, details service.CallDetails) {
	l.t.Helper()
	sealed, err := json.Marshal(details)
	if err != nil {
		l.t.Fatal(err)
	}
	r.Details = sealed
	if _, err := st.AppendCall(context.Background(), r); err != nil {
		l.t.Fatal(err)
	}
}

// getJSON reads path into v, failing the test on any status but 200 or on a secret in the answer.
func (l *logFixture) getJSON(path string, v any) string {
	l.t.Helper()
	resp := l.b.get(path)
	body := readBody(l.t, resp)
	if resp.StatusCode != http.StatusOK {
		l.t.Fatalf("GET %s: status %d, body %s", path, resp.StatusCode, body)
	}
	assertNoSecret(l.t, "GET "+path, body)
	if err := json.Unmarshal([]byte(body), v); err != nil {
		l.t.Fatalf("GET %s: %v in %s", path, err, body)
	}
	return body
}

type logPage struct {
	Calls []service.CallSummary `json:"calls"`
	Next  *string               `json:"next"`
}

func (l *logFixture) list(query string) logPage {
	l.t.Helper()
	var page logPage
	l.getJSON("/api/v1/log"+query, &page)
	return page
}

func callIDs(page logPage) string {
	ids := make([]string, len(page.Calls))
	for i, c := range page.Calls {
		ids[i] = c.CallID
	}
	return strings.Join(ids, ",")
}

// seedFilters logs five calls five minutes apart: a, b on gmail:work; c refused; d failed on drive; e incomplete.
func (l *logFixture) seedFilters() {
	ok := &service.RecordedBody{Text: `{"messages":[]}`, Bytes: 15}
	for _, call := range []loggedCall{
		{id: "a", account: l.account, agent: "claude-code", closing: vault.CallFinished, status: 200, response: ok},
		{id: "b", account: l.account, agent: "codex", closing: vault.CallFinished, status: 404, response: ok},
		{id: "c", account: l.account, agent: "claude-code", refused: true},
		{id: "d", app: "google-drive", agent: "codex", closing: vault.CallFailed},
		{id: "e", account: l.account, agent: "claude-code"},
	} {
		l.log(call)
		l.clock.Advance(5 * time.Minute)
	}
}

func TestLogListsCallsNewestFirstWithEachFilter(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()

	all := l.list("")
	if got := callIDs(all); got != "e,d,c,b,a" {
		t.Fatalf("calls = %s, want e,d,c,b,a", got)
	}
	outcomes := map[string]string{}
	for _, c := range all.Calls {
		outcomes[c.CallID] = c.Outcome
	}
	want := map[string]string{"a": "finished", "b": "finished", "c": "refused", "d": "failed", "e": "incomplete"}
	for id, outcome := range want {
		if outcomes[id] != outcome {
			t.Errorf("call %s outcome = %q, want %q", id, outcomes[id], outcome)
		}
	}
	if c := all.Calls[2]; c.Reason == "" || c.Path != "/gmail/v1/users/me/messages" || c.Account != "gmail:work" || c.ClaimedAgent != "claude-code" {
		t.Errorf("refused call = %+v, want its reason, path, account and claimed agent", c)
	}
	if all.Next != nil {
		t.Errorf("next = %q with every call listed, want null", *all.Next)
	}

	for _, tc := range []struct{ query, want string }{
		{"?app=google-drive", "d"},
		{"?account=gmail:work", "e,c,b,a"},
		{"?agent=codex", "d,b"},
		{"?status=refused", "c"},
		{"?status=incomplete", "e"},
		{"?status=4xx", "b"},
		{"?status=200", "a"},
		{"?since=2026-11-20T09:07:00Z", "e,d,c"},
		{"?until=2026-11-20T09:07:00Z", "b,a"},
		{"?since=2026-11-20T09:02:00Z&until=2026-11-20T09:12:00Z&agent=claude-code", "c"},
	} {
		if got := callIDs(l.list(tc.query)); got != tc.want {
			t.Errorf("%s: calls = %s, want %s", tc.query, got, tc.want)
		}
	}
	for _, query := range []string{"?status=teapot", "?since=yesterday", "?limit=0", "?limit=x", "?cursor=x", "?colour=red"} {
		wantAPIError(t, l.b.get("/api/v1/log"+query), http.StatusBadRequest, "usage")
	}
}

func TestLogPagesWithACursor(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()

	var seen []string
	query := "?limit=2"
	for range 5 {
		page := l.list(query)
		seen = append(seen, callIDs(page))
		if page.Next == nil {
			break
		}
		query = "?limit=2&cursor=" + *page.Next
	}
	if got := strings.Join(seen, "|"); got != "e,d|c,b|a" {
		t.Errorf("pages = %s, want e,d|c,b|a", got)
	}
	if got := callIDs(l.list("?limit=2&account=gmail:work")); got != "e,c" {
		t.Errorf("filtered first page = %s, want e,c", got)
	}
}

type callDetail struct {
	CallID  string `json:"call_id"`
	Outcome string `json:"outcome"`
	Events  []struct {
		Event        string `json:"event"`
		Status       int    `json:"status"`
		ClaimedAgent string `json:"claimed_agent"`
		Details      struct {
			Path            string                `json:"path"`
			Query           string                `json:"query"`
			RequestHeaders  http.Header           `json:"request_headers"`
			RequestBody     *service.RecordedBody `json:"request_body"`
			ResponseHeaders http.Header           `json:"response_headers"`
			ResponseBody    *struct {
				service.RecordedBody
				ShownBytes int64 `json:"shown_bytes"`
			} `json:"response_body"`
			Cwd           string `json:"cwd"`
			ParentProcess string `json:"parent_process"`
			Attempts      []int  `json:"attempts"`
		} `json:"details"`
	} `json:"events"`
}

func TestLogShowsOneCallInFull(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.log(loggedCall{id: "c0ffee", account: l.account, agent: "claude-code", closing: vault.CallFinished, status: 200,
		request:  service.CallDetails{Query: "q=from:boss", RequestHeaders: http.Header{"Accept": {"application/json"}}},
		response: &service.RecordedBody{Text: `{"id":"m1"}`, Bytes: 11}})

	var call callDetail
	l.getJSON("/api/v1/log/c0ffee", &call)
	if call.CallID != "c0ffee" || call.Outcome != "finished" || len(call.Events) != 2 {
		t.Fatalf("call = %+v, want c0ffee finished with two events", call)
	}
	started, finished := call.Events[0].Details, call.Events[1].Details
	if started.Path != "/gmail/v1/users/me/messages" || started.Query != "q=from:boss" || started.RequestHeaders.Get("Accept") != "application/json" ||
		started.Cwd != "/work/repo" || started.ParentProcess != "claude" {
		t.Errorf("started details = %+v, want the request and the observed caller", started)
	}
	if finished.ResponseBody == nil || finished.ResponseBody.Text != `{"id":"m1"}` || len(finished.Attempts) != 1 || call.Events[1].Status != 200 {
		t.Errorf("finished = %+v, want the response body and its attempt", call.Events[1])
	}
	wantAPIError(t, l.b.get("/api/v1/log/nope"), http.StatusNotFound, "unknown-call")
	wantAPIError(t, l.b.get("/api/v1/log/c0ffee/more"), http.StatusNotFound, "not-found")
}

func TestLogCapsEachBodyItReturns(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	big := strings.Repeat("é", 200<<10)
	l.log(loggedCall{id: "big", account: l.account, closing: vault.CallFinished, status: 200,
		response: &service.RecordedBody{Text: big, Bytes: int64(len(big))}})

	var call callDetail
	l.getJSON("/api/v1/log/big", &call)
	body := call.Events[1].Details.ResponseBody
	if body == nil || !body.Truncated || body.ShownBytes == 0 || int64(len(body.Text)) != body.ShownBytes || body.ShownBytes > 256<<10 {
		t.Fatalf("a 400 KiB body came back as %d bytes (shown %d, truncated %v); want at most 256 KiB, marked", len(body.Text), body.ShownBytes, body.Truncated)
	}
	if body.Bytes != int64(len(big)) || !strings.HasPrefix(big, body.Text) {
		t.Errorf("the capped body is not a prefix of the logged one, or lost its full size %d", body.Bytes)
	}
}

func TestLogVerifyReportsTheChain(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()

	var result struct {
		OK      bool   `json:"ok"`
		Rows    int    `json:"rows"`
		Problem string `json:"problem"`
	}
	l.getJSON("/api/v1/log/verify", &result)
	if !result.OK || result.Rows != 8 {
		t.Fatalf("verify = %+v, want ok over 8 rows", result)
	}

	db, err := sql.Open("sqlite", filepath.Join(l.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE call_log SET status = 201 WHERE call_id = 'a' AND event = 'finished'`); err != nil {
		t.Fatal(err)
	}
	result.OK, result.Rows = true, 0
	l.getJSON("/api/v1/log/verify", &result)
	if result.OK || result.Problem == "" {
		t.Errorf("verify after a row was edited = %+v, want not ok with the problem", result)
	}
}

func TestLogRoutesNeedTheSessionHeaderAndAGet(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()
	stranger := newBrowser(t, l.srv)
	for _, path := range []string{"/api/v1/log", "/api/v1/log/a", "/api/v1/log/verify"} {
		wantAPIError(t, stranger.get(path), http.StatusUnauthorized, "unauthenticated")
		wantAPIError(t, l.b.get(path, "X-Addition-Request", ""), http.StatusForbidden, "request-header-missing")
		wantAPIError(t, l.b.do(http.MethodDelete, path, "Origin", "https://evil.example"), http.StatusForbidden, "origin-not-allowed")
		wantAPIError(t, l.b.do(http.MethodDelete, path, "Origin", l.srv.URL), http.StatusMethodNotAllowed, "method-not-allowed")
	}
}

func TestLogNeverReturnsAToken(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	// A token the vault holds now, echoed in what was logged before it was stored, must not come back out.
	l.log(loggedCall{id: "echo", account: l.account, agent: "agent " + testAccessToken, closing: vault.CallFinished, status: 200,
		path:     "/gmail/v1/" + testRefreshToken,
		request:  service.CallDetails{Query: "key=" + testAccessToken, RequestHeaders: http.Header{"X-Echo": {testClientSecret}}},
		response: &service.RecordedBody{Text: `{"access_token":"` + testAccessToken + `"}`, Bytes: 64}})

	list := l.getJSON("/api/v1/log", &logPage{})
	show := l.getJSON("/api/v1/log/echo", &callDetail{})
	if !strings.Contains(show, "[redacted]") || !strings.Contains(list, "[redacted]") {
		t.Errorf("the echoed tokens were not replaced: list %s, show %s", list, show)
	}
}

func TestEventsSignalACallLoggedByAnotherProcess(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, l.srv.URL+"/api/v1/events", nil)
	resp, err := l.b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	events := readEvents(t, resp)
	if ev, _ := nextEvent(t, events); ev.name != "ready" {
		t.Fatalf("first event = %+v, want ready", ev)
	}

	l.log(loggedCall{id: "live", account: l.account, closing: vault.CallFinished, status: 200,
		response: &service.RecordedBody{Text: `{"token":"` + testAccessToken + `"}`, Bytes: 40}})
	l.tick <- struct{}{}

	var names []string
	for len(names) < 2 {
		ev, open := nextEvent(t, events)
		if !open {
			break
		}
		assertNoSecret(t, "an event", ev.data)
		names = append(names, ev.name)
	}
	if strings.Join(names, ",") != "change,call-log" {
		t.Fatalf("events after a call was logged = %v, want change then call-log", names)
	}
	if got := callIDs(l.list("")); got != "live" {
		t.Errorf("calls after the event = %s, want live", got)
	}

	// A commit that logs no call is a change but not a call-log event.
	st := l.store()
	if err := st.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "github", ClientID: "gh", ClientSecret: testClientSecret + "-2"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	l.tick <- struct{}{}
	if ev, _ := nextEvent(t, events); ev.name != "change" {
		t.Fatalf("event after another write = %+v, want change", ev)
	}
	l.tick <- struct{}{}
	l.tick <- struct{}{}
	select {
	case ev := <-events:
		t.Errorf("unexpected event %+v after a write that logged no call", ev)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestLogScrubsHeaderNamesAndJSONEscapedTokens(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	var escaped strings.Builder
	for _, r := range testAccessToken {
		escaped.WriteString(fmt.Sprintf(`\u%04x`, r))
	}
	half := `\u0079` + testAccessToken[1:]
	body := `{"all":"` + escaped.String() + `","half":"` + half + `","` + escaped.String() + `":1}`
	l.log(loggedCall{id: "esc", account: l.account, closing: vault.CallFinished, status: 200,
		request:  service.CallDetails{RequestHeaders: http.Header{"X-" + testAccessToken: {"v"}}},
		response: &service.RecordedBody{Text: body, Bytes: int64(len(body))}})

	var call callDetail
	raw := l.getJSON("/api/v1/log/esc", &call)
	text := call.Events[1].Details.ResponseBody.Text
	var decoded any
	if err := json.Unmarshal([]byte(text), &decoded); err != nil {
		t.Fatalf("the scrubbed body is no longer JSON: %v", err)
	}
	pretty, _ := json.MarshalIndent(decoded, "", "  ")
	assertNoSecret(t, "the body once decoded", string(pretty))
	if strings.Contains(raw, escaped.String()) || strings.Contains(raw, half) {
		t.Errorf("an escaped token came back: %s", raw)
	}
	for name := range call.Events[0].Details.RequestHeaders {
		if !strings.Contains(name, "[redacted]") {
			t.Errorf("header name %q, want the token in it redacted", name)
		}
	}
}

func TestLogQueryErrorsAreStrictAndEchoNothing(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	const marker = "MARKER-7f3a"
	for _, query := range []string{
		"?" + marker + "=1", "?app=" + marker + "&app=x", "?status=" + marker, "?since=" + marker, "?until=" + marker,
		"?limit=" + marker, "?cursor=" + marker, "?app=%zz" + marker, "?app=a;" + marker + "=b",
		"?cursor=+5", "?cursor=05", "?limit=+2", "?limit=02", "?cursor=0", "?cursor=5", "?cursor=5.05", "?cursor=5.4", "?app=a&app=a",
	} {
		resp := l.b.get("/api/v1/log" + query)
		body := readBody(t, resp)
		if resp.StatusCode != http.StatusBadRequest || !strings.Contains(body, `"usage"`) {
			t.Errorf("%s: status %d, body %s; want 400 usage", query, resp.StatusCode, body)
		}
		if strings.Contains(body, marker) || strings.Contains(body, "zz") {
			t.Errorf("%s: the error repeats the query: %s", query, body)
		}
	}
}

func TestLogReadsNeverPruneAnExpiredLog(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t, func(c *uiserver.Config) { c.IdleTimeout = 365 * 24 * time.Hour })
	l.seedFilters()
	db, err := sql.Open("sqlite", filepath.Join(l.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	state := func() string {
		var rows, last int
		var head string
		if err := db.QueryRow(`SELECT count(*), coalesce(max(id), 0), (SELECT value FROM meta WHERE key = 'call_log_head') FROM call_log`).Scan(&rows, &last, &head); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprint(rows, last, head)
	}
	before := state()
	l.clock.Advance(200 * 24 * time.Hour)
	for _, path := range []string{"/api/v1/log", "/api/v1/log/verify", "/api/v1/log?app=gmail"} {
		if resp := l.b.get(path); resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, resp.StatusCode)
		}
	}
	wantAPIError(t, l.b.get("/api/v1/log/a"), http.StatusNotFound, "unknown-call")
	if after := state(); after != before {
		t.Errorf("reading an expired log changed it: %s, was %s", after, before)
	}
}

func TestLogScrubsAMixedEscapeTokenInABodyCutAtCapture(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	mixed := testAccessToken[:4] + `\u002e` + testAccessToken[5:]
	if testAccessToken[4] != '.' {
		t.Fatal("the test token changed shape")
	}
	body := `{"first":"` + mixed + `","filler":"` + strings.Repeat("x", 300<<10) + `","late":"` + mixed + `","more":"`
	l.log(loggedCall{id: "cut", account: l.account, closing: vault.CallFinished, status: 200,
		response: &service.RecordedBody{Text: body, Bytes: int64(len(body)) * 2, Truncated: true}})

	var call callDetail
	l.getJSON("/api/v1/log/cut", &call)
	if text := call.Events[1].Details.ResponseBody.Text; strings.Contains(text, testAccessToken[5:]) {
		t.Errorf("the mixed-escape token came back from a body cut at capture")
	}
	if b := call.Events[1].Details.ResponseBody; b == nil || !b.Truncated || len(b.Text) > 256<<10 {
		t.Errorf("response body = %d bytes, truncated %v; want it capped and marked", len(b.Text), b.Truncated)
	}
}

func TestLogDropsATrailingTokenFragmentFromAShownBody(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	text := `{"note":"cut ` + testAccessToken[:15]
	l.log(loggedCall{id: "tail", account: l.account, closing: vault.CallFinished, status: 200,
		response: &service.RecordedBody{Text: text, Bytes: 400, Truncated: true}})

	var call callDetail
	l.getJSON("/api/v1/log/tail", &call)
	if got := call.Events[1].Details.ResponseBody.Text; strings.Contains(got, testAccessToken[:8]) || !strings.HasPrefix(got, `{"note":"cut`) {
		t.Errorf("shown body = %q, want it without the token's first characters", got)
	}
}

func TestLogReadsChangeNothingInAVaultAwaitingAnUpgradeStep(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()
	db, err := sql.Open("sqlite", filepath.Join(l.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`INSERT INTO meta (key, value) VALUES ('sync_refresh_unclassified', '1')`); err != nil {
		t.Fatal(err)
	}
	version := func() int64 {
		var v int64
		if err := db.QueryRow(`PRAGMA data_version`).Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	before := version()
	for _, path := range []string{"/api/v1/log", "/api/v1/log/a", "/api/v1/log/verify"} {
		if resp := l.b.get(path); resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: status %d", path, resp.StatusCode)
		}
	}
	if after := version(); after != before {
		t.Errorf("a log GET committed to the vault (data_version %d → %d)", before, after)
	}
}
