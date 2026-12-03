package uiserver_test

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

// sentRequest is one request the fake provider received.
type sentRequest struct {
	method, host, path, query, auth, body, contentType string
}

// toolsFixture is the fixture's vault served by a UI whose every outgoing connection ends at a fake provider.
type toolsFixture struct {
	*fixture
	srv *httptest.Server
	b   *browser

	mu     sync.Mutex
	sent   []sentRequest
	answer http.HandlerFunc
}

func newToolsFixture(t *testing.T) *toolsFixture {
	t.Helper()
	f := &toolsFixture{fixture: newFixture(t)}
	f.answer = func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"id":"m1"}`)
	}
	provider := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.sent = append(f.sent, sentRequest{r.Method, r.Host, r.URL.EscapedPath(), r.URL.RawQuery,
			r.Header.Get("Authorization"), string(body), r.Header.Get("Content-Type")})
		answer := f.answer
		f.mu.Unlock()
		answer(w, r)
	}))
	t.Cleanup(provider.Close)
	cfg := f.config()
	cfg.Service.HTTPClient = &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, provider.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	f.srv = f.serve(cfg, false)
	f.b = newBrowser(t, f.srv)
	f.b.login(f.code())
	return f
}

func (f *toolsFixture) answers(h http.HandlerFunc) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.answer = h
}

func (f *toolsFixture) requests() []sentRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.sent)
}

func (f *toolsFixture) post(path, body string) (int, string) {
	f.t.Helper()
	resp := f.b.doBody(http.MethodPost, path, body, "Origin", f.srv.URL)
	text := readBody(f.t, resp)
	assertNoSecret(f.t, "POST "+path, text)
	return resp.StatusCode, text
}

type tryAnswer struct {
	Request struct {
		Method string `json:"method"`
		URL    string `json:"url"`
	} `json:"request"`
	Status  int                 `json:"status"`
	Headers map[string][]string `json:"headers"`
	Body    *struct {
		Text       string `json:"text"`
		Bytes      int64  `json:"bytes"`
		Binary     bool   `json:"binary"`
		Truncated  bool   `json:"truncated"`
		ShownBytes int    `json:"shown_bytes"`
		Partial    bool   `json:"partial"`
	} `json:"body"`
	Error *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (f *toolsFixture) call(op, body string) tryAnswer {
	f.t.Helper()
	status, text := f.post("/api/v1/operations/"+op+"/call", body)
	if status != http.StatusOK {
		f.t.Fatalf("call %s: status %d, body %s", op, status, text)
	}
	var answer tryAnswer
	if err := json.Unmarshal([]byte(text), &answer); err != nil {
		f.t.Fatalf("%v in %s", err, text)
	}
	return answer
}

func (f *toolsFixture) wantError(path, body string, status int, code string) {
	f.t.Helper()
	got, text := f.post(path, body)
	var env envelope
	if got != status || json.Unmarshal([]byte(text), &env) != nil || env.Error.Code != code || env.Error.Message == "" {
		f.t.Fatalf("POST %s: status %d, body %s; want %d %s", path, got, text, status, code)
	}
}

func (f *toolsFixture) logged() []service.CallDetail {
	f.t.Helper()
	s := service.New(f.deps())
	defer s.Close()
	calls, err := s.CallLog(context.Background(), service.LogFilter{})
	if err != nil {
		f.t.Fatal(err)
	}
	var details []service.CallDetail
	for _, c := range calls {
		d, err := s.ShowCall(context.Background(), c.CallID)
		if err != nil {
			f.t.Fatal(err)
		}
		details = append(details, d)
	}
	return details
}

const (
	listMessages = "gmail.users.messages.list"
	getMessage   = "gmail.users.messages.get"
	trashMessage = "gmail.users.messages.trash"
	sendMessage  = "gmail.users.messages.send"
	asWork       = `{"account":"work"}`
)

func TestSearchesAndDescribesTheImportedOperations(t *testing.T) {
	f := newToolsFixture(t)
	var apps service.SearchOutput
	getInto(t, f.b, "/api/v1/operations", &apps)
	if len(apps.Apps) < 5 || len(apps.Results) != 0 {
		t.Errorf("no query lists the apps, got %+v", apps)
	}
	var found service.SearchOutput
	getInto(t, f.b, "/api/v1/operations?q=list+messages&app=gmail&effect=read", &found)
	if len(found.Results) == 0 || slices.ContainsFunc(found.Results, func(r service.SearchResult) bool { return r.App != "gmail" || r.Effect != "read" }) {
		t.Errorf("filtered results = %+v", found.Results)
	}
	resp := f.b.get("/api/v1/operations/" + sendMessage)
	if body := readBody(t, resp); !strings.Contains(body, `"Schema":"Message"`) || !strings.Contains(body, `"Name":"raw"`) {
		t.Errorf("the page reads these keys of a body: %s", body)
	}
	var described service.DescribeOutput
	getInto(t, f.b, "/api/v1/operations/"+getMessage, &described)
	if described.Method != "GET" || described.App != "gmail" || len(described.Params) == 0 {
		t.Errorf("describe = %+v", described)
	}
	for path, want := range map[string]int{
		"/api/v1/operations/gmail.users.nothing":   http.StatusNotFound,
		"/api/v1/operations?q=x&app=nothing-here":  http.StatusBadRequest,
		"/api/v1/operations?q=x&effect=everything": http.StatusBadRequest,
		"/api/v1/operations?q=x&q=y":               http.StatusBadRequest,
		"/api/v1/operations?limit=3":               http.StatusBadRequest,
	} {
		resp := f.b.get(path)
		body := readBody(t, resp)
		if resp.StatusCode != want || strings.Contains(body, "nothing-here") || strings.Contains(body, "everything") {
			t.Errorf("GET %s = %d %s, want %d without the value", path, resp.StatusCode, body, want)
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("browsing sent %d requests", n)
	}
}

func getInto(t *testing.T, b *browser, path string, v any) {
	t.Helper()
	resp := b.get(path)
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: status %d, body %s", path, resp.StatusCode, body)
	}
	assertNoSecret(t, "GET "+path, body)
	if err := json.Unmarshal([]byte(body), v); err != nil {
		t.Fatalf("GET %s: %v in %s", path, err, body)
	}
}

func TestAPreviewShowsWhatWouldBeSentAndSendsNothing(t *testing.T) {
	f := newToolsFixture(t)
	status, text := f.post("/api/v1/operations/"+sendMessage+"/preview", `{"account":"work","body":"{\"raw\":\"aGk\"}"}`)
	var preview struct{ Op, App, Account, Identity, Effect, Method, URL, Body string }
	if status != http.StatusOK || json.Unmarshal([]byte(text), &preview) != nil {
		t.Fatalf("preview: %d %s", status, text)
	}
	st := f.store()
	defer st.Close()
	acct, err := st.GetAccount(context.Background(), "gmail", "work")
	if err != nil || acct.Identity == "" {
		t.Fatalf("account: %+v %v", acct, err)
	}
	want := struct{ Op, App, Account, Identity, Effect, Method, URL, Body string }{sendMessage, "gmail", "work", acct.Identity, "write", "POST",
		"https://gmail.googleapis.com/gmail/v1/users/me/messages/send", `{"raw":"aGk"}`}
	if preview != want {
		t.Errorf("preview = %+v, want %+v", preview, want)
	}
	f.wantError("/api/v1/operations/"+getMessage+"/preview", `{"account":"work","params":{"id":["../x"]}}`, 400, "path-not-allowed")
	f.wantError("/api/v1/operations/gmail.users.nothing/preview", asWork, 404, "unknown-operation")
	f.wantError("/api/v1/operations/"+listMessages+"/preview", `{}`, 400, "account-required")
	if len(f.requests()) != 0 || len(f.logged()) != 0 {
		t.Errorf("a preview sent or logged something: %v %v", f.requests(), f.logged())
	}
}

func TestACallGoesThroughTheProxyAndIsLoggedAsTheUI(t *testing.T) {
	f := newToolsFixture(t)
	answer := f.call(getMessage, `{"account":"work","params":{"id":["a@b"],"metadataHeaders":["Subject","From"]}}`)
	want := sentRequest{method: "GET", host: "gmail.googleapis.com", path: "/gmail/v1/users/me/messages/a%40b",
		query: "metadataHeaders=Subject&metadataHeaders=From", auth: "Bearer " + testAccessToken}
	if sent := f.requests(); len(sent) != 1 || sent[0] != want {
		t.Fatalf("sent %+v, want %+v", sent, want)
	}
	if answer.Status != 200 || answer.Body == nil || answer.Body.Text != `{"id":"m1"}` || answer.Body.Bytes != 11 || answer.Error != nil {
		t.Errorf("answer = %+v %+v", answer, answer.Body)
	}
	if answer.Headers["Content-Type"][0] != "application/json" || answer.Request.URL != "https://gmail.googleapis.com"+want.path+"?"+want.query {
		t.Errorf("answer = %+v", answer)
	}

	calls := f.logged()
	if len(calls) != 1 || len(calls[0].Events) != 2 {
		t.Fatalf("logged %+v", calls)
	}
	started := calls[0].Events[0]
	var details service.CallDetails
	if err := json.Unmarshal(started.Details, &details); err != nil {
		t.Fatal(err)
	}
	if started.ClaimedAgent != "addition-ui" || details.ParentProcess != "addition ui" || details.ParentPID == 0 || details.Cwd != "" {
		t.Errorf("caller = %q %+v", started.ClaimedAgent, details)
	}
	if started.Operation != getMessage || started.Account != "gmail:work" {
		t.Errorf("event = %+v", started)
	}
}

func TestAWriteOrDestructiveCallNeedsConfirmation(t *testing.T) {
	f := newToolsFixture(t)
	trash := "/api/v1/operations/" + trashMessage + "/call"
	f.wantError(trash, `{"account":"work","params":{"id":["m1"]}}`, 400, "confirmation-required")
	f.wantError("/api/v1/operations/gmail.users.messages.delete/call", `{"account":"work","params":{"id":["m1"]}}`, 400, "confirmation-required")
	if n := len(f.requests()); n != 0 {
		t.Fatalf("an unconfirmed write sent %d requests", n)
	}
	f.wantError("/api/v1/operations/"+sendMessage+"/call", `{"account":"work","body":"{}","confirm":true}`, 400, "confirmation-required")
	f.call(sendMessage, f.confirmed(sendMessage, `{"account":"work","body":"{\"raw\": \"aGk\"}"}`))
	sent := f.requests()
	if len(sent) != 1 || sent[0].method != "POST" || sent[0].body != `{"raw": "aGk"}` || sent[0].contentType != "application/json" {
		t.Errorf("sent %+v", sent)
	}
}

func TestAFailureStatusIsShownWithItsBody(t *testing.T) {
	f := newToolsFixture(t)
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `{"error":"no such message"}`)
	})
	answer := f.call(listMessages, asWork)
	if answer.Status != 404 || answer.Error == nil || answer.Error.Code != "upstream-error" || answer.Body == nil || !strings.Contains(answer.Body.Text, "no such message") {
		t.Errorf("answer = %+v", answer)
	}

	f.answers(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example/", http.StatusFound)
	})
	answer = f.call(listMessages, asWork)
	if answer.Status != 302 || answer.Error == nil || answer.Body != nil {
		t.Errorf("a redirect: %+v", answer)
	}
	if n := len(f.requests()); n != 2 {
		t.Errorf("sent %d requests; a redirect is never followed", n)
	}
}

func TestNoCredentialAProviderEchoesReachesThePage(t *testing.T) {
	f := newToolsFixture(t)
	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo", r.Header.Get("Authorization")+" "+testRefreshToken)
		w.Header().Set("Set-Cookie", "session=abc")
		w.Header().Set("X-"+testClientSecret, "1")
		_, _ = io.WriteString(w, `{"refresh":"`+testRefreshToken+`","secret":"`+testClientSecret+`"}`)
	})
	answer := f.call(listMessages, asWork)
	if answer.Body == nil || !strings.Contains(answer.Body.Text, "[redacted]") || answer.Headers["Set-Cookie"][0] != "[redacted]" {
		t.Errorf("answer = %+v %+v", answer, answer.Body)
	}
	for name := range answer.Headers {
		if strings.Contains(strings.ToLower(name), strings.ToLower(testClientSecret)) {
			t.Errorf("a header name holds a token: %s", name)
		}
	}

	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "you sent "+r.Header.Get("Authorization"))
	})
	answer = f.call(listMessages, asWork)
	if answer.Error == nil || answer.Error.Code != "credential-echo" || answer.Body != nil {
		t.Errorf("an echoed access token: %+v %+v", answer, answer.Body)
	}
}

// expire leaves the account's access token expired, so the next call refreshes first.
func (f *toolsFixture) expire() {
	f.t.Helper()
	st := f.store()
	defer st.Close()
	acct, err := st.GetAccount(context.Background(), "gmail", "work")
	if err == nil {
		err = st.PutCredential(context.Background(), acct.ID, vault.Credential{AccessToken: testAccessToken, RefreshToken: testRefreshToken,
			TokenType: "Bearer", ExpiresAt: f.clock.Now().Add(-time.Minute)})
	}
	if err != nil {
		f.t.Fatal(err)
	}
}

const rotated = `{"access_token":"ya29.refreshed","refresh_token":"1//rotated","expires_in":3600,"token_type":"Bearer"}`

func TestATokenRotatedAwayDuringTheCallIsStillRedacted(t *testing.T) {
	f := newToolsFixture(t)
	f.expire()
	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host == "oauth2.googleapis.com" {
			_, _ = io.WriteString(w, rotated)
			return
		}
		w.Header().Set("X-Old", testRefreshToken)
		_, _ = io.WriteString(w, `{"old":"`+testRefreshToken+`","new":"1//rotated"}`)
	})
	answer := f.call(listMessages, asWork)
	if answer.Body == nil || strings.Contains(answer.Body.Text, "1//rotated") || answer.Headers["X-Old"][0] != "[redacted]" {
		t.Errorf("answer = %+v %+v", answer, answer.Body)
	}
}

func TestARefusedRefreshDoesNotRepeatWhatTheProviderEchoed(t *testing.T) {
	f := newToolsFixture(t)
	f.expire()
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_request","error_description":"bad `+testRefreshToken+` `+testClientSecret+`"}`)
	})
	status, body := f.post("/api/v1/operations/"+listMessages+"/call", asWork)
	var env envelope
	if status == http.StatusOK || json.Unmarshal([]byte(body), &env) != nil || env.Error.Code != "refresh-rejected" {
		t.Errorf("answer = %d %s", status, body)
	}
}

func TestABinaryBodyShowsOnlyItsTypeAndSize(t *testing.T) {
	f := newToolsFixture(t)
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/pdf")
		_, _ = w.Write(append([]byte("%PDF-1.7 "), make([]byte, 5000)...))
	})
	answer := f.call(listMessages, asWork)
	if answer.Status != 200 || answer.Error != nil || answer.Body == nil || !answer.Body.Binary || answer.Body.Bytes != 5009 || answer.Body.Text != "" {
		t.Errorf("answer = %+v %+v", answer, answer.Body)
	}
}

func TestALargeBodyIsCutWithoutSplittingASecret(t *testing.T) {
	f := newToolsFixture(t)
	const shown = 256 << 10
	body := strings.Repeat("a", shown-10) + testRefreshToken + strings.Repeat("b", 1<<20)
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, body)
	})
	answer := f.call(listMessages, asWork)
	if answer.Body == nil || !answer.Body.Truncated || answer.Body.Bytes != int64(len(body)) || answer.Body.ShownBytes != len(answer.Body.Text) {
		t.Fatalf("body = %+v", answer.Body)
	}
	if len(answer.Body.Text) > shown || strings.Contains(answer.Body.Text, testRefreshToken[:8]) {
		t.Errorf("%d bytes shown, ending %q", len(answer.Body.Text), answer.Body.Text[len(answer.Body.Text)-40:])
	}
}

func TestARefusedTargetIsNotSent(t *testing.T) {
	f := newToolsFixture(t)
	f.wantError("/api/v1/operations/"+getMessage+"/call", `{"account":"work","params":{"id":["../../../drive/v3/files"]}}`, 400, "path-not-allowed")
	if n := len(f.requests()); n != 0 {
		t.Fatalf("sent %d requests", n)
	}
	calls := f.logged()
	if len(calls) != 1 || calls[0].Outcome != service.OutcomeRefused || calls[0].Events[0].ClaimedAgent != "addition-ui" {
		t.Errorf("logged %+v", calls)
	}
	for _, body := range []string{`{"account":"work","path":"/gmail/v1/x"}`, `{"account":"work","method":"DELETE"}`, `{"account":"work","headers":["a: b"]}`} {
		f.wantError("/api/v1/operations/"+listMessages+"/call", body, 400, "bad-request")
	}
}

func TestAnotherAppsAccountCannotBeUsed(t *testing.T) {
	f := newToolsFixture(t)
	st := f.store()
	defer st.Close()
	drive, err := st.CreateAccount(context.Background(), vault.Account{Provider: "google-drive", Alias: "files", Identity: "me@example.com",
		Subject: "sub-1", Status: vault.AccountActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(context.Background(), drive.ID, vault.Credential{AccessToken: "ya29.drive-token", TokenType: "Bearer",
		ExpiresAt: f.clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"files", "google-drive:files"} {
		f.wantError("/api/v1/operations/"+listMessages+"/call", `{"account":"`+account+`"}`, 409, "not-connected")
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("sent %d requests", n)
	}
}

func TestTheToolRoutesAreGuardedLikeTheOthers(t *testing.T) {
	f := newToolsFixture(t)
	stranger := newBrowser(t, f.srv)
	for _, path := range []string{"/api/v1/operations", "/api/v1/operations/" + listMessages, "/api/v1/guide", "/api/v1/guide/gmail"} {
		wantAPIError(t, stranger.get(path), 401, "unauthenticated")
		wantAPIError(t, f.b.get(path, "X-Addition-Request", ""), 403, "request-header-missing")
		wantAPIError(t, f.b.get(path, "Host", "evil.example"), 403, "host-not-allowed")
		wantAPIError(t, f.b.doBody(http.MethodPost, path, "{}", "Origin", f.srv.URL), 405, "method-not-allowed")
	}
	for _, action := range []string{"preview", "call"} {
		path := "/api/v1/operations/" + listMessages + "/" + action
		post := func(b *browser, header ...string) *http.Response {
			return b.doBody(http.MethodPost, path, asWork, append([]string{"Origin", f.srv.URL}, header...)...)
		}
		wantAPIError(t, post(stranger), 401, "unauthenticated")
		wantAPIError(t, post(f.b, "X-Addition-Request", ""), 403, "request-header-missing")
		wantAPIError(t, post(f.b, "Host", "evil.example"), 403, "host-not-allowed")
		wantAPIError(t, post(f.b, "Origin", ""), 403, "origin-not-allowed")
		wantAPIError(t, post(f.b, "Origin", "https://evil.example"), 403, "origin-not-allowed")
		wantAPIError(t, f.b.get(path), 405, "method-not-allowed")
		big := `{"account":"work","body":"` + strings.Repeat("a", 70<<10) + `"}`
		wantAPIError(t, f.b.doBody(http.MethodPost, path, big, "Origin", f.srv.URL), 413, "body-too-large")
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("sent %d requests", n)
	}
}

func TestACallRenewsTheIdleSession(t *testing.T) {
	f := newToolsFixture(t)
	f.clock.Advance(20 * time.Minute)
	f.call(listMessages, asWork)
	f.clock.Advance(20 * time.Minute)
	if resp := f.b.get("/api/v1/accounts", "X-Addition-Background", "1"); resp.StatusCode != http.StatusOK {
		t.Errorf("the session ended: %d %s", resp.StatusCode, readBody(t, resp))
	}
}

// gate is a fake provider's hold on a request: it closes reached, then waits on release. unblock closes release,
// and a test that ends early does so too, so closing the provider cannot hang.
func gate(t *testing.T) (reached, release chan struct{}, unblock func()) {
	reached, release = make(chan struct{}), make(chan struct{})
	unblock = sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	return reached, release, unblock
}

// abandon posts a call and hangs up once reached says the provider has it.
func (f *toolsFixture) abandon(op string, reached <-chan struct{}) {
	f.t.Helper()
	ctx, hangUp := context.WithCancel(context.Background())
	defer hangUp()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.srv.URL+"/api/v1/operations/"+op+"/call", strings.NewReader(asWork))
	if err != nil {
		f.t.Fatal(err)
	}
	req.Header.Set("X-Addition-Request", "1")
	req.Header.Set("Origin", f.srv.URL)
	done := make(chan error, 1)
	go func() {
		resp, err := f.b.client.Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		done <- err
	}()
	select {
	case <-reached:
	case err := <-done:
		f.t.Fatalf("the call ended before it reached the provider: %v", err)
	case <-time.After(10 * time.Second):
		f.t.Fatal("the call never reached the provider")
	}
	hangUp()
	<-done
}

// finishedCall waits for the log to hold one closed call.
func (f *toolsFixture) finishedCall() service.CallDetail {
	f.t.Helper()
	deadline := time.After(10 * time.Second)
	for {
		if calls := f.logged(); len(calls) == 1 && calls[0].Outcome != service.OutcomeIncomplete {
			return calls[0]
		}
		select {
		case <-deadline:
			f.t.Fatalf("no closed call: %+v", f.logged())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestAHungUpBrowserDoesNotAbandonACallInFlight(t *testing.T) {
	f := newToolsFixture(t)
	reached, release, unblock := gate(t)
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		close(reached)
		<-release
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{}`)
	})
	f.abandon(listMessages, reached)
	unblock()
	if call := f.finishedCall(); call.Outcome != service.OutcomeFinished {
		t.Errorf("outcome = %s", call.Outcome)
	}
}

func TestAHungUpBrowserDoesNotLoseAStartedRefresh(t *testing.T) {
	f := newToolsFixture(t)
	st := f.store()
	defer st.Close()
	acct, err := st.GetAccount(context.Background(), "gmail", "work")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(context.Background(), acct.ID, vault.Credential{AccessToken: testAccessToken, RefreshToken: testRefreshToken,
		TokenType: "Bearer", ExpiresAt: f.clock.Now().Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	reached, release, unblock := gate(t)
	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host != "oauth2.googleapis.com" {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		close(reached)
		<-release
		_, _ = io.WriteString(w, `{"access_token":"ya29.refreshed","refresh_token":"1//rotated","expires_in":3600,"token_type":"Bearer"}`)
	})
	f.abandon(listMessages, reached)
	unblock()
	f.finishedCall()
	cred, err := st.GetCredential(context.Background(), acct.ID)
	if err != nil || cred.RefreshToken != "1//rotated" {
		t.Errorf("the rotation was lost: %v", err)
	}
}

func TestServesTheEmbeddedGuide(t *testing.T) {
	f := newToolsFixture(t)
	var guide struct {
		Index  string
		Topics []struct{ ID, Summary, Command string }
	}
	getInto(t, f.b, "/api/v1/guide", &guide)
	ids := map[string]bool{}
	for _, topic := range guide.Topics {
		ids[topic.ID] = true
	}
	if !ids["overview"] || !ids["gmail"] || ids["all"] || !strings.Contains(guide.Index, "## Topics") {
		t.Errorf("guide = %v", ids)
	}
	var topic struct{ ID, Body string }
	getInto(t, f.b, "/api/v1/guide/gmail", &topic)
	if topic.ID != "gmail" || !strings.Contains(topic.Body, "# Gmail") {
		t.Errorf("topic = %+v", topic)
	}
	for _, path := range []string{"/api/v1/guide/nothing", "/api/v1/guide/all", "/api/v1/guide/apps/gmail"} {
		if resp := f.b.get(path); resp.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s = %d", path, resp.StatusCode)
		}
	}
}

// confirmed is form as the page sends it once the person confirms its preview.
func (f *toolsFixture) confirmed(op, form string) string {
	f.t.Helper()
	status, text := f.post("/api/v1/operations/"+op+"/preview", form)
	var preview struct{ Connection, Digest string }
	if status != http.StatusOK || json.Unmarshal([]byte(text), &preview) != nil || preview.Connection == "" || preview.Digest == "" {
		f.t.Fatalf("preview: %d %s", status, text)
	}
	return withFields(form, `"confirm":true,"connection":"`+preview.Connection+`","digest":"`+preview.Digest+`"`)
}

func withFields(object, fields string) string {
	return strings.TrimSuffix(object, "}") + "," + fields + "}"
}

func TestAConfirmedWriteNeedsADigestTheServerIssued(t *testing.T) {
	f := newToolsFixture(t)
	status, text := f.post("/api/v1/operations/"+sendMessage+"/preview", `{"account":"work","body":"{}"}`)
	var preview struct{ Method, URL, Body, Connection string }
	if status != http.StatusOK || json.Unmarshal([]byte(text), &preview) != nil {
		t.Fatalf("preview: %d %s", status, text)
	}
	data, _ := json.Marshal([]string{sendMessage, preview.Method, preview.URL, preview.Body, preview.Connection})
	computed := sha256.Sum256(data)
	made := withFields(`{"account":"work","body":"{}"}`,
		`"confirm":true,"connection":"`+preview.Connection+`","digest":"`+hex.EncodeToString(computed[:])+`"`)
	f.wantError("/api/v1/operations/"+sendMessage+"/call", made, 400, "confirmation-mismatch")
	if n := len(f.requests()); n != 0 {
		t.Errorf("sent %d requests on a digest the server never issued", n)
	}
}

func TestAConfirmedCallRefusesAnAliasThatNowNamesAnotherConnection(t *testing.T) {
	f := newToolsFixture(t)
	confirmed := f.confirmed(sendMessage, `{"account":"work","body":"{}"}`)
	st := f.store()
	defer st.Close()
	ctx := context.Background()
	if err := st.RemoveAccount(ctx, "gmail", "work"); err != nil {
		t.Fatal(err)
	}
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "other@example.com", Subject: "sub-2"})
	if err == nil {
		err = st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: testAccessToken, RefreshToken: testRefreshToken,
			TokenType: "Bearer", ExpiresAt: f.clock.Now().Add(time.Hour)})
	}
	if err != nil {
		t.Fatal(err)
	}
	f.wantError("/api/v1/operations/"+sendMessage+"/call", confirmed, 400, "account-changed")
	if n := len(f.requests()); n != 0 {
		t.Errorf("sent %d requests to the account that took the alias", n)
	}
	if calls := f.logged(); len(calls) != 1 || calls[0].Outcome != service.OutcomeRefused {
		t.Errorf("logged %+v", calls)
	}
}

func TestTheResultURLHoldsNoTokenRotatedOutDuringTheCall(t *testing.T) {
	f := newToolsFixture(t)
	f.expire()
	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host == "oauth2.googleapis.com" {
			_, _ = io.WriteString(w, rotated)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	})
	// f.post fails the test if the answer holds the old token.
	answer := f.call(listMessages, `{"account":"work","params":{"q":["`+testAccessToken+`"]}}`)
	if want := "https://gmail.googleapis.com/gmail/v1/users/me/messages?q=[redacted]"; answer.Request.URL != want {
		t.Errorf("url = %q, want %q", answer.Request.URL, want)
	}
}

func TestAnErrorMessageThatCannotBeCheckedIsWithheld(t *testing.T) {
	f := newToolsFixture(t)
	db, err := sql.Open("sqlite", filepath.Join(f.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`UPDATE credentials SET access_token_encrypted = 'unreadable'`); err != nil {
		t.Fatal(err)
	}
	status, body := f.post("/api/v1/operations/"+listMessages+"/call", `{"account":"`+testRefreshToken+`"}`)
	var env envelope
	if status == http.StatusOK || json.Unmarshal([]byte(body), &env) != nil || env.Error.Code != "not-connected" {
		t.Fatalf("answer = %d %s", status, body)
	}
	if !strings.Contains(env.Error.Message, "withheld") {
		t.Errorf("message = %q", env.Error.Message)
	}
}

func TestA401WhoseRenewalFailsIsShownAsTheProvidersAnswer(t *testing.T) {
	f := newToolsFixture(t)
	f.answers(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host == "oauth2.googleapis.com" {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"gone `+testRefreshToken+`"}`)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	})
	answer := f.call(listMessages, asWork)
	if answer.Status != 401 || answer.Error == nil || answer.Error.Code != "needs-reauth" || answer.Body != nil {
		t.Errorf("answer = %+v", answer)
	}
	if answer.Request.URL != "https://gmail.googleapis.com/gmail/v1/users/me/messages" {
		t.Errorf("url = %q", answer.Request.URL)
	}
}

func TestABodyOverTheReadCapSaysItsSizeIsOnlyWhatWasRead(t *testing.T) {
	for contentType, binary := range map[string]bool{"application/octet-stream": true, "text/plain": false} {
		f := newToolsFixture(t)
		f.answers(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", contentType)
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, strings.Repeat("a", 3<<20))
		})
		answer := f.call(listMessages, asWork)
		body := answer.Body
		if body == nil || body.Binary != binary || !body.Truncated || !body.Partial || body.Bytes >= 3<<20 {
			t.Errorf("%s: body = %d %v %v %v", contentType, body.Bytes, body.Binary, body.Truncated, body.Partial)
		}
	}
}

func TestAConfirmationHoldsOnlyForTheRequestThatWasPreviewed(t *testing.T) {
	f := newToolsFixture(t)
	const (
		deleteMessage = "gmail.users.messages.delete"
		sendBody      = `{"account":"work","body":"{\"raw\":\"aGk\"}"}`
		trashOne      = `{"account":"work","params":{"id":["m1"]}}`
	)
	sendConfirmed, trashConfirmed := f.confirmed(sendMessage, sendBody), f.confirmed(trashMessage, trashOne)
	for name, c := range map[string]struct{ op, form string }{
		"another body":      {sendMessage, strings.Replace(sendConfirmed, "aGk", "Ynll", 1)},
		"another URL":       {trashMessage, strings.Replace(trashConfirmed, `"m1"`, `"m2"`, 1)},
		"another operation": {deleteMessage, trashConfirmed},
	} {
		status, text := f.post("/api/v1/operations/"+c.op+"/call", c.form)
		var env envelope
		if status != http.StatusBadRequest || json.Unmarshal([]byte(text), &env) != nil || env.Error.Code != "confirmation-mismatch" {
			t.Errorf("%s: %d %s", name, status, text)
		}
	}
	var preview struct{ Connection string }
	_, text := f.post("/api/v1/operations/"+sendMessage+"/preview", sendBody)
	if err := json.Unmarshal([]byte(text), &preview); err != nil {
		t.Fatal(err)
	}
	f.wantError("/api/v1/operations/"+sendMessage+"/call",
		withFields(sendBody, `"confirm":true,"connection":"`+preview.Connection+`"`), 400, "confirmation-required")
	if n := len(f.requests()); n != 0 {
		t.Fatalf("sent %d requests that were not previewed", n)
	}
	f.call(sendMessage, sendConfirmed)
	if n := len(f.requests()); n != 1 {
		t.Errorf("sent %d requests", n)
	}
}

func TestOnlyAFailureBeforeSendingIsMarkedUnsent(t *testing.T) {
	f := newToolsFixture(t)
	unsent := func(path, form string) (int, bool) {
		t.Helper()
		resp := f.b.doBody(http.MethodPost, path, form, "Origin", f.srv.URL)
		assertNoSecret(t, path, readBody(t, resp))
		return resp.StatusCode, resp.Header.Get("Addition-Not-Sent") == "1"
	}
	call := "/api/v1/operations/" + sendMessage + "/call"
	confirmed := f.confirmed(sendMessage, `{"account":"work","body":"{}"}`)
	for name, form := range map[string]string{
		"unconfirmed": `{"account":"work","body":"{}"}`,
		"mismatched":  strings.Replace(confirmed, `"body":"{}"`, `"body":"[]"`, 1),
		"no account":  `{}`,
		"not JSON":    `[`,
	} {
		if status, marked := unsent(call, form); status == http.StatusOK || !marked {
			t.Errorf("%s: status %d, marked unsent %v", name, status, marked)
		}
	}
	f.answers(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
	if status, marked := unsent(call, confirmed); status != http.StatusBadGateway || marked {
		t.Errorf("a connection dropped after the request arrived: status %d, marked unsent %v", status, marked)
	}
	f.expire()
	f.answers(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
	})
	if status, marked := unsent(call, confirmed); status == http.StatusOK || !marked {
		t.Errorf("a refused refresh: status %d, marked unsent %v", status, marked)
	}
}

func TestANullParameterIsRefused(t *testing.T) {
	f := newToolsFixture(t)
	for _, given := range []string{`{"q":null}`, `{"q":[null]}`, `{"labelIds":["INBOX",null]}`} {
		for _, action := range []string{"preview", "call"} {
			f.wantError("/api/v1/operations/"+listMessages+"/"+action, `{"account":"work","params":`+given+`}`, 400, "bad-request")
		}
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("sent %d requests", n)
	}
}
