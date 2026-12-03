package cli

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestEveryStoredEventIsScrubbedOfTheAccountsCredentials(t *testing.T) {
	c := newCallHarness(t)
	tokenHeader := "X-" + fakeAccessToken
	c.api.respond(status(200, `{"ok":true}`, "Content-Type", "application/json", "Set-Cookie", "session=s3cr3t-cookie",
		"Www-Authenticate", "Bearer realm=private-realm", "X-Refresh", fakeRefreshToken, "X-Secret", fakeClientSecret, tokenHeader, "v"))
	request := []string{"-H", "X-Refresh: " + fakeRefreshToken, "-H", "Cookie-Jar: " + fakeClientSecret,
		"--query", "s=" + fakeClientSecret, "--data", `{"a":"` + fakeAccessToken + `","r":"` + fakeRefreshToken + `"}`}
	c.mustRun(append([]string{"call", "gmail", "POST", "/gmail/v1/users/me/messages/send"}, request...)...)
	c.call(append([]string{"POST", c.evil.url("/x")}, request...)...)
	evil := strings.Replace(c.evil.url("/x"), "https://", "https://user:pw-in-userinfo@", 1)
	c.call("GET", evil)

	export := filepath.Join(privateTempDir(t), "log.jsonl")
	c.atTerminal()
	c.mustRun("log", "export", "-o", export)
	exported, _ := os.ReadFile(export)
	stored := strings.ToLower(rawLogText(t, c.home) + string(exported))
	for _, secret := range []string{fakeAccessToken, fakeRefreshToken, fakeClientSecret, "s3cr3t-cookie", "private-realm", "pw-in-userinfo"} {
		if strings.Contains(stored, strings.ToLower(secret)) {
			t.Errorf("the call log holds %q", secret)
		}
	}
	finished := c.logShow(c.logList("--app", "gmail", "--status", "200")[0].CallID).Events[1].Details.ResponseHeaders
	for _, name := range []string{"Set-Cookie", "Www-Authenticate"} {
		if got := finished[name]; len(got) != 1 || got[0] != "[redacted]" {
			t.Errorf("%s = %v, want its name with the value [redacted]", name, got)
		}
	}
}

func TestATokenEndpointCallIsRecordedWithoutBodiesOrQuery(t *testing.T) {
	c := newCallHarness(t)
	c.deps.catalogFS = pointAppAPIAt(t, c.deps.catalogFS, "gmail", strings.TrimPrefix(c.google.srv.URL, "http://"))
	c.call("POST", "/token", "--query", "grant=refresh_token", "--data", `{"refresh_token":"pasted-grant"}`)
	shown := c.logShow(c.lastCallID())
	started := shown.Events[0].Details
	if started.Query != "" || started.RequestBody != nil || started.Path != "/token" {
		t.Errorf("a token endpoint call was recorded with path %q, query %q and body %+v; want the path only", started.Path, started.Query, started.RequestBody)
	}
	if len(started.RequestHeaders) != 0 {
		t.Errorf("a token endpoint call kept request headers %v", started.RequestHeaders)
	}
	if strings.Contains(rawLogText(t, c.home), "pasted-grant") {
		t.Error("a token endpoint body reached the log")
	}
}

func TestVerifyNeverPrunes(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.atTerminal()
	c.mustRun("log", "retention", "set", "1")
	c.clock.Advance(72 * time.Hour)
	before := len(logRows(t, c.home))
	c.atTerminal()
	c.mustRun("log", "verify")
	if after := len(logRows(t, c.home)); after != before {
		t.Errorf("verify changed the log from %d to %d rows", before, after)
	}
}

func TestEveryPreSendRejectionIsRefused(t *testing.T) {
	cases := map[string]struct {
		setup func(c *callHarness)
		args  []string
		code  string
	}{
		"forbidden header": {args: []string{"GET", "/x", "-H", "Authorization: Bearer mine"}, code: "forbidden-header"},
		"bad query":        {args: []string{"GET", "/x", "--query", "novalue"}, code: "bad-query"},
		"bad path":         {args: []string{"GET", "relative"}, code: "bad-path"},
		"body too large": {args: []string{"POST", "/x", "--data", strings.Repeat("x", 64)}, code: "body-too-large",
			setup: func(*callHarness) {
				saved := maxRequestBody
				maxRequestBody = 16
				t.Cleanup(func() { maxRequestBody = saved })
			}},
		"unknown account":   {args: []string{"-a", "nope", "GET", "/x"}, code: "not-connected"},
		"ambiguous account": {args: []string{"GET", "/x"}, code: "account-required", setup: func(c *callHarness) { c.connect("home", "gmail") }},
		"needs reauth": {args: []string{"GET", "/x"}, code: "needs-reauth",
			setup: func(c *callHarness) { rawExec(t, c.home, `UPDATE accounts SET status = 'needs-reauth'`) }},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCallHarness(t)
			if tc.setup != nil {
				tc.setup(c)
			}
			if r := c.call(tc.args...); r.code == ExitOK {
				t.Fatal("the call succeeded")
			}
			order, events := eventsByCall(logRows(t, c.home))
			if len(order) != 1 || strings.Join(events[order[0]], ",") != "refused" {
				t.Fatalf("events = %v, want one refused call", events)
			}
			if listed := c.logList(); listed[0].Reason != tc.code || listed[0].App != "gmail" || listed[0].Outcome != "refused" {
				t.Errorf("log = %+v, want a refused gmail call with reason %s", listed[0], tc.code)
			}
			if n := len(c.api.requests()); n != 0 {
				t.Errorf("the provider received %d requests", n)
			}
		})
	}
}

func TestAFailedRenewalKeepsTheStatusItGot(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(requireToken("never-valid"))
	c.google.configure(func(g *fakeGoogle) { g.refreshError = "invalid_grant" })
	c.call("GET", "/gmail/v1/users/me/profile")
	rows := logRows(t, c.home)
	if last := rows[len(rows)-1]; last.Event != "finished" || last.Status != 401 {
		t.Errorf("closing event = %+v, want finished with the 401 it received", last)
	}
	finished := c.logShow(c.lastCallID()).Events[1]
	if !slices.Equal(finished.Details.Attempts, []int{401}) || finished.Details.Reason != "needs-reauth" || finished.Details.ResponseBody != nil {
		t.Errorf("finished = %+v, want attempts [401], reason needs-reauth and no body", finished.Details)
	}
}

func TestDeliveryFailuresAreFinishedWithTheirReason(t *testing.T) {
	cases := map[string]struct {
		handler func(n int, w http.ResponseWriter, r *http.Request)
		stdout  func() *bytes.Buffer
		broken  bool
		reason  string
	}{
		"credential echo": {handler: func(n int, w http.ResponseWriter, r *http.Request) {
			jsonBody(`{"t":"`+strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")+`"}`)(n, w, r)
		}, reason: "credential-echo"},
		"unsupported encoding": {handler: status(200, "zz", "Content-Encoding", "gzip"), reason: "unsupported-encoding"},
		"binary response":      {handler: status(200, "\x89PNG", "Content-Type", "image/png"), reason: "binary-response"},
		"closed stdout":        {handler: jsonBody(`{"ok":true}`), broken: true, reason: "output"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCallHarness(t)
			c.api.respond(tc.handler)
			args := []string{"call", "gmail", "GET", "/gmail/v1/users/me/profile"}
			if tc.broken {
				var stderr bytes.Buffer
				executeContext(context.Background(), args, brokenWriter{}, &stderr, c.deps)
			} else {
				c.run(args...)
			}
			listed := c.logList()
			if len(listed) != 1 || listed[0].Outcome != "finished" || listed[0].Status != 200 || listed[0].Reason != tc.reason {
				t.Errorf("log = %+v, want finished, status 200, reason %s", listed, tc.reason)
			}
		})
	}
}

func TestBodiesAreHashedInFullAndMarkedWhenPartlyRead(t *testing.T) {
	c := newParallelCallHarness(t)
	big := `"` + strings.Repeat("a", 3<<19) + `"`
	c.api.respond(jsonBody(big))
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	body := c.logShow(c.lastCallID()).Events[1].Details.ResponseBody
	if body.SHA256 != sha([]byte(big)) || !body.Truncated || body.Bytes != int64(len(big)) {
		t.Errorf("a capped body was recorded as %d bytes, sha %q, truncated %v; want the full size and digest", body.Bytes, body.SHA256, body.Truncated)
	}

	c.api.respond(status(200, "\x89PNG"+strings.Repeat("\x00", 64<<10), "Content-Type", "image/png"))
	c.call("GET", "/gmail/v1/users/me/profile")
	if body := c.logShow(c.lastCallID()).Events[1].Details.ResponseBody; body == nil || !body.Truncated {
		t.Errorf("a body read only in part was recorded as %+v, want it marked truncated", body)
	}
}

func TestExportLeavesNoTemporaryFile(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	dir := privateTempDir(t)
	export := filepath.Join(dir, "log.jsonl")
	if err := os.WriteFile(export, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.atTerminal()
	c.wantError(c.run("log", "export", "-o", export), ExitUsage, "file-exists")
	if data, _ := os.ReadFile(export); string(data) != "mine" {
		t.Errorf("a refused export changed the file: %q", data)
	}
	c.atTerminal()
	c.mustRun("log", "export", "-o", export, "--force")
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Errorf("the directory holds %d entries after the export, want only the export", len(entries))
	}
}
