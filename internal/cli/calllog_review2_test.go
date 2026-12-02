package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestAStartOnATamperedChainIsNotSent(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.api.mu.Lock()
	c.api.reqs = nil
	c.api.mu.Unlock()
	rawExec(t, c.home, `UPDATE meta SET value = 'x' WHERE key = 'call_log_head'`)
	env := c.wantError(c.call("GET", "/gmail/v1/users/me/profile"), ExitInternal, "log-unavailable")
	if !strings.Contains(env.Error.Message, "addition log verify") {
		t.Errorf("message = %q, want it to point at `addition log verify`", env.Error.Message)
	}
	if n := len(c.api.requests()); n != 0 {
		t.Errorf("the provider received %d requests", n)
	}
}

// storedText is every call_log value and every exported line, lower-cased.
func (c *callHarness) storedText() string {
	c.t.Helper()
	export := filepath.Join(privateTempDir(c.t), "log.jsonl")
	c.atTerminal()
	c.mustRun("log", "export", "-o", export)
	exported, _ := os.ReadFile(export)
	return strings.ToLower(rawLogText(c.t, c.home) + string(exported))
}

func (c *callHarness) wantNoneStored(secrets ...string) {
	c.t.Helper()
	stored := c.storedText()
	for _, secret := range secrets {
		for _, form := range []string{secret, url.QueryEscape(secret), url.PathEscape(secret)} {
			if strings.Contains(stored, strings.ToLower(form)) {
				c.t.Errorf("the call log holds %q", form)
			}
		}
	}
}

func TestCallerMetadataIsScrubbed(t *testing.T) {
	c := newCallHarness(t)
	dir := filepath.Join(privateTempDir(t), fakeClientSecret)
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	t.Setenv("ADDITION_AGENT", "agent-"+fakeAccessToken)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.call("GET", "https://"+fakeClientSecret+".example/x")
	c.wantNoneStored(fakeAccessToken, fakeClientSecret)
	if rows := logRows(t, c.home); !strings.Contains(rows[0].Agent, "[redacted]") {
		t.Errorf("claimed agent = %q, want the token replaced by [redacted]", rows[0].Agent)
	}
}

func TestEncodedSecretsAreScrubbed(t *testing.T) {
	c := newCallHarness(t)
	lowerHex := strings.ToLower(url.QueryEscape(fakeRefreshToken))
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile", "--query", "q="+fakeRefreshToken,
		"-H", "X-Enc: "+url.QueryEscape(fakeRefreshToken), "-H", "X-Lower: "+lowerHex)
	c.call("GET", "/gmail/v1/x/"+url.PathEscape(fakeRefreshToken))
	c.wantNoneStored(fakeRefreshToken)
	if strings.Contains(c.storedText(), lowerHex) {
		t.Error("the lower-case percent-encoding of a token was stored")
	}
}

func TestCredentialsReplacedDuringTheCallAreStillScrubbed(t *testing.T) {
	c := newCallHarness(t)
	c.google.configure(func(g *fakeGoogle) { g.rotateRefresh = true })
	c.expireToken()
	c.api.respond(status(200, `{}`, "Content-Type", "application/json", "X-Old-Access", fakeAccessToken))
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile", "-H", "X-Old-Refresh: "+fakeRefreshToken)
	c.wantNoneStored(fakeAccessToken, fakeRefreshToken)
}

func TestARefusedCallKeepsNoBodyOrQuery(t *testing.T) {
	c := newCallHarness(t)
	c.call("POST", c.evil.url("/x"), "--query", "a=kept-query", "--data", `{"kept":"body"}`)
	refused := c.logShow(c.lastCallID()).Events[0].Details
	if refused.Query != "" || refused.RequestBody != nil {
		t.Errorf("a refused call kept query %q and body %+v", refused.Query, refused.RequestBody)
	}
}

func TestTheClosingEventListsEveryAttempt(t *testing.T) {
	cases := map[string]struct {
		first int
		want  []int
	}{
		"renewed 401": {first: 401, want: []int{401, 200}},
		"retried 429": {first: 429, want: []int{429, 200}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCallHarness(t)
			c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
				if n == 1 {
					status(tc.first, `{}`)(n, w, r)
					return
				}
				jsonBody(`{}`)(n, w, r)
			})
			c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
			shown := c.logShow(c.lastCallID())
			if len(shown.Events) != 2 || !slices.Equal(shown.Events[1].Details.Attempts, tc.want) {
				t.Errorf("events = %+v, want one started and a finished listing attempts %v", shown.Events, tc.want)
			}
		})
	}
}

func TestListTimeFiltersUseTheStartedTime(t *testing.T) {
	c := newCallHarness(t)
	started := c.clock.Now()
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		c.clock.Advance(-2 * time.Hour) // the clock went back while the call ran
		jsonBody(`{}`)(n, w, r)
	})
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	listed := c.logList("--since", started.Add(-time.Hour).Format(time.RFC3339))
	if len(listed) != 1 || listed[0].Outcome != "finished" || listed[0].Status != 200 {
		t.Errorf("log = %+v, want the call finished with 200 whatever its closing row's time", listed)
	}
}

func TestFollowPicksUpAnAccountConnectedMeanwhile(t *testing.T) {
	c := newCallHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	polls := 0
	c.deps.sleep = func(ctx context.Context, _ time.Duration) error {
		polls++
		switch polls {
		case 1:
			c.connect("home", "gmail")
			c.run("call", "gmail", "-a", "home", "GET", "/gmail/v1/users/me/profile")
		case 3:
			cancel()
		}
		return ctx.Err()
	}
	c.atTerminal()
	r := c.runContext(ctx, nil, "log", "--follow", "--account", "gmail:home")
	var events []string
	for line := range strings.SplitSeq(strings.TrimSpace(r.stdout), "\n") {
		var e struct{ Event string }
		_ = json.Unmarshal([]byte(line), &e)
		events = append(events, e.Event)
	}
	if strings.Join(events, ",") != "started,finished" {
		t.Errorf("follow printed %v, want the new account's call", events)
	}
}

func TestListOpensOnlyTheRowsItReturns(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.api.respond(status(404, `{}`))
	c.call("GET", "/gmail/v1/users/me/profile")
	rawExec(t, c.home, `UPDATE call_log SET sealed = (SELECT sealed FROM call_log WHERE id = 3) WHERE id = 1`)
	if listed := c.logList("--status", "404"); len(listed) != 1 {
		t.Errorf("log --status 404 = %+v, want the 404 call", listed)
	}
}

func TestExportRefusesAParentDirLinkedIntoTheDataDir(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	link := filepath.Join(privateTempDir(t), "link")
	if err := os.Symlink(c.home, link); err != nil {
		t.Fatal(err)
	}
	c.atTerminal()
	c.wantError(c.run("log", "export", "-o", filepath.Join(link, "calls.jsonl")), ExitUsage, "bad-output")
	if _, err := os.Stat(filepath.Join(c.home, "calls.jsonl")); !os.IsNotExist(err) {
		t.Errorf("the export landed in the data dir: %v", err)
	}
}
