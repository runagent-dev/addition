package cli

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/vault"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// beforeAnswer is a prompter that runs once, between a prompt and the answer a person types to it.
type beforeAnswer struct {
	meanwhile func() string
}

func (beforeAnswer) Interactive() bool             { return true }
func (p beforeAnswer) ReadSecret() (string, error) { return p.meanwhile(), nil }

func (b *brokerHarness) pairedClient() *thinClient {
	b.t.Helper()
	c := b.newClient()
	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		b.t.Fatalf("login: %s", p.login.stderr)
	}
	return c
}

func TestASyncJoinStartedBeforeARemoteLoginStoresNothing(t *testing.T) {
	b := newBrokerHarness(t)
	zero := time.Duration(0)
	b.deps.syncWait = &zero
	folder := privateTempDir(t)
	b.mustAdmin("sync", "init", "--mailbox", folder)
	b.term.Reset()
	b.mustAdmin("sync", "invite")
	code := inviteCodeText.FindString(b.term.String())
	if code == "" {
		t.Fatalf("no invite code: %q", b.term.String())
	}
	c := b.newClient()
	join := c.deps
	join.prompter = beforeAnswer{meanwhile: func() string {
		if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
			t.Errorf("login: %s", p.login.stderr)
		}
		return code
	}}

	r := b.execute(context.Background(), join, "sync", "join", "--mailbox", folder, "--key-file")

	b.wantError(r, ExitUsage, "remote-logged-in")
	state, err := vault.Inspect(context.Background(), c.deps.env)
	if err != nil || !state.RemoteMarked || state.Synced || state.Accounts != 0 || state.Clients != 0 {
		t.Errorf("the thin client's vault = %+v %v", state, err)
	}
}

func TestALiveCheckNeverReportsAnAccountOutsideTheGrant(t *testing.T) {
	const scope = "https://scope.example/ungranted"
	for name, tc := range map[string]struct {
		args    []string
		damaged bool
	}{
		"every account":          {args: []string{"accounts", "check", "--live"}},
		"one named":              {args: []string{"accounts", "check", "--live", "gmail:work"}},
		"a damaged one in place": {args: []string{"accounts", "check", "--live"}, damaged: true},
	} {
		args := tc.args
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			b.shutdown()
			var reassigned atomic.Bool
			b.deps.beforeLiveToken = func() {
				if reassigned.CompareAndSwap(false, true) {
					b.mustAdmin("accounts", "remove", "gmail:work")
					b.seedAccountWithScopes("gmail", "work", "9009", []string{scope}, vault.Credential{AccessToken: "ya29.fake-access-token-0001-new"})
					if tc.damaged {
						rawExec(t, b.home, `UPDATE accounts SET scopes = 'not json' WHERE alias = 'work'`)
					}
				}
			}
			b.serve()
			c := b.unattendedClient()

			r := c.run(args...)

			if strings.Contains(r.stdout, scope) {
				t.Errorf("an account outside the grant was reported: %s", r.stdout)
			}
			if len(args) == 4 {
				b.wantError(r, ExitPolicyDenied, "not-granted")
			} else if r.code != ExitOK || strings.TrimSpace(r.stdout) != "[]" {
				t.Errorf("check = %d %s %s", r.code, r.stdout, r.stderr)
			}
		})
	}
}

func TestARemovedClientCausesNoFurtherProbe(t *testing.T) {
	for name, removeAt := range map[string]string{"between probes": "probe", "before the first probe": "token"} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			b.seedAccount("gmail", "third", "3003", vault.Credential{AccessToken: "ya29.fake-access-token-0001-third"})
			b.shutdown()
			var probes atomic.Int32
			var removed atomic.Bool
			remove := func() {
				if removed.CompareAndSwap(false, true) {
					b.mustAdmin("serve", "clients", "remove", "builder")
				}
			}
			base := b.transport
			b.deps.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if strings.HasSuffix(r.URL.Path, "/userinfo") {
					probes.Add(1)
					remove()
				}
				return base.RoundTrip(r)
			})}
			if removeAt == "token" {
				b.deps.beforeLiveToken = remove
			}
			b.serve()
			c := b.unattendedClient("--allow", "gmail:work", "--allow", "gmail:third", "--name", "builder")

			b.wantError(c.run("accounts", "check", "--live"), ExitNeedsConnect, "remote-denied")

			if want := map[string]int32{"probe": 1, "token": 0}[removeAt]; probes.Load() != want {
				t.Errorf("%d identity requests, want %d", probes.Load(), want)
			}
		})
	}
}

func (b *brokerHarness) refreshes() int {
	b.google.mu.Lock()
	defer b.google.mu.Unlock()
	return len(b.google.refreshes)
}

func TestARemovedClientsRejectedTokenIsNotRenewed(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		b.mustAdmin("serve", "clients", "remove", "builder")
		status(401, `{}`, "Content-Type", "application/json")(n, w, r)
	})

	b.wantError(c.run("call", "gmail", "GET", profilePath), ExitNeedsConnect, "remote-denied")

	if b.refreshes() != 0 || len(b.api.requests()) != 1 {
		t.Errorf("%d refreshes and %d requests after removal", b.refreshes(), len(b.api.requests()))
	}
}

func TestAGrantThatExpiresDuringACallIsNotUsedFurther(t *testing.T) {
	for name, tc := range map[string]struct {
		respond func(w http.ResponseWriter)
	}{
		"before the response is sealed": {func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"private":"data"}`)
		}},
		"before a retry": {func(w http.ResponseWriter) {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}},
		"before a renewal": {func(w http.ResponseWriter) { w.WriteHeader(http.StatusUnauthorized) }},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.unattendedClient()
			b.api.respond(func(_ int, w http.ResponseWriter, _ *http.Request) {
				b.clock.Advance(2 * time.Hour)
				tc.respond(w)
			})

			r := c.run("call", "gmail", "GET", profilePath)

			b.wantError(r, ExitNeedsConnect, "remote-denied")
			if r.stdout != "" || b.refreshes() != 0 || len(b.api.requests()) != 1 {
				t.Errorf("stdout %q, %d refreshes, %d requests", r.stdout, b.refreshes(), len(b.api.requests()))
			}
		})
	}
	t.Run("before the call is sent", func(t *testing.T) {
		b := newBrokerHarness(t)
		b.expireToken()
		c := b.unattendedClient()
		b.google.configure(func(g *fakeGoogle) { g.onToken = func() { b.clock.Advance(2 * time.Hour) } })

		b.wantError(c.run("call", "gmail", "GET", profilePath), ExitNeedsConnect, "remote-denied")

		if len(b.api.requests()) != 0 {
			t.Error("a call was sent for an expired client")
		}
	})
}

func TestTwoRemoteLoginsAtOnceKeepOne(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	var second pairing

	first := b.pair(c, pairOptions{beforeConfirm: func() { second = b.pair(c, pairOptions{}) }})

	if second.login.code != ExitOK {
		t.Fatalf("second login: %s", second.login.stderr)
	}
	b.wantError(first.login, ExitUsage, "remote-logged-in")
	if rows := b.clientRows(); len(rows) != 1 {
		t.Errorf("a grant was left whose key is lost: %v", rows)
	}
	if rows := c.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"work"`) {
		t.Errorf("the kept login does not work: %s", rows.stdout)
	}
}

func TestADelayedLogoutKeepsANewerLogin(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()
	var delayed atomic.Bool
	c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if r.URL.Path == brokerchan.RPCPath && delayed.CompareAndSwap(false, true) {
			c.mustRun("remote", "logout", "--local")
			if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
				t.Errorf("new login: %s", p.login.stderr)
			}
		}
		return resp, err
	})}

	b.wantError(c.run("remote", "logout"), ExitUsage, "login-changed")

	if rows := c.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"work"`) {
		t.Errorf("the newer login was erased: %s", rows.stdout)
	}
}

func TestLogoutKeepsTheKeyOnAnUnsignedRefusal(t *testing.T) {
	for _, tc := range []struct {
		status, exit int
		code         string
	}{
		{http.StatusForbidden, ExitUpstreamServer, "broker-error"},
		{http.StatusUnauthorized, ExitNeedsConnect, "remote-denied"},
	} {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			b := newBrokerHarness(t)
			stored, named := b.pairedClient(), b.unattendedClient()
			var refusing atomic.Bool
			proxy := &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if refusing.Load() {
					return &http.Response{StatusCode: tc.status, Header: http.Header{}, Body: http.NoBody, Request: r}, nil
				}
				return http.DefaultTransport.RoundTrip(r)
			})}
			for _, c := range []*thinClient{stored, named} {
				c.deps.brokerHTTPClient = proxy
				refusing.Store(true)
				r := c.run("remote", "logout")
				b.wantError(r, tc.exit, tc.code)
				refusing.Store(false)
				c.mustRun("call", "gmail", "GET", profilePath)
			}

			refusing.Store(true)
			if out := decodeSummary(t, stored.mustRun("remote", "logout", "--local").stdout); out["broker_confirmed"] != false {
				t.Errorf("logout = %v", out)
			}
			b.wantError(stored.run("remote", "logout"), ExitUsage, "not-logged-in")
		})
	}
}

func TestForwardedCommandsCarryTheBrokersSyncNotices(t *testing.T) {
	b := newBrokerHarness(t)
	b.mustAdmin("sync", "init", "--mailbox", privateTempDir(t))
	b.shutdown()
	var down atomic.Bool
	b.deps.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
		if down.Load() {
			return nil, mailbox.ErrUnreachable
		}
		return mailbox.OpenFolderContext(ctx, location)
	}
	b.serve()
	c := b.unattendedClient()
	forwarded := [][]string{
		{"accounts", "list"}, {"accounts", "show", "gmail:work"}, {"accounts", "check"}, {"call", "gmail", "GET", profilePath},
	}
	wantNotice := func(code string) {
		t.Helper()
		for _, args := range forwarded {
			r := c.mustRun(args...)
			if code == "" && strings.Contains(r.stderr, "notice") || code != "" && !strings.Contains(r.stderr, `"code":"`+code+`"`) {
				t.Errorf("%v: stderr = %q, want notice %q", args, r.stderr, code)
			}
			if strings.Contains(r.stdout, "notice") {
				t.Errorf("%v: a notice went to stdout", args)
			}
		}
	}
	wantNotice("")

	down.Store(true)
	b.mustAdmin("accounts", "default", "gmail:work")
	wantNotice("sync-pending")
	if r := c.run("accounts", "show", "gmail:nobody"); !strings.Contains(r.stderr, "sync-pending") || !strings.Contains(r.stderr, "not-granted") {
		t.Errorf("a failed command: %q", r.stderr)
	}

	down.Store(false)
	wantNotice("")

	down.Store(true)
	b.clock.Advance(10 * time.Minute)
	wantNotice("sync-unavailable")

	down.Store(false)
	wantNotice("")
}
