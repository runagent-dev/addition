package cli

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestADelayedLogoutEndsOnlyTheLoginItBeganWith(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()
	lookup := c.deps.env.LookupEnv
	var delayed atomic.Bool
	// The master key is looked up after the command saw a login and before it uses one.
	c.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_MASTER_KEY" && delayed.CompareAndSwap(false, true) {
			c.mustRun("remote", "logout", "--local")
			if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
				t.Errorf("new login: %s", p.login.stderr)
			}
		}
		return lookup(key)
	}

	b.wantError(c.run("remote", "logout"), ExitUsage, "login-changed")

	if rows := c.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"work"`) {
		t.Errorf("the newer login was ended: %s", rows.stdout)
	}
}

func TestABulkLiveCheckDropsAnAccountReassignedDuringALaterProbe(t *testing.T) {
	const scope = "https://scope.example/ungranted"
	for name, forwarded := range map[string]bool{"forwarded": true, "local": false} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			b.seedAccount("gmail", "third", "3003", vault.Credential{AccessToken: "ya29.fake-access-token-0001-third"})
			b.shutdown()
			var probes atomic.Int32
			base := b.transport
			b.deps.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				// "third" sorts before "work", so the second probe is of work.
				if strings.HasSuffix(r.URL.Path, "/userinfo") && probes.Add(1) == 2 {
					b.mustAdmin("accounts", "remove", "gmail:third")
					b.seedAccountWithScopes("gmail", "third", "9009", []string{scope}, vault.Credential{AccessToken: "ya29.fake-access-token-0001-new"})
				}
				return base.RoundTrip(r)
			})}
			b.serve()
			var r result
			if forwarded {
				r = b.unattendedClient("--allow", "gmail:work", "--allow", "gmail:third").run("accounts", "check", "--live")
			} else {
				r = b.admin(nil, "accounts", "check", "--live")
			}

			if r.code != ExitOK || !strings.Contains(r.stdout, `"alias":"work"`) {
				t.Fatalf("check = %d %s %s", r.code, r.stdout, r.stderr)
			}
			if strings.Contains(r.stdout, `"alias":"third"`) || strings.Contains(r.stdout, scope) {
				t.Errorf("the reassigned alias was reported: %s", r.stdout)
			}
		})
	}
}

func TestAnInterruptedForwardedCallWarnsThatItMayHaveRun(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	ctx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err == nil {
			_ = resp.Body.Close()
		}
		interrupt()
		return nil, context.Canceled
	})}

	r := b.execute(ctx, c.deps, "call", "gmail", "POST", profilePath, "--data", `{}`)

	if env := b.wantError(r, ExitInternal, "interrupted"); !strings.Contains(env.Error.Message, "may have run") {
		t.Errorf("message = %q", env.Error.Message)
	}
}

// unanswered is a person who types the secret and then leaves the next question open.
type unanswered struct {
	secret string
	asked  func()
	gone   <-chan struct{}
}

func (unanswered) Interactive() bool             { return true }
func (u unanswered) ReadSecret() (string, error) { return u.secret, nil }

func (u unanswered) ReadLine() (string, error) {
	u.asked()
	<-u.gone
	return "", context.Canceled
}

func leftOpen(t *testing.T) <-chan struct{} {
	gone := make(chan struct{})
	t.Cleanup(func() { close(gone) })
	return gone
}

func await[T any](t *testing.T, ch <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(20 * time.Second):
		t.Fatal(what + " never happened")
		panic("unreachable")
	}
}

// until returns nil once reached is closed.
func until(reached <-chan struct{}) func(context.Context, time.Time) error {
	return func(ctx context.Context, _ time.Time) error {
		select {
		case <-reached:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// startInvite runs `serve invite` in the background and returns the code it shows.
func (b *brokerHarness) startInvite(ctx context.Context, d deps) (string, <-chan result) {
	b.t.Helper()
	b.term.Reset()
	invited := make(chan result, 1)
	shown := make(chan struct{})
	var once sync.Once
	wait := d.sleep
	d.sleep = func(ctx context.Context, dur time.Duration) error {
		once.Do(func() { close(shown) })
		return wait(ctx, dur)
	}
	go func() { invited <- b.execute(ctx, d, "serve", "invite", "--allow", "gmail:work") }()
	await(b.t, shown, "the invite code")
	code := brokerCode.FindString(b.term.String())
	b.mu.Lock()
	b.secrets = append(b.secrets, code)
	b.mu.Unlock()
	return code, invited
}

func TestTheBrokersPromptEndsWithItsInvite(t *testing.T) {
	for name, tc := range map[string]struct {
		interrupt bool
		exit      int
		code      string
	}{
		"expired":     {exit: ExitUsage, code: "invite-expired"},
		"interrupted": {interrupt: true, exit: ExitInternal, code: "interrupted"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			remote, err := brokerchan.ParseRemoteValue(b.issue("--allow", "gmail:work", "--name", "other"))
			if err != nil {
				t.Fatal(err)
			}
			if _, remote.Key, err = ed25519.GenerateKey(rand.Reader); err != nil {
				t.Fatal(err)
			}
			ctx, interrupt := context.WithCancel(context.Background())
			defer interrupt()
			asked, expired, paired := make(chan struct{}), make(chan struct{}), make(chan struct{})
			d := b.brokerDeps()
			d.prompter = unanswered{asked: func() { close(asked) }, gone: leftOpen(t)}
			d.until = until(expired)
			d.sleep = func(ctx context.Context, _ time.Duration) error {
				select {
				case <-paired:
				case <-ctx.Done():
				}
				return ctx.Err()
			}
			code, invited := b.startInvite(ctx, d)
			pairKey(t, b, code, remote)
			close(paired)
			await(t, asked, "the question")

			if tc.interrupt {
				interrupt()
			} else {
				close(expired)
			}

			b.wantError(await(t, invited, "the end of serve invite"), tc.exit, tc.code)
			if rows := b.clientRows(); len(rows) != 1 || rows[0]["name"] != "other" {
				t.Errorf("clients = %v", rows)
			}
		})
	}
}

func TestTheClientsPromptEndsWithItsInvite(t *testing.T) {
	b := newBrokerHarness(t)
	ctx, stopInvite := context.WithCancel(context.Background())
	d := b.brokerDeps()
	d.sleep = func(ctx context.Context, _ time.Duration) error { <-ctx.Done(); return ctx.Err() }
	code, invited := b.startInvite(ctx, d)
	defer func() { stopInvite(); await(t, invited, "the end of serve invite") }()
	c := b.newClient()
	asked := make(chan struct{})
	client := c.deps
	client.prompter = unanswered{secret: code, asked: func() { close(asked) }, gone: leftOpen(t)}
	client.until = until(asked)
	loggedIn := make(chan result, 1)

	go func() { loggedIn <- b.execute(context.Background(), client, "remote", "login", "--key-file") }()

	b.wantError(await(t, loggedIn, "the end of remote login"), ExitUsage, "invite-expired")
	if rows := b.clientRows(); len(rows) != 0 {
		t.Errorf("the pending client was kept: %v", rows)
	}
}

func TestAnUnreadableOAuthClientIsABrokerError(t *testing.T) {
	for name, args := range map[string][]string{
		"list":  {"accounts", "list"},
		"show":  {"accounts", "show", "gmail:work"},
		"check": {"accounts", "check"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.unattendedClient()
			rawExec(t, b.home, `UPDATE oauth_clients SET client_secret_encrypted = 'AAAA'`)

			b.wantError(c.run(args...), ExitUpstreamServer, "broker-error")
		})
	}
}

func TestAForwardedLiveCheckThatCannotStoreARefreshIsABrokerError(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	c.setRemote(b.issue("--allow", "gmail:work", "--reusable", "--expires", "24h"))
	b.expireToken()
	rawExec(t, b.home, `CREATE TRIGGER broken BEFORE UPDATE ON credentials BEGIN SELECT RAISE(ABORT, 'disk full'); END`)

	b.wantError(c.run("accounts", "check", "--live"), ExitUpstreamServer, "broker-error")
}

func TestServeWithoutIPv6LoopbackStillKeepsOtherUIsAway(t *testing.T) {
	withoutIPv6 := func(context.Context) bool { return false }
	t.Run("refuses beside a running UI", func(t *testing.T) {
		b := newBrokerHarness(t)
		b.shutdown()
		ui, err := uiserver.Launch(context.Background(), uiserver.Config{Service: b.brokerDeps().serviceDeps()})
		if err != nil {
			t.Fatal(err)
		}
		ctx, stop := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- ui.Serve(ctx) }()
		defer func() { stop(); <-done }()
		b.deps.ipv6Loopback = withoutIPv6
		started, stopServe := context.WithCancel(context.Background())
		d := b.brokerDeps()
		d.brokerReady = func(string) { stopServe() }
		defer stopServe()

		b.wantError(b.execute(started, d, "serve", "--listen", "127.0.0.1:0"), ExitUsage, "ui-running")
	})
	t.Run("lets none start while it runs", func(t *testing.T) {
		b := newBrokerHarness(t)
		b.shutdown()
		b.deps.ipv6Loopback = withoutIPv6
		b.serve()
		cfg := uiserver.Config{Service: b.brokerDeps().serviceDeps()}
		cfg.Service.Sleep = func(context.Context, time.Duration) error { return nil }

		ui, err := uiserver.Launch(context.Background(), cfg)

		if err == nil {
			ui.Close()
			t.Fatal("a UI started beside the device listener")
		}
		b.shutdown()
		if ui, err = uiserver.Launch(context.Background(), cfg); err != nil {
			t.Fatalf("after serve stopped: %v", err)
		}
		ui.Close()
	})
}
