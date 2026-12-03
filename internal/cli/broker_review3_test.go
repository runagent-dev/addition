package cli

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
)

// beforeFirstRead runs once, when the transport first asks for the body.
type beforeFirstRead struct {
	io.ReadCloser
	once sync.Once
	run  func()
}

func (r *beforeFirstRead) Read(p []byte) (int, error) {
	r.once.Do(r.run)
	return r.ReadCloser.Read(p)
}

// betweenHeadersAndBody runs meanwhile after the broker accepted the first request's headers and before it has its body.
func betweenHeadersAndBody(meanwhile func()) *http.Client {
	transport := &http.Transport{ExpectContinueTimeout: time.Minute, DisableKeepAlives: true}
	var first atomic.Bool
	return &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == brokerchan.RPCPath && first.CompareAndSwap(false, true) {
			r.Header.Set("Expect", "100-continue")
			r.Body = &beforeFirstRead{ReadCloser: r.Body, run: meanwhile}
		}
		return transport.RoundTrip(r)
	})}
}

func TestARequestAdmittedUnderARemovedGrantNeverRunsUnderItsReplacement(t *testing.T) {
	for name, args := range map[string][]string{
		"a call":   {"call", "gmail", "GET", profilePath},
		"a logout": {"remote", "logout"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			value := b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h", "--name", "builder")
			remote, err := brokerchan.ParseRemoteValue(value)
			if err != nil {
				t.Fatal(err)
			}
			c := b.newClient()
			c.setRemote(value)
			c.deps.brokerHTTPClient = betweenHeadersAndBody(func() {
				b.mustAdmin("serve", "clients", "remove", "builder")
				b.pair(b.newClient(), pairOptions{meanwhile: func(code string) { pairKey(t, b, code, remote) }})
			})

			r := c.run(args...)

			b.wantError(r, ExitNeedsConnect, "remote-denied")
			if len(b.api.requests()) != 0 {
				t.Error("the old grant's request was sent")
			}
			if rows := b.clientRows(); len(rows) != 1 || rows[0]["state"] != "active" {
				t.Errorf("the replacement grant = %v", rows)
			}
		})
	}
}

func TestADelayedLocalLogoutKeepsANewerLogin(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()
	lookup := c.deps.env.LookupEnv
	var delayed atomic.Bool
	// The master key is looked up after the command saw a login and before it deletes one.
	c.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_MASTER_KEY" && delayed.CompareAndSwap(false, true) {
			c.mustRun("remote", "logout", "--local")
			if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
				t.Errorf("new login: %s", p.login.stderr)
			}
		}
		return lookup(key)
	}

	b.wantError(c.run("remote", "logout", "--local"), ExitUsage, "login-changed")

	if rows := c.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"work"`) {
		t.Errorf("the newer login was erased: %s", rows.stdout)
	}
}

func TestADamagedAccountNeverKeepsAClientFromBeingRemoved(t *testing.T) {
	for name, alias := range map[string]string{"granted": "work", "ungranted": hiddenAlias} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
			rawExec(t, b.home, `UPDATE accounts SET scopes = 'not json' WHERE alias = '`+alias+`'`)
			if alias == hiddenAlias {
				if rows := b.clientRows(); len(rows) != 1 {
					t.Fatalf("clients = %v", rows)
				}
			}

			b.mustAdmin("serve", "clients", "remove", "builder")

			b.wantError(c.run("accounts", "list"), ExitNeedsConnect, "remote-denied")
		})
	}
}

func TestAnUnsignedAnswerToACallLeavesItsOutcomeUnknown(t *testing.T) {
	for _, status := range []int{
		http.StatusUnauthorized, http.StatusForbidden, http.StatusConflict, http.StatusRequestEntityTooLarge,
		http.StatusTooManyRequests, http.StatusBadGateway,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.unattendedClient()
			c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				resp, err := http.DefaultTransport.RoundTrip(r)
				if err == nil {
					_ = resp.Body.Close()
					resp.StatusCode, resp.Body = status, http.NoBody
				}
				return resp, err
			})}

			r := c.run("call", "gmail", "POST", profilePath, "--data", `{}`)

			if r.code == ExitOK || !strings.Contains(r.stderr, "may have run") || strings.Contains(r.stderr, "try again") {
				t.Errorf("exit %d: %s", r.code, r.stderr)
			}
		})
	}
}

func TestAnOversizedCallerFieldIsNotLogged(t *testing.T) {
	b := newBrokerHarness(t)
	remote, err := brokerchan.ParseRemoteValue(b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := brokerchan.NewClient(remote.URL, brokerchan.ClientOptions{Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	huge := func(mark string) string { return strings.Repeat(mark, 1<<20) }

	_, err = client.Do(context.Background(), remote.Broker, remote.Key, brokerchan.Request{Op: brokerchan.OpCall,
		Args:   []byte(`{"app":"gmail","method":"GET","path":"` + profilePath + `"}`),
		Caller: brokerchan.Caller{Agent: huge("q"), Cwd: huge("z"), Parent: huge("j")},
	})
	if err != nil {
		t.Fatal(err)
	}

	rows := decodeJSON[[]map[string]any](t, b.mustAdmin("log"))
	show := b.mustAdmin("log", "show", rows[0]["call_id"].(string)).stdout
	if containsAny(show, "qqqqqqqq", "zzzzzzzz", "jjjjjjjj") {
		t.Errorf("an oversized field was kept: %.300s", show)
	}
}

func TestAPairingStatusPollNeverOutwaitsTheInviteByLong(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	var longest atomic.Int64
	c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == brokerchan.RPCPath {
			wait := time.Duration(1<<63 - 1)
			if deadline, ok := r.Context().Deadline(); ok {
				wait = time.Until(deadline)
			}
			longest.Store(max(longest.Load(), int64(wait)))
		}
		return http.DefaultTransport.RoundTrip(r)
	})}
	var polled time.Duration

	p := b.pair(c, pairOptions{beforeConfirm: func() { polled = time.Duration(longest.Load()) }})

	if p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	if polled == 0 || polled > 30*time.Second {
		t.Errorf("a status poll may wait %v", polled)
	}
}
