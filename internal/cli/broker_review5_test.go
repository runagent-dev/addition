package cli

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestADamagedUngrantedCredentialWithholdsASentWritesResponse(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	rawExec(t, b.home, `UPDATE credentials SET access_token_encrypted = 'AAAA'
		WHERE account_id = (SELECT id FROM accounts WHERE alias = '`+hiddenAlias+`')`)

	r := c.run("call", "gmail", "POST", profilePath, "--data", `{}`)

	if env := b.wantError(r, ExitUpstreamServer, "broker-error"); !strings.Contains(env.Error.Message, "may have run") {
		t.Errorf("message = %q", env.Error.Message)
	}
	if sent := len(b.api.requests()); sent != 1 || r.stdout != "" {
		t.Errorf("%d requests sent, stdout %q", sent, r.stdout)
	}
}

func TestALiveCheckNeverReportsAReconnectedAccountFromItsOldProbe(t *testing.T) {
	for name, tc := range map[string]struct {
		forwarded bool
		named     bool
		exit      int
		code      string
	}{
		"forwarded":       {forwarded: true},
		"forwarded named": {forwarded: true, named: true, exit: ExitPolicyDenied, code: "not-granted"},
		"local":           {},
		"local named":     {named: true, exit: ExitUsage, code: "account-changed"},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			b.shutdown()
			var reconnected atomic.Bool
			base := b.transport
			b.deps.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				resp, err := base.RoundTrip(r)
				ofWork := r.Header.Get("Authorization") == "Bearer "+fakeAccessToken
				if ofWork && strings.HasSuffix(r.URL.Path, "/userinfo") && reconnected.CompareAndSwap(false, true) {
					b.replaceCredential("gmail", "work", vault.Credential{AccessToken: "ya29.fake-access-token-0001-new"})
				}
				return resp, err
			})}
			b.serve()
			args := []string{"accounts", "check", "--live"}
			if tc.named {
				args = append(args, "gmail:work")
			}
			var r result
			if tc.forwarded {
				r = b.unattendedClient().run(args...)
			} else {
				r = b.admin(nil, args...)
			}

			if !reconnected.Load() || strings.Contains(r.stdout, `"alias":"work"`) {
				t.Errorf("the old probe was reported: %d %s %s", r.code, r.stdout, r.stderr)
			}
			if tc.named {
				b.wantError(r, tc.exit, tc.code)
			} else if r.code != ExitOK {
				t.Errorf("check = %d %s", r.code, r.stderr)
			}
		})
	}
}

func TestAServeThatNeverListenedLeavesTheVaultFreeToLogIn(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	c.mustRun("init", "--key-file")
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	d := c.deps
	d.prompter = &scriptedPrompter{interactive: true}
	if r := b.execute(context.Background(), d, "serve", "--listen", taken.Addr().String()); r.code == ExitOK {
		t.Fatal("serve listened on a taken port")
	}

	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		t.Errorf("login after a failed serve: %d %s", p.login.code, p.login.stderr)
	}
}

func TestASignedInterruptedCallWarnsThatItMayHaveRun(t *testing.T) {
	b := newBrokerHarness(t)
	b.shutdown()
	base := b.transport
	b.deps.httpClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != profilePath {
			return base.RoundTrip(r)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(iotest.ErrReader(context.Canceled)), Request: r}, nil
	})}
	b.serve()
	c := b.unattendedClient()

	r := c.run("call", "gmail", "POST", profilePath, "--data", `{}`)

	if env := b.wantError(r, ExitInternal, "interrupted"); !strings.Contains(env.Error.Message, "may have run") {
		t.Errorf("message = %q", env.Error.Message)
	}
}

func TestACallRefusedForItsArgumentsIsLoggedWithoutThem(t *testing.T) {
	const marker = "argument-marker"
	long := marker + strings.Repeat("a", 17<<10)
	for name, args := range map[string]string{
		"oversized":     `{"app":"gmail","method":"GET","path":"/` + long + `"}`,
		"unknown field": `{"app":"gmail","` + marker + `":1}`,
		"wrong type":    `{"app":"gmail","path":"/` + marker + `","method":5}`,
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			remote, err := brokerchan.ParseRemoteValue(b.issue("--allow", "gmail:work", "--name", "builder"))
			if err != nil {
				t.Fatal(err)
			}
			client, err := brokerchan.NewClient(remote.URL, brokerchan.ClientOptions{Now: b.clock.Now})
			if err != nil {
				t.Fatal(err)
			}

			response, err := client.Do(context.Background(), remote.Broker, remote.Key,
				brokerchan.Request{Op: brokerchan.OpCall, Args: json.RawMessage(args)})

			if err != nil || response.Error == nil || response.Error.Exit != ExitUsage {
				t.Fatalf("response = %+v %v", response.Error, err)
			}
			rows := decodeJSON[[]map[string]any](t, b.mustAdmin("log"))
			if len(rows) != 1 {
				t.Fatalf("%d rows in the log", len(rows))
			}
			show := b.mustAdmin("log", "show", rows[0]["call_id"].(string))
			if !containsEvery(show.stdout, `"outcome":"refused"`, `"name":"builder"`, `"`+response.Error.Code+`"`) {
				t.Errorf("show = %s", show.stdout)
			}
			if strings.Contains(show.stdout, marker) {
				t.Errorf("the refused arguments were kept: %.500s", show.stdout)
			}
		})
	}
}
