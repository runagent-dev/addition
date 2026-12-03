package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestARequestDoesNotOutliveItsGrantWhenTheKeyIsPairedAgain(t *testing.T) {
	b := newBrokerHarness(t)
	value := b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h", "--name", "builder")
	remote, err := brokerchan.ParseRemoteValue(value)
	if err != nil {
		t.Fatal(err)
	}
	c := b.newClient()
	c.setRemote(value)
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		b.mustAdmin("serve", "clients", "remove", "builder")
		b.pair(b.newClient(), pairOptions{meanwhile: func(code string) { pairKey(t, b, code, remote) }})
		jsonBody(`{"private":"data"}`)(n, w, r)
	})

	r := c.run("call", "gmail", "GET", profilePath)

	if rows := b.clientRows(); len(rows) != 1 || rows[0]["state"] != "active" {
		t.Fatalf("the key was not paired again: %v", rows)
	}
	b.wantError(r, ExitNeedsConnect, "remote-denied")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}
}

// pairKey sends a pairing request for a key that already exists, using an invite's code.
func pairKey(t *testing.T, b *brokerHarness, code string, remote brokerchan.Remote) {
	t.Helper()
	invite, err := brokerchan.ParseInvite(code)
	if err != nil {
		t.Error(err)
		return
	}
	client, err := brokerchan.NewClient(invite.URL, brokerchan.ClientOptions{Now: b.clock.Now})
	if err != nil {
		t.Error(err)
		return
	}
	request := brokerchan.NewPairRequest(invite.Fingerprint, invite.ID(), invite.MACKey(), remote.Key)
	if _, err := client.Pair(context.Background(), remote.Broker, request); err != nil {
		t.Error(err)
	}
}

func TestAMalformedUngrantedAccountBreaksNoGrantedRequest(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	rawExec(t, b.home, `UPDATE accounts SET scopes = 'not json' WHERE alias = '`+hiddenAlias+`'`)

	for _, args := range [][]string{
		{"accounts", "list"}, {"accounts", "show", "gmail:work"}, {"accounts", "check"}, {"search", "mail"},
		{"call", "gmail", "GET", profilePath},
	} {
		c.mustRun(args...)
	}
}

func TestLogoutLocalSendsNothing(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()
	var sent atomic.Int32
	c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		sent.Add(1)
		return http.DefaultTransport.RoundTrip(r)
	})}

	out := decodeSummary(t, c.mustRun("remote", "logout", "--local").stdout)

	if sent.Load() != 0 || out["broker_confirmed"] != false {
		t.Errorf("%d requests, logout = %v", sent.Load(), out)
	}
	if rows := b.clientRows(); len(rows) != 1 {
		t.Errorf("clients = %v", rows)
	}
}

func TestADamagedStoredLoginCanBeForgotten(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()
	rawExec(t, c.home, `UPDATE broker_state SET body_encrypted = 'AAAA' WHERE key = 'remote'`)

	b.wantError(c.run("accounts", "list"), ExitUsage, "invalid-remote")
	c.mustRun("remote", "logout", "--local")

	if rows := c.mustRun("accounts", "list"); strings.TrimSpace(rows.stdout) != "[]" {
		t.Errorf("local rows = %s", rows.stdout)
	}
}

func TestAStorageFailureDuringAnOperationIsABrokerError(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	rawExec(t, b.home, `ALTER TABLE credentials RENAME TO credentials_gone`)

	b.wantError(c.run("accounts", "list"), ExitUpstreamServer, "broker-error")
}

func TestRemoteLoginRefusesAVaultWithHistory(t *testing.T) {
	for name, use := range map[string]func(*testing.T, *vault.Store){
		"a removed account": func(t *testing.T, s *vault.Store) {
			ctx := context.Background()
			err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
				if _, err := tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "gone", Subject: "1"}); err != nil {
					return err
				}
				return tx.RemoveAccount(ctx, "gmail", "gone")
			})
			if err != nil {
				t.Fatal(err)
			}
		},
		"a logged call": func(t *testing.T, s *vault.Store) {
			row := vault.CallRecord{CallID: "0011223344556677", Event: vault.CallRefused, Method: "GET"}
			if _, err := s.AppendCall(context.Background(), row); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.newClient()
			c.mustRun("init", "--key-file")
			s := openVaultAt(t, c.deps.env, c.home)
			use(t, s)
			c.deps.prompter = &scriptedPrompter{interactive: true, answers: []string{"unused"}}

			b.wantError(c.run("remote", "login"), ExitUsage, "vault-not-empty")
		})
	}
}

func TestServeNeverPreparesABrokerInAThinVault(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.pairedClient()

	err := c.deps.service().PrepareBroker(context.Background(), "")

	if err == nil || asError(err).Code != "remote-logged-in" {
		t.Fatalf("PrepareBroker = %v", err)
	}
	state, err := vault.Inspect(context.Background(), c.deps.env)
	if err != nil || state.Broker {
		t.Errorf("a broker identity was made in a thin vault: %+v %v", state, err)
	}
}

func TestADeniedForwardedCallWarnsThatItMayHaveRun(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		b.mustAdmin("serve", "clients", "remove", "builder")
		jsonBody(`{"id":"sent"}`)(n, w, r)
	})

	r := c.run("call", "gmail", "POST", profilePath, "--data", `{}`)

	if env := b.wantError(r, ExitNeedsConnect, "remote-denied"); !strings.Contains(env.Error.Message, "may have run") {
		t.Errorf("message = %q", env.Error.Message)
	}
}

func TestForwardedSearchAndDescribeNeverSync(t *testing.T) {
	b := newBrokerHarness(t)
	b.mustAdmin("sync", "init", "--mailbox", privateTempDir(t))
	b.shutdown()
	var opened atomic.Int32
	b.deps.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
		opened.Add(1)
		return mailbox.OpenFolderContext(ctx, location)
	}
	b.serve()
	c := b.unattendedClient()
	b.clock.Advance(30 * time.Minute)
	opened.Store(0)

	c.mustRun("search", "send", "mail")
	c.mustRun("describe", "gmail.users.messages.send")

	if n := opened.Load(); n != 0 {
		t.Errorf("catalog commands opened the mailbox %d times", n)
	}
}

func TestForwardedCallerFieldsAreScrubbedBeforeTheyAreCut(t *testing.T) {
	b := newBrokerHarness(t)
	remote, err := brokerchan.ParseRemoteValue(b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h"))
	if err != nil {
		t.Fatal(err)
	}
	client, err := brokerchan.NewClient(remote.URL, brokerchan.ClientOptions{Now: b.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	across := func(limit int) string { return strings.Repeat("x", limit-12) + fakeAccessToken }

	_, err = client.Do(context.Background(), remote.Broker, remote.Key, brokerchan.Request{Op: brokerchan.OpCall,
		Args:   []byte(`{"app":"gmail","method":"GET","path":"` + profilePath + `"}`),
		Caller: brokerchan.Caller{Agent: "agent", Cwd: across(4096), Parent: across(256)},
	})
	if err != nil {
		t.Fatal(err)
	}

	rows := decodeJSON[[]map[string]any](t, b.mustAdmin("log"))
	show := b.mustAdmin("log", "show", rows[0]["call_id"].(string)).stdout
	if !strings.Contains(show, `"cwd":"xxx`) || strings.Contains(show, fakeAccessToken[:8]) {
		t.Error("a credential crossing the cut left its start in the log")
	}
}

func TestAnUnsignedRefusalWhileWaitingKeepsTheNewKey(t *testing.T) {
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			b := newBrokerHarness(t)
			c := b.newClient()
			var refused atomic.Bool
			c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == brokerchan.RPCPath && refused.CompareAndSwap(false, true) {
					return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
				}
				return http.DefaultTransport.RoundTrip(r)
			})}

			p := b.pair(c, pairOptions{})

			if p.login.code != ExitOK {
				t.Fatalf("login: %s", p.login.stderr)
			}
			c.mustRun("accounts", "list")
		})
	}
}

var uiLink = regexp.MustCompile(`http://\S+/login\?code=\S+`)

func TestTheBrokersUIHasAHostNameTheDeviceListenerNeverUses(t *testing.T) {
	b := newBrokerHarness(t)

	link, err := url.Parse(uiLink.FindString(b.term.String()))
	if err != nil || link.Hostname() != "::1" {
		t.Fatalf("the UI link is on %q: %v", link.Hostname(), err)
	}
	req, err := http.NewRequest(http.MethodGet, b.url+brokerchan.IdentityPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = link.Host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMisdirectedRequest {
		t.Errorf("the device listener answered the UI's name with %d", resp.StatusCode)
	}
	if status := getAs(t, link.Host, "127.0.0.1:"+link.Port()); status != http.StatusForbidden {
		t.Errorf("the UI answered another name with %d", status)
	}

	second, err := uiserver.Launch(context.Background(), uiserver.Config{Service: b.brokerDeps().serviceDeps()})
	if err != nil || second.Owned() || !strings.HasPrefix(second.BaseURL(), "http://[::1]:") {
		t.Fatalf("`addition ui` beside serve = %v", err)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	browser := &http.Client{Jar: jar}
	for _, address := range []string{link.String(), "http://" + link.Host + "/api/v1/accounts"} {
		asked, err := http.NewRequest(http.MethodGet, address, nil)
		if err != nil {
			t.Fatal(err)
		}
		asked.Header.Set("X-Addition-Request", "1")
		page, err := browser.Do(asked)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(page.Body)
		_ = page.Body.Close()
		if strings.Contains(address, "/api/") && page.StatusCode != http.StatusOK {
			t.Errorf("the logged-in UI answered %d %s", page.StatusCode, body)
		}
	}
	if device, err := url.Parse(b.url); err != nil || len(jar.Cookies(device)) != 0 {
		t.Errorf("the session cookie would be sent to the device listener: %v", err)
	}

	b.shutdown()
	for _, args := range [][]string{
		{"serve", "--listen", "[::1]:0"},
		{"serve", "--public-url", "http://[::1]:8788"},
		{"serve", "--public-url", "http://[0:0:0:0:0:0:0:1]:8788"},
		{"serve", "--public-url", "https://box.example", "--allow-host", "::1"},
	} {
		b.wantError(b.admin(nil, args...), ExitUsage, "usage")
	}
}

// getAs asks the server at address for its instance under another Host name.
func getAs(t *testing.T, address, host string) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "http://"+address+"/api/v1/instance", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = host
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestServeRefusesToRunBesideAnotherUI(t *testing.T) {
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

	b.wantError(b.admin(nil, "serve", "--listen", "127.0.0.1:0"), ExitUsage, "ui-running")
}
