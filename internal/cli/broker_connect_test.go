package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

const identityPath = "/v1/me"

// connectHarness is a broker harness whose broker also has a token app, and sees each provider request it makes.
type connectHarness struct {
	*brokerHarness
	tokens *fakeAPI

	hookMu sync.Mutex
	after  func(*http.Request)
}

func newConnectHarness(t *testing.T, serveArgs ...string) *connectHarness {
	t.Helper()
	h := &connectHarness{brokerHarness: newBrokerHarness(t, serveArgs...), tokens: newFakeAPI(t)}
	h.shutdown()
	h.tokens.respond(tokenIdentityHandler)
	h.deps.catalogFS = withProviderFile(t, h.deps.catalogFS, tokenApp, tokenProviderYAML(h.tokens.host(), tokenProviderOpts{}))
	base := h.transport
	h.deps.httpClient = &http.Client{Timeout: 5 * time.Second, Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := base.RoundTrip(r)
		h.hookMu.Lock()
		hook := h.after
		h.hookMu.Unlock()
		if hook != nil {
			hook(r)
		}
		return resp, err
	})}
	h.secrets = append(h.secrets, pastedToken, secondToken)
	h.serve(serveArgs...)
	return h
}

func tokenIdentityHandler(_ int, w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	switch r.Header.Get("Authorization") {
	case "Bearer " + pastedToken, "Bearer " + secondToken:
		_, _ = w.Write([]byte(`{"id":` + tokenSubject + `,"login":"` + tokenIdentity + `"}`))
	default:
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"message":"Bad credentials"}`))
	}
}

// onProviderAnswer runs hook after each answer a provider gives the broker.
func (h *connectHarness) onProviderAnswer(hook func(*http.Request)) {
	h.hookMu.Lock()
	defer h.hookMu.Unlock()
	h.after = hook
}

// connector is a client named ci that may reconnect gmail:work and add accounts of its own.
func (h *connectHarness) connector(args ...string) *thinClient {
	h.t.Helper()
	if len(args) == 0 {
		args = []string{"--allow", "gmail:work", "--name", "ci", "--connect", "--connect-new"}
	}
	return h.unattendedClient(args...)
}

// authorize starts an OAuth connect on c and returns where the person's browser lands.
func (h *connectHarness) authorize(c *thinClient, app, alias string) string {
	h.t.Helper()
	r := c.mustRun("connect", app, "--as", alias, "--no-browser")
	return h.google.consent(decodeJSON[pendingOut](h.t, r).AuthorizeURL)
}

func (h *connectHarness) pendingCount() int {
	h.t.Helper()
	var n int
	if err := openRawDB(h.t, h.home).QueryRow(`SELECT count(*) FROM pending_auth`).Scan(&n); err != nil {
		h.t.Fatal(err)
	}
	return n
}

func (h *connectHarness) account(app, alias string) (vault.Account, bool) {
	h.t.Helper()
	s, err := vault.Open(context.Background(), h.deps.env)
	if err != nil {
		h.t.Fatal(err)
	}
	defer s.Close()
	acct, err := s.GetAccount(context.Background(), app, alias)
	return acct, err == nil
}

func (h *connectHarness) wantNoAccount(app, alias string) {
	h.t.Helper()
	if _, found := h.account(app, alias); found {
		h.t.Errorf("%s:%s was stored", app, alias)
	}
}

func (h *connectHarness) grantOf(name string) []string {
	h.t.Helper()
	for _, row := range h.clientRows() {
		if row["name"] == name {
			var refs []string
			for _, ref := range row["accounts"].([]any) {
				refs = append(refs, ref.(string))
			}
			return refs
		}
	}
	return nil
}

func (h *connectHarness) exchanges() int {
	h.google.mu.Lock()
	defer h.google.mu.Unlock()
	return len(h.google.exchanges)
}

func tokenOnStdin(c *thinClient, app, alias, token string, args ...string) result {
	return c.runStdin(strings.NewReader(token+"\n"), append([]string{"connect", app, "--as", alias, "--token-stdin"}, args...)...)
}

func TestConnectIsInTheGrantOnlyWhenAsked(t *testing.T) {
	h := newConnectHarness(t)
	h.issue("--allow", "gmail:work", "--name", "plain")
	for _, row := range h.clientRows() {
		if row["connect"] != false || row["connect_new"] != false {
			t.Errorf("a plain invite granted connect: %v", row)
		}
	}
	for _, args := range [][]string{
		{"--allow", "gmail:work", "--name", "a", "--connect-new"},
		{"--allow", "gmail:work", "--connect", "--connect-new"},
		{"--allow", "gmail:work", "--connect", "--connect-new", "--name", strings.Repeat("a", 25)},
		{"--allow", "gmail:work", "--connect", "--connect-new", "--name", "xoxb-1"},
		{"--connect", "--connect-new", "--name", "empty"},
		{"--unattended", "--allow", "gmail:work", "--connect"},
		{"--unattended", "--allow", "gmail:work", "--connect", "--connect-new", "--name", "once"},
	} {
		h.wantError(h.admin(nil, append([]string{"serve", "invite"}, args...)...), ExitUsage, "usage")
	}
	if rows := h.clientRows(); len(rows) != 1 {
		t.Errorf("a refused invite made a client: %v", rows)
	}
	h.issue("--allow", "gmail:work", "--connect", "--connect-new", "--name", strings.Repeat("a", 24), "--reusable")
	i := slices.IndexFunc(h.clientRows(), func(row map[string]any) bool { return row["connect_new"] == true })
	if i < 0 || h.clientRows()[i]["connect"] != true {
		t.Errorf("clients = %v", h.clientRows())
	}
}

func TestAnInviteRefusesANameThatHasAccounts(t *testing.T) {
	h := newConnectHarness(t)
	h.seedAccount("google-drive", "ci--old", "9", vault.Credential{AccessToken: "ya29.fake-access-token-0001-old"})

	for _, args := range [][]string{
		{"serve", "invite", "--unattended", "--allow", "gmail:work", "--name", "ci"},
		{"serve", "invite", "--allow", "gmail:work", "--name", "ci", "--connect", "--connect-new"},
		{"serve", "invite", "--allow", "google-drive:ci--old", "--name", "ci"},
	} {
		h.wantError(h.admin(nil, args...), ExitUsage, "namespace-taken")
	}
	h.issue("--allow", "google-drive:ci--old", "--name", "ci-two")
	h.issue("--allow", "gmail:work", "--name", "c")
}

func TestARemovedClientsNamespaceIsNotReused(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	if r := tokenOnStdin(c, tokenApp, "ci--tok", pastedToken); r.code != ExitOK {
		t.Fatalf("connect: %d %s", r.code, r.stderr)
	}
	h.mustAdmin("serve", "clients", "remove", "ci")

	h.wantError(h.admin(nil, "serve", "invite", "--unattended", "--allow", "gmail:work", "--name", "ci"), ExitUsage, "namespace-taken")
	h.mustAdmin("accounts", "remove", tokenApp+":ci--tok")
	h.issue("--allow", "gmail:work", "--name", "ci")
}

func TestPeopleCannotCreateReservedAliases(t *testing.T) {
	h := newConnectHarness(t)
	for _, args := range [][]string{
		{"connect", "gmail", "--as", "a--b"},
		{"connect", "gmail", "--as", "a--b", "--no-browser"},
	} {
		r := h.admin(nil, args...)
		h.wantError(r, ExitUsage, "reserved-alias")
		if strings.Contains(r.stdout+r.stderr, "authorize") {
			t.Errorf("%v built an authorization URL: %s", args, r.stdout)
		}
	}
	d := h.brokerDeps()
	d.stdin = strings.NewReader(pastedToken + "\n")
	h.wantError(h.execute(context.Background(), d, "connect", tokenApp, "--as", "a--b", "--token-stdin"), ExitUsage, "reserved-alias")
	if h.pendingCount() != 0 || len(h.tokens.requests()) != 0 {
		t.Error("a reserved alias reached a pending authorization or a provider")
	}

	h.seedAccount(tokenApp, "old--one", tokenSubject, vault.Credential{Kind: vault.KindAPIKey, AccessToken: pastedToken})
	d = h.brokerDeps()
	d.stdin = strings.NewReader(secondToken + "\n")
	if r := h.execute(context.Background(), d, "connect", tokenApp, "--as", "old--one", "--token-stdin"); r.code != ExitOK {
		t.Errorf("reconnect of an existing alias: %d %s", r.code, r.stderr)
	}
	h.seedAccount("gmail", "old--two", workSubject, vault.Credential{AccessToken: fakeAccessToken})
	h.mustAdmin("connect", "gmail", "--as", "old--two")
	h.mustAdmin("call", tokenApp, "-a", "old--one", "GET", identityPath)
}

func TestImportKeepsReservedAliases(t *testing.T) {
	h := newConnectHarness(t)
	h.seedAccount(tokenApp, "ci--tok", tokenSubject, vault.Credential{Kind: vault.KindAPIKey, AccessToken: pastedToken})
	file := filepath.Join(privateTempDir(t), "vault.addb")
	h.term.Reset()
	h.mustAdmin("vault", "export", "-o", file, "--only", tokenApp+":ci--tok")
	passphrase := generatedPassphrase.FindString(h.term.String())
	h.secrets = append(h.secrets, passphrase)

	other := h.newClient()
	other.deps.prompter = &scriptedPrompter{interactive: true, answers: []string{passphrase}}
	other.mustRun("vault", "import", file, "--key-file")

	if rows := other.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"ci--tok"`) {
		t.Errorf("rows = %s", rows.stdout)
	}
}

func TestEveryRefusedConnectLooksTheSame(t *testing.T) {
	h := newConnectHarness(t)
	cases := map[string]struct {
		grant   []string
		targets [][2]string
	}{
		"no connect": {[]string{"--allow", "gmail:work"}, [][2]string{
			{"gmail", "work"}, {"gmail", hiddenAlias}, {"gmail", "nobody"}, {"gmail", "ci--mail"}}},
		"reconnect only": {[]string{"--allow", "gmail:work", "--connect"}, [][2]string{
			{"gmail", hiddenAlias}, {"gmail", "nobody"}, {"gmail", "ci--mail"}, {"google-drive", "work"}}},
		"new accounts": {[]string{"--allow", "gmail:work", "--connect", "--connect-new"}, [][2]string{
			{"gmail", hiddenAlias}, {"gmail", "nobody"}, {"gmail", "other--mail"}, {"gmail", "ci--a--b"}, {"gmail", "ci---a"},
			{"gmail", "ci--_a"}, {"gmail", "ci--taken"}, {"google-drive", "work"}, {"gmail", "ci-x--a"}}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			c := h.connector(append(tc.grant, "--name", "ci")...)
			h.seedAccount("gmail", "ci--taken", "78", vault.Credential{AccessToken: "ya29.fake-access-token-0001-taken"})
			h.seedAccount(tokenApp, "ci--taken", "79", vault.Credential{Kind: vault.KindAPIKey, AccessToken: secondToken})
			h.transport.reset()
			var first string
			for _, target := range tc.targets {
				oauth := c.run("connect", target[0], "--as", target[1], "--no-browser")
				h.wantError(oauth, ExitPolicyDenied, "not-granted")
				if first == "" {
					first = oauth.stderr
				}
				if oauth.stderr != first || oauth.stdout != "" || strings.Contains(first, hiddenAlias) {
					t.Errorf("%v: %q %q, first %q", target, oauth.stdout, oauth.stderr, first)
				}
				token := tokenOnStdin(c, tokenApp, target[1], pastedToken)
				h.wantError(token, ExitPolicyDenied, "not-granted")
				if token.stderr != first || token.stdout != "" {
					t.Errorf("token %v: %q, first %q", target, token.stderr, first)
				}
			}
			if h.pendingCount() != 0 || h.transport.total() != 0 || len(h.tokens.requests()) != 0 {
				t.Error("a refused connect reached a pending authorization or a provider")
			}
			h.mustAdmin("serve", "clients", "remove", "ci")
			h.mustAdmin("accounts", "remove", "gmail:ci--taken")
			h.mustAdmin("accounts", "remove", tokenApp+":ci--taken")
		})
	}
}

func TestAClientReconnectsAGrantedAccount(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	before, _ := h.account("gmail", "work")

	r := c.mustRun("connect", "gmail", "--as", "work", "--no-browser")
	pending := decodeJSON[pendingOut](t, r)
	if pending.Next != "addition connect --complete '<redirect-url>'" || pending.ExpiresAt == "" {
		t.Errorf("pending = %s", r.stdout)
	}
	authorize, err := url.Parse(pending.AuthorizeURL)
	if err != nil || authorize.Query().Get("code_challenge") == "" || authorize.Query().Get("state") == "" {
		t.Fatalf("authorize_url = %s", pending.AuthorizeURL)
	}
	redirect := h.google.consent(pending.AuthorizeURL)
	done := c.mustRun("connect", "--complete", redirect)

	got := decodeJSON[connected](t, done)
	if got.Provider != "gmail" || got.Alias != "work" || got.Identity != workIdentity || got.Created {
		t.Errorf("connect = %s", done.stdout)
	}
	after, _ := h.account("gmail", "work")
	if after.RecordID != before.RecordID || after.ConnectionID == before.ConnectionID {
		t.Errorf("the account was not reconnected in place: %+v then %+v", before, after)
	}
	if grant := h.grantOf("ci"); !slices.Equal(grant, []string{"gmail:work"}) {
		t.Errorf("grant = %v", grant)
	}
	var details string
	if err := openRawDB(t, h.home).QueryRow(`SELECT details FROM audit_log WHERE event = 'connect' ORDER BY id DESC LIMIT 1`).Scan(&details); err != nil {
		t.Fatal(err)
	}
	remote, err := brokerchan.ParseRemoteValue(*c.remote)
	if err != nil || details != `{"client":"`+remote.ClientID()+`"}` {
		t.Errorf("audit details = %s", details)
	}
	h.wantError(c.run("connect", "--complete", redirect), ExitUsage, "unknown-state")
}

func TestAClientAddsAnAccountOfItsOwn(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()

	done := c.mustRun("connect", "--complete", h.authorize(c, "gmail", "ci--mail"))

	if got := decodeJSON[connected](t, done); got.Alias != "ci--mail" || !got.Created {
		t.Errorf("connect = %s", done.stdout)
	}
	if grant := h.grantOf("ci"); !slices.Equal(grant, []string{"gmail:ci--mail", "gmail:work"}) {
		t.Errorf("grant = %v", grant)
	}
	c.mustRun("call", "gmail", "-a", "ci--mail", "GET", profilePath)
	if rows := c.mustRun("accounts", "list"); !strings.Contains(rows.stdout, `"alias":"ci--mail"`) {
		t.Errorf("rows = %s", rows.stdout)
	}
	// The account is now one of the grant's, so it is reconnected like any other.
	again := c.mustRun("connect", "--complete", h.authorize(c, "gmail", "ci--mail"))
	if decodeJSON[connected](t, again).Created {
		t.Errorf("reconnect = %s", again.stdout)
	}
}

func TestAPairedClientConnectsOnceThePersonSaidSo(t *testing.T) {
	h := newConnectHarness(t)
	c := h.newClient()

	p := h.pair(c, pairOptions{extra: []string{"--connect", "--connect-new", "--name", "laptop"}})

	if p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	if shown := h.term.String(); !strings.Contains(shown, "laptop--") || !strings.Contains(shown, "reconnect") {
		t.Errorf("the broker's person was not told about connect: %s", shown)
	}
	c.mustRun("connect", "--complete", h.authorize(c, "gmail", "laptop--mail"))
	r := tokenOnStdin(c, tokenApp, "laptop--tok", pastedToken)
	if r.code != ExitOK {
		t.Fatalf("token connect: %d %s", r.code, r.stderr)
	}
	c.assertHoldsNo(pastedToken, fakeAccessToken, fakeRefreshToken, fakeClientSecret)
}

func TestOnlyTheStartingGrantCompletes(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	other := h.connector("--allow", "gmail:work", "--name", "other", "--connect")
	redirect := h.authorize(c, "gmail", "work")
	local := h.mustAdmin("connect", "gmail", "--as", "work", "--no-browser")
	locals := h.google.consent(decodeJSON[pendingOut](t, local).AuthorizeURL)
	h.transport.reset()

	h.wantError(other.run("connect", "--complete", redirect), ExitUsage, "unknown-state")
	h.wantError(h.admin(nil, "connect", "--complete", redirect), ExitUsage, "unknown-state")
	h.wantError(c.run("connect", "--complete", locals), ExitUsage, "unknown-state")
	plain := h.connector("--allow", "gmail:work", "--name", "plain")
	h.wantError(plain.run("connect", "--complete", redirect), ExitPolicyDenied, "not-granted")
	denied, err := url.Parse(redirect)
	if err != nil {
		t.Fatal(err)
	}
	denied.RawQuery = url.Values{"state": {denied.Query().Get("state")}, "error": {"access_denied"}}.Encode()
	h.wantError(other.run("connect", "--complete", denied.String()), ExitUsage, "unknown-state")
	if h.transport.total() != 0 {
		t.Error("a refused completion reached the provider")
	}

	c.mustRun("connect", "--complete", redirect)
	h.mustAdmin("connect", "--complete", locals)
}

func TestARepairedClientCannotCompleteItsPredecessorsAuthorization(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	redirect := h.authorize(c, "gmail", "ci--mail")
	h.mustAdmin("serve", "clients", "remove", "ci")
	h.transport.reset()

	h.wantError(c.run("connect", "--complete", redirect), ExitNeedsConnect, "remote-denied")
	again := h.connector()
	h.wantError(again.run("connect", "--complete", redirect), ExitUsage, "unknown-state")
	if h.transport.total() != 0 || h.pendingCount() != 0 {
		t.Errorf("%d provider requests, %d pending", h.transport.total(), h.pendingCount())
	}
}

func TestAChangedTargetEndsTheAuthorization(t *testing.T) {
	cases := map[string]struct {
		alias  string
		change func(h *connectHarness)
	}{
		"a new alias taken": {"ci--mail", func(h *connectHarness) {
			h.seedAccount("gmail", "ci--mail", "55", vault.Credential{AccessToken: "ya29.fake-access-token-0001-other"})
		}},
		"reconnected": {"work", func(h *connectHarness) { h.mustAdmin("connect", "gmail", "--as", "work") }},
		"removed":     {"work", func(h *connectHarness) { h.mustAdmin("accounts", "remove", "gmail:work") }},
		"alias reused": {"work", func(h *connectHarness) {
			h.mustAdmin("accounts", "remove", "gmail:work")
			h.seedAccount("gmail", "work", workSubject, vault.Credential{AccessToken: "ya29.fake-access-token-0001-new"})
		}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newConnectHarness(t)
			c := h.connector()
			redirect := h.authorize(c, "gmail", tc.alias)
			tc.change(h)
			before, had := h.account("gmail", tc.alias)
			sent := h.exchanges()

			h.wantError(c.run("connect", "--complete", redirect), ExitUsage, "account-changed")

			after, has := h.account("gmail", tc.alias)
			if h.exchanges() != sent || has != had || after.ConnectionID != before.ConnectionID {
				t.Errorf("exchanges %d then %d, account %+v then %+v", sent, h.exchanges(), before, after)
			}
			h.wantError(c.run("connect", "--complete", redirect), ExitUsage, "unknown-state")
		})
	}
}

func TestAGrantThatEndsDuringACompletionStoresNothing(t *testing.T) {
	remove := func(h *connectHarness) {
		if r := h.admin(nil, "serve", "clients", "remove", "ci"); r.code != ExitOK {
			h.t.Errorf("remove: %s", r.stderr)
		}
	}
	cases := map[string]struct {
		path     string
		end      func(h *connectHarness)
		requests int
	}{
		"removed at the exchange": {"/token", remove, 1},
		"expired at the exchange": {"/token", func(h *connectHarness) { h.clock.Advance(2 * time.Hour) }, 1},
		"removed at the identity": {"/userinfo", remove, 2},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newConnectHarness(t)
			c := h.connector()
			redirect := h.authorize(c, "gmail", "ci--mail")
			h.transport.reset()
			h.onProviderAnswer(func(r *http.Request) {
				if r.URL.Path == tc.path {
					tc.end(h)
				}
			})

			r := c.run("connect", "--complete", redirect)

			env := h.wantError(r, ExitNeedsConnect, "remote-denied")
			if r.stdout != "" || !strings.Contains(env.Error.Message, "may have been connected") {
				t.Errorf("%q %q", r.stdout, env.Error.Message)
			}
			h.wantNoAccount("gmail", "ci--mail")
			if got := h.transport.total(); got != tc.requests {
				t.Errorf("%d provider requests, want %d", got, tc.requests)
			}
		})
	}
}

func TestAClientConnectsAnAPIToken(t *testing.T) {
	proxy := newRecordingProxy(t)
	h := newConnectHarness(t, "--public-url", proxy.srv.URL)
	backend, err := url.Parse(h.url)
	if err != nil {
		t.Fatal(err)
	}
	proxy.backend.Store(backend)
	c := h.connector()

	r := tokenOnStdin(c, tokenApp, "ci--tok", pastedToken)
	if r.code != ExitOK {
		t.Fatalf("connect: %d %s", r.code, r.stderr)
	}

	d := h.brokerDeps()
	d.stdin = strings.NewReader(pastedToken + "\n")
	local := h.execute(context.Background(), d, "connect", tokenApp, "--as", "mine", "--token-stdin")
	if want := strings.Replace(local.stdout, `"mine"`, `"ci--tok"`, 1); r.stdout != want || r.stderr != local.stderr {
		t.Errorf("remote %q %q\nlocal %q %q", r.stdout, r.stderr, want, local.stderr)
	}
	if got := h.tokens.requests(); len(got) != 2 || got[0].Path != identityPath || got[0].Header.Get("Authorization") != "Bearer "+pastedToken {
		t.Errorf("verification requests = %+v", got)
	}
	c.mustRun("call", tokenApp, "-a", "ci--tok", "GET", identityPath)
	if strings.Contains(h.log(), pastedToken) || proxy.saw(pastedToken) || proxy.saw("ci--tok") || proxy.saw(tokenApp) {
		t.Error("the token or the account was seen outside the sealed channel")
	}
	if _, err := os.Stat(c.home); !os.IsNotExist(err) {
		t.Errorf("the client made a data dir: %v", err)
	}

	again := tokenOnStdin(c, tokenApp, "ci--tok", secondToken)
	if again.code != ExitOK || decodeJSON[connected](t, again).Created {
		t.Errorf("reconnect: %d %s %s", again.code, again.stdout, again.stderr)
	}
}

func TestATokenFromTheEnvironmentOrThePrompt(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	lookup := c.deps.env.LookupEnv
	c.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "MY_TOKEN" {
			return pastedToken, true
		}
		return lookup(key)
	}
	c.mustRun("connect", tokenApp, "--as", "ci--env", "--token-env", "MY_TOKEN")

	c.deps.prompter = &scriptedPrompter{interactive: true, answers: []string{pastedToken}}
	r := c.mustRun("connect", tokenApp, "--as", "ci--prompt")
	if !strings.Contains(r.stderr, createURL) {
		t.Errorf("stderr = %q", r.stderr)
	}
	if _, found := h.account(tokenApp, "ci--prompt"); !found {
		t.Error("the prompted token was not stored")
	}

	c.deps.prompter = &scriptedPrompter{}
	sent := len(h.tokens.requests())
	h.wantError(c.run("connect", tokenApp, "--as", "ci--none"), ExitUsage, "token-required")
	h.wantError(tokenOnStdin(c, tokenApp, "ci--none", ""), ExitUsage, "empty-token")
	h.wantError(tokenOnStdin(c, tokenApp, "ci--none", "nope"), ExitUsage, "token-prefix-mismatch")
	h.wantError(tokenOnStdin(c, tokenApp, "Bad Alias", pastedToken), ExitUsage, "invalid-account")
	h.wantError(tokenOnStdin(c, "gmail", "ci--none", pastedToken), ExitUsage, "method-not-supported")
	if len(h.tokens.requests()) != sent {
		t.Error("a refused token reached the provider")
	}
}

func TestARefusedTokenIsNotStored(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	h.tokens.respond(status(http.StatusUnauthorized, `{}`, "Content-Type", "application/json"))

	r := tokenOnStdin(c, tokenApp, "ci--tok", pastedToken)

	h.wantError(r, ExitNeedsConnect, "invalid-token")
	d := h.brokerDeps()
	d.stdin = strings.NewReader(pastedToken + "\n")
	local := h.execute(context.Background(), d, "connect", tokenApp, "--as", "mine", "--token-stdin")
	if local.code == ExitOK || r.code != local.code || r.stdout != local.stdout || r.stderr != strings.ReplaceAll(local.stderr, "mine", "ci--tok") {
		t.Fatalf("local: %d %s", local.code, local.stderr)
	}
	h.wantNoAccount(tokenApp, "ci--tok")
	if grant := h.grantOf("ci"); !slices.Equal(grant, []string{"gmail:work"}) {
		t.Errorf("grant = %v", grant)
	}
}

func TestATokenCheckedWhileThingsChangeStoresNothing(t *testing.T) {
	cases := map[string]struct {
		change func(h *connectHarness)
		exit   int
		code   string
	}{
		"client removed": {func(h *connectHarness) { h.mustAdmin("serve", "clients", "remove", "ci") }, ExitNeedsConnect, "remote-denied"},
		"alias taken": {func(h *connectHarness) {
			h.seedAccount(tokenApp, "ci--tok", "31", vault.Credential{Kind: vault.KindAPIKey, AccessToken: secondToken})
		}, ExitUsage, "account-changed"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			h := newConnectHarness(t)
			c := h.connector()
			h.onProviderAnswer(func(r *http.Request) {
				if r.URL.Path == identityPath {
					h.onProviderAnswer(nil)
					tc.change(h)
				}
			})

			h.wantError(tokenOnStdin(c, tokenApp, "ci--tok", pastedToken), tc.exit, tc.code)

			if acct, found := h.account(tokenApp, "ci--tok"); found && acct.Subject != "31" {
				t.Errorf("account = %+v", acct)
			}
		})
	}
}

func TestOAuthOnAThinClientIsTwoSteps(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	c.deps.openBrowser = func(string) <-chan error {
		t.Error("a thin client opened a browser")
		return nil
	}

	env := h.wantError(c.run("connect", "gmail", "--as", "work"), ExitUsage, "usage")

	if !strings.Contains(env.Error.Message, "--no-browser") || h.pendingCount() != 0 {
		t.Errorf("message = %q, %d pending", env.Error.Message, h.pendingCount())
	}
	h.wantError(c.run("connect", "--complete", "not a url"), ExitUsage, "bad-redirect")
	h.wantError(c.run("connect", "--complete", "http://127.0.0.1:1/callback?state=nope&code=x"), ExitUsage, "unknown-state")
}

func TestALostAnswerToAConnectLeavesItsOutcomeUnknown(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	redirect := h.authorize(c, "gmail", "ci--mail")
	c.deps.brokerHTTPClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		resp, err := http.DefaultTransport.RoundTrip(r)
		if err == nil {
			_ = resp.Body.Close()
			resp.StatusCode, resp.Body = http.StatusBadGateway, http.NoBody
		}
		return resp, err
	})}

	for name, r := range map[string]result{
		"complete": c.run("connect", "--complete", redirect),
		"token":    tokenOnStdin(c, tokenApp, "ci--tok", pastedToken),
	} {
		env := h.wantError(r, ExitUpstreamServer, "broker-error")
		if !strings.Contains(env.Error.Message, "may have been connected") || !strings.Contains(env.Error.Message, "accounts list") {
			t.Errorf("%s: %q", name, env.Error.Message)
		}
	}
	if _, found := h.account("gmail", "ci--mail"); !found {
		t.Error("the completion whose answer was lost did not run")
	}
	start := h.wantError(c.run("connect", "gmail", "--as", "work", "--no-browser"), ExitUpstreamServer, "broker-error")
	if strings.Contains(start.Error.Message, "may have") {
		t.Errorf("a start stores no account: %q", start.Error.Message)
	}
}

func TestASignedInterruptedConnectWarnsThatItMayHaveStored(t *testing.T) {
	h := newConnectHarness(t)
	h.shutdown()
	base := h.deps.httpClient.Transport
	h.deps.httpClient = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path != identityPath {
			return base.RoundTrip(r)
		}
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
			Body: io.NopCloser(iotest.ErrReader(context.Canceled)), Request: r}, nil
	})}
	h.serve()
	c := h.connector()

	env := h.wantError(tokenOnStdin(c, tokenApp, "ci--tok", pastedToken), ExitInternal, "interrupted")

	if !strings.Contains(env.Error.Message, "may have been connected") {
		t.Errorf("message = %q", env.Error.Message)
	}
}

func TestABrokerThatCannotReadItsClientIsABrokerError(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	rawExec(t, h.home, `UPDATE oauth_clients SET client_secret_encrypted = 'AAAA'`)

	r := c.run("connect", "gmail", "--as", "work", "--no-browser")

	h.wantError(r, ExitUpstreamServer, "broker-error")
}

func TestAFullGrantTakesNoNewAccount(t *testing.T) {
	h := newConnectHarness(t)
	args := []string{"--allow", "gmail:work", "--name", "ci", "--connect", "--connect-new"}
	for i := range 63 {
		alias := fmt.Sprintf("fill-%d", i)
		h.seedAccount(tokenApp, alias, fmt.Sprint(1000+i), vault.Credential{Kind: vault.KindAPIKey, AccessToken: pastedToken})
		args = append(args, "--allow", tokenApp+":"+alias)
	}
	c := h.connector(args...)

	h.wantError(c.run("connect", "gmail", "--as", "ci--mail", "--no-browser"), ExitUsage, "grant-full")
	h.wantError(tokenOnStdin(c, tokenApp, "ci--tok", pastedToken), ExitUsage, "grant-full")
	c.mustRun("connect", "gmail", "--as", "work", "--no-browser")
	if len(h.tokens.requests()) != 0 {
		t.Error("a full grant's token was sent to the provider")
	}
}

func TestPendingAuthorizationsAreBoundedPerGrant(t *testing.T) {
	h := newConnectHarness(t)
	c := h.connector()
	first := h.authorize(c, "gmail", "ci--mail")
	var last string
	for range 8 {
		h.clock.Advance(time.Second)
		last = h.authorize(c, "gmail", "ci--mail")
	}

	if got := h.pendingCount(); got != 8 {
		t.Errorf("%d pending authorizations", got)
	}
	h.wantError(c.run("connect", "--complete", first), ExitUsage, "unknown-state")
	c.mustRun("connect", "--complete", last)
	h.mustAdmin("serve", "clients", "remove", "ci")
	if got := h.pendingCount(); got != 0 {
		t.Errorf("%d pending authorizations outlived their grant", got)
	}
}

func TestConnectArgumentsAreBounded(t *testing.T) {
	h := newConnectHarness(t)
	value := h.issue("--allow", "gmail:work", "--name", "ci", "--connect", "--connect-new", "--reusable")
	remote, err := brokerchan.ParseRemoteValue(value)
	if err != nil {
		t.Fatal(err)
	}
	client, err := brokerchan.NewClient(remote.URL, brokerchan.ClientOptions{Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	long := strings.Repeat("a", 20<<10)
	for op, args := range map[string]brokerchan.ConnectArgs{
		brokerchan.OpConnectStart:    {App: "gmail", Alias: long},
		brokerchan.OpConnectComplete: {URL: "http://127.0.0.1:1/callback?code=" + long},
		brokerchan.OpConnectToken:    {App: tokenApp, Alias: "ci--tok", Token: "pk_" + long},
	} {
		raw, err := json.Marshal(args)
		if err != nil {
			t.Fatal(err)
		}
		response, err := client.Do(context.Background(), remote.Broker, remote.Key, brokerchan.Request{Op: op, Args: raw})
		if err != nil || response.Error == nil || response.Error.Code != "bad-request" {
			t.Errorf("%s: %+v %v", op, response.Error, err)
		}
		h.clock.Advance(time.Millisecond)
	}
	c := h.newClient()
	c.setRemote(value)
	h.wantError(tokenOnStdin(c, tokenApp, "ci--tok", "pk_"+long), ExitUsage, "bad-token")
	if len(h.tokens.requests()) != 0 {
		t.Error("an oversized token was sent")
	}
}
