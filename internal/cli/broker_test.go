package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

const profilePath = "/gmail/v1/users/me/profile"

func TestBrokerCommandsNeedAPerson(t *testing.T) {
	b := newBrokerHarness(t)
	piped := b.brokerDeps()
	piped.prompter = &scriptedPrompter{}
	for _, args := range [][]string{
		{"serve", "--listen", "127.0.0.1:0"},
		{"serve", "invite", "--allow", "gmail:work"},
		{"serve", "invite", "--unattended", "--allow", "gmail:work"},
		{"serve", "clients", "remove", "anyone"},
	} {
		b.wantError(b.execute(context.Background(), piped, args...), ExitPolicyDenied, "human-only")
	}
	c := b.newClient()
	c.deps.prompter = &scriptedPrompter{}
	b.wantError(c.run("remote", "login", "--key-file"), ExitPolicyDenied, "human-only")
	if _, err := os.Stat(c.home); err == nil {
		t.Error("a refused login created a vault")
	}
	if r := b.execute(context.Background(), piped, "serve", "clients"); r.code != ExitOK || strings.TrimSpace(r.stdout) != "[]" {
		t.Errorf("listing clients needs no person: %d %s %s", r.code, r.stdout, r.stderr)
	}
}

func TestPairingThenCallThroughTheBroker(t *testing.T) {
	b := newBrokerHarness(t)
	b.api.respond(jsonBody(`{"emailAddress":"me@work.example"}`))
	c := b.newClient()

	var early []map[string]any
	p := b.pair(c, pairOptions{beforeConfirm: func() { early = b.clientRows() }})

	if p.invite.code != ExitOK || p.login.code != ExitOK {
		t.Fatalf("invite: %d %s\nlogin: %d %s", p.invite.code, p.invite.stderr, p.login.code, p.login.stderr)
	}
	if p.words == "" || p.words != p.brokerWords {
		t.Errorf("words: client %q, broker %q", p.words, p.brokerWords)
	}
	if state(t, p.invite) != "paired" || state(t, p.login) != "logged-in" {
		t.Errorf("invite = %s login = %s", p.invite.stdout, p.login.stdout)
	}
	if len(early) != 1 || early[0]["state"] != "pending" {
		t.Errorf("before the yes the broker listed %v", early)
	}
	if containsAny(p.invite.stdout+p.invite.stderr+p.login.stdout+p.login.stderr, p.code) {
		t.Error("the invite code left the terminal")
	}

	r := c.mustRun("call", "gmail", "GET", profilePath)

	if r.stdout != `{"emailAddress":"me@work.example"}` {
		t.Errorf("stdout = %q", r.stdout)
	}
	sent := b.api.requests()
	if len(sent) != 1 || sent[0].Header.Get("Authorization") != "Bearer "+fakeAccessToken {
		t.Fatalf("the provider got %d requests", len(sent))
	}
	c.assertHoldsNo(fakeAccessToken, fakeRefreshToken, fakeClientSecret, clickupToken, "me@work.example")
	s := openVaultAt(t, c.deps.env, c.home)
	if rows, err := s.LastCallID(context.Background()); err != nil || rows != 0 {
		t.Errorf("the thin client keeps a call log: %d %v", rows, err)
	}
	log := b.log()
	for _, want := range []string{`"client":"client-`, `"claimed_agent":"ci-agent"`, `"account":"gmail:work"`} {
		if !strings.Contains(log, want) {
			t.Errorf("the broker's log lacks %s: %s", want, log)
		}
	}
}

func TestPairingNeedsBothYeses(t *testing.T) {
	t.Run("no on the broker", func(t *testing.T) {
		b := newBrokerHarness(t)
		c := b.newClient()

		p := b.pair(c, pairOptions{brokerAnswer: "no"})

		b.wantError(p.invite, ExitPolicyDenied, "words-mismatch")
		b.wantError(p.login, ExitPolicyDenied, "pairing-denied")
		if rows := b.clientRows(); len(rows) != 0 {
			t.Errorf("clients = %v", rows)
		}
		c.mustRun("accounts", "list")
	})
	t.Run("no on the client", func(t *testing.T) {
		b := newBrokerHarness(t)
		c := b.newClient()

		p := b.pair(c, pairOptions{clientTyped: "no"})

		b.wantError(p.login, ExitPolicyDenied, "words-mismatch")
		if state(t, p.invite) != "cancelled" {
			t.Errorf("invite = %d %s %s", p.invite.code, p.invite.stdout, p.invite.stderr)
		}
		if rows := b.clientRows(); len(rows) != 0 {
			t.Errorf("clients = %v", rows)
		}
	})
}

func TestACompetingRequesterCannotTakeTheGrant(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	attacker, err := brokerchan.NewKeys(nil)
	if err != nil {
		t.Fatal(err)
	}

	p := b.pair(c, pairOptions{brokerAnswer: "no", meanwhile: func(code string) {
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
		identity, err := client.Identity(context.Background())
		if err != nil {
			t.Error(err)
			return
		}
		guess := invite
		guess.Secret = make([]byte, len(invite.Secret))
		_, err = client.Pair(context.Background(), identity, brokerchan.NewPairRequest(invite.Fingerprint, guess.ID(), guess.MACKey(), attacker.Signing))
		if err == nil {
			t.Error("a request without the secret was accepted")
		}
		forged := brokerchan.NewPairRequest(invite.Fingerprint, invite.ID(), guess.MACKey(), attacker.Signing)
		if _, err := client.Pair(context.Background(), identity, forged); err == nil {
			t.Error("a request with a wrong MAC was accepted")
		}
		// The requester that has the code and gets there first takes the invite, and nothing more.
		if _, err := client.Pair(context.Background(), identity,
			brokerchan.NewPairRequest(invite.Fingerprint, invite.ID(), invite.MACKey(), attacker.Signing)); err != nil {
			t.Errorf("first request: %v", err)
		}
		b.clock.Advance(time.Millisecond)
		for _, op := range []string{brokerchan.OpAccountsList, brokerchan.OpSearch, brokerchan.OpCall} {
			sealed := brokerchan.Request{Op: op}
			if _, err := client.Do(context.Background(), identity, attacker.Signing, sealed); !errors.Is(err, brokerchan.ErrDenied) {
				t.Errorf("an unconfirmed client's %s: %v", op, err)
			}
		}
	}})

	b.wantError(p.login, ExitPolicyDenied, "invite-used")
	b.wantError(p.invite, ExitPolicyDenied, "words-mismatch")
	if rows := b.clientRows(); len(rows) != 0 {
		t.Errorf("clients = %v", rows)
	}
}

func TestLoginPinsTheBrokerFromTheCode(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()

	p := b.pair(c, pairOptions{code: func(code string) string {
		invite, err := brokerchan.ParseInvite(code)
		if err != nil {
			t.Error(err)
		}
		invite.Fingerprint = strings.Repeat("ab", 32)
		return invite.Code()
	}})

	b.wantError(p.login, ExitPolicyDenied, "broker-mismatch")
	if p.invite.code != ExitOK || state(t, p.invite) != "expired" {
		t.Errorf("invite = %d %s %s", p.invite.code, p.invite.stdout, p.invite.stderr)
	}
}

func TestInviteRefusesUnknownAccounts(t *testing.T) {
	b := newBrokerHarness(t)
	for _, args := range [][]string{
		{"serve", "invite"},
		{"serve", "invite", "--allow", "gmail:nobody"},
		{"serve", "invite", "--allow", "gmail"},
		{"serve", "invite", "--allow", "gmail:work", "--expires", "1h"},
		{"serve", "invite", "--allow", "gmail:work", "--reusable"},
		{"serve", "invite", "--unattended", "--allow", "gmail:work", "--expires", "2400h"},
		{"serve", "invite", "--unattended", "--allow", "gmail:work", "--expires", "1s"},
		{"serve", "invite", "--allow", "gmail:work", "--name", "Bad Name"},
		{"serve", "invite", "--allow", "gmail:work", "--name", "a--b"},
	} {
		if r := b.admin(nil, args...); r.code == ExitOK {
			t.Errorf("%v succeeded: %s", args, r.stdout)
		}
	}
	b.issue("--allow", "gmail:work", "--name", "ci")
	b.wantError(b.admin(nil, "serve", "invite", "--unattended", "--allow", "gmail:work", "--name", "ci"), ExitUsage, "client-exists")
}

func TestUnattendedIdentitiesAreNarrowAndShort(t *testing.T) {
	b := newBrokerHarness(t)

	once := b.newClient()
	once.setRemote(b.issue("--allow", "gmail:work"))
	once.mustRun("call", "gmail", "GET", profilePath)
	b.wantError(once.run("call", "gmail", "GET", profilePath), ExitNeedsConnect, "remote-denied")

	late := b.newClient()
	late.setRemote(b.issue("--allow", "gmail:work"))
	b.clock.Advance(15*time.Minute + time.Second)
	b.wantError(late.run("accounts", "list"), ExitNeedsConnect, "remote-denied")

	reused := b.newClient()
	reused.setRemote(b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h"))
	reused.mustRun("accounts", "list")
	reused.mustRun("accounts", "list")
	b.clock.Advance(time.Hour)
	b.wantError(reused.run("accounts", "list"), ExitNeedsConnect, "remote-denied")

	for _, c := range []*thinClient{once, late, reused} {
		if _, err := os.Stat(c.home); err == nil {
			t.Error("a runner with ADDITION_REMOTE created a data dir")
		}
	}
}

func TestForwardedCallsMatchLocalOnes(t *testing.T) {
	b := newBrokerHarness(t)
	b.mustAdmin("accounts", "default", "gmail:work")
	c := b.unattendedClient()
	cases := map[string]struct {
		handler func(int, http.ResponseWriter, *http.Request)
		args    []string
	}{
		"ok":      {jsonBody(`{"ok":true}`), []string{"GET", profilePath}},
		"404":     {status(404, `{"error":"no"}`, "Content-Type", "application/json"), []string{"GET", profilePath}},
		"500":     {status(500, `boom`, "Content-Type", "text/plain"), []string{"GET", profilePath}},
		"302":     {status(302, ``, "Location", "https://elsewhere.example/"), []string{"GET", profilePath}},
		"binary":  {status(200, "\x89PNG\r\n\x1a\n\x00\x00", "Content-Type", "image/png"), []string{"GET", profilePath}},
		"echo":    {jsonBody(`{"token":"` + fakeAccessToken + `"}`), []string{"GET", profilePath}},
		"method":  {jsonBody(`{}`), []string{"FETCH", profilePath}},
		"header":  {jsonBody(`{}`), []string{"GET", profilePath, "-H", "Authorization: Bearer x"}},
		"host":    {jsonBody(`{}`), []string{"GET", "https://elsewhere.example/x"}},
		"query":   {jsonBody(`{"q":1}`), []string{"GET", profilePath, "--query", "a=b", "--query", "c=d e"}},
		"body":    {jsonBody(`{"made":true}`), []string{"POST", profilePath, "--data", `{"x":1}`, "-H", "X-Test: 1"}},
		"missing": {jsonBody(`{}`), []string{"-a", "nobody", "GET", profilePath}},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			b.api.respond(tc.handler)
			before := len(b.api.requests())
			local := b.admin(nil, append([]string{"call", "gmail"}, tc.args...)...)
			between := len(b.api.requests())
			remote := c.run(append([]string{"call", "gmail"}, tc.args...)...)
			after := len(b.api.requests())

			if name == "missing" {
				b.wantError(remote, ExitPolicyDenied, "not-granted")
				return
			}
			if remote.code != local.code || remote.stdout != local.stdout || remote.stderr != local.stderr {
				t.Errorf("remote: %d %q %q\nlocal:  %d %q %q", remote.code, remote.stdout, remote.stderr, local.code, local.stdout, local.stderr)
			}
			if after-between != between-before {
				t.Errorf("the provider saw %d requests locally and %d remotely", between-before, after-between)
			}
			if after > between {
				got, want := b.api.requests()[between], b.api.requests()[before]
				if got.Method != want.Method || got.RawQuery != want.RawQuery || got.Body != want.Body ||
					got.Header.Get("X-Test") != want.Header.Get("X-Test") {
					t.Errorf("sent %+v, locally %+v", got, want)
				}
			}
		})
	}
}

func TestForwardedBodiesComeFromTheClient(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	file := filepath.Join(t.TempDir(), "body.json")
	if err := os.WriteFile(file, []byte(`{"from":"file"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	if r := c.run("call", "gmail", "POST", profilePath, "--data", "@"+file); r.code != ExitOK {
		t.Fatalf("exit %d %s", r.code, r.stderr)
	}
	if r := c.runStdin(strings.NewReader(`{"from":"stdin"}`), "call", "gmail", "POST", profilePath, "--data", "-"); r.code != ExitOK {
		t.Fatalf("exit %d %s", r.code, r.stderr)
	}

	sent := b.api.requests()
	if len(sent) != 2 || sent[0].Body != `{"from":"file"}` || sent[1].Body != `{"from":"stdin"}` {
		t.Errorf("sent = %+v", sent)
	}
	b.wantError(c.runStdin(strings.NewReader(strings.Repeat("x", brokerchan.MaxCallBody+1)), "call", "gmail", "POST", profilePath, "--data", "-"),
		ExitUsage, "body-too-large")
}

func TestForwardedOutputFiles(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	png := "\x89PNG\r\n\x1a\n\x00\x01binary"
	b.api.respond(status(200, png, "Content-Type", "image/png"))
	path := filepath.Join(t.TempDir(), "photo.png")

	r := c.mustRun("call", "gmail", "GET", profilePath, "-o", path)

	got, err := os.ReadFile(path)
	if err != nil || string(got) != png {
		t.Fatalf("file = %q %v", got, err)
	}
	info, _ := os.Stat(path)
	if info.Mode().Perm() != 0o600 {
		t.Errorf("mode = %v", info.Mode())
	}
	summary := decodeSummary(t, r.stdout)
	if summary["status"] != float64(200) || summary["bytes"] != float64(len(png)) || summary["path"] != path || summary["content_type"] != "image/png" {
		t.Errorf("summary = %v", summary)
	}
	sent := len(b.api.requests())
	b.wantError(c.run("call", "gmail", "GET", profilePath, "-o", path), ExitUsage, "file-exists")
	if len(b.api.requests()) != sent {
		t.Error("a call whose output could not be saved was sent")
	}
	if log := b.admin(nil, "log", "show", decodeJSON[[]map[string]any](t, b.mustAdmin("log"))[0]["call_id"].(string)); !strings.Contains(log.stdout, `"to_file":true`) {
		t.Errorf("log = %s", log.stdout)
	}

	b.api.respond(status(200, strings.Repeat("a", brokerchan.MaxResponseBody+1), "Content-Type", "text/plain"))
	big := filepath.Join(t.TempDir(), "big")
	b.wantError(c.run("call", "gmail", "GET", profilePath, "-o", big), ExitUsage, "response-too-large")
	if _, err := os.Stat(big); err == nil {
		t.Error("a truncated response was written")
	}
	r = c.run("call", "gmail", "GET", profilePath)
	b.wantError(r, ExitUsage, "response-too-large")
	if r.stdout != "" {
		t.Errorf("%d bytes of a response over the limit were printed", len(r.stdout))
	}
}

func TestAGrantCoversOnlyItsAccounts(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()

	existing := c.run("call", "gmail", "-a", hiddenAlias, "GET", profilePath)
	absent := c.run("call", "gmail", "-a", "nobody", "GET", profilePath)
	otherApp := c.run("call", "clickup", "-a", "main", "GET", "/api/v2/user")
	for _, r := range []result{existing, absent, otherApp, c.run("accounts", "show", "gmail:"+hiddenAlias),
		c.run("accounts", "show", "gmail:nobody"), c.run("accounts", "check", "clickup:main")} {
		b.wantError(r, ExitPolicyDenied, "not-granted")
		if r.stderr != existing.stderr || r.stdout != "" {
			t.Errorf("%s: a refusal differs: %q vs %q", r.command(), r.stderr, existing.stderr)
		}
	}
	if len(b.api.requests()) != 0 {
		t.Error("a refused call reached the provider")
	}

	for _, args := range [][]string{{"accounts"}, {"accounts", "list"}, {"accounts", "check"}, {"accounts", "check", "--live"}} {
		r := c.mustRun(args...)
		rows := decodeJSON[[]map[string]any](t, r)
		if len(rows) != 1 || rows[0]["alias"] != "work" || containsAny(r.stdout, hiddenIdentity, hiddenAlias, "clickup") {
			t.Errorf("%v = %s", args, r.stdout)
		}
	}
	if show := c.mustRun("accounts", "show", "gmail:work"); show.stdout != b.mustAdmin("accounts", "show", "gmail:work").stdout {
		t.Errorf("show = %s", show.stdout)
	}

	found := c.mustRun("search", "send", "message")
	if !strings.Contains(found.stdout, "gmail.") || containsAny(found.stdout, "clickup", "drive.", "chat.") {
		t.Errorf("search = %s", found.stdout)
	}
	apps := c.mustRun("search")
	if containsAny(apps.stdout, "clickup", "google-drive") {
		t.Errorf("apps = %s", apps.stdout)
	}
	if r := c.run("describe", "gmail.users.messages.send"); r.code != ExitOK || r.stdout != b.mustAdmin("describe", "gmail.users.messages.send").stdout {
		t.Errorf("describe = %d %s %s", r.code, r.stdout, r.stderr)
	}
	b.wantError(c.run("describe", "clickup.user.get_authorized_user"), ExitUsage, "unknown-operation")
	b.wantError(c.run("search", "task", "--app", "clickup"), ExitUsage, "usage")
}

func TestAReusedAliasIsNotCovered(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	c.mustRun("call", "gmail", "-a", "work", "GET", profilePath)

	b.mustAdmin("accounts", "remove", "gmail:work")
	b.seedAccount("gmail", "work", "9009", vault.Credential{AccessToken: "ya29.fake-access-token-0001-new"})
	sent := len(b.api.requests())

	b.wantError(c.run("call", "gmail", "-a", "work", "GET", profilePath), ExitPolicyDenied, "not-granted")
	if len(b.api.requests()) != sent {
		t.Error("a new account under an old alias was used")
	}
	if rows := c.mustRun("accounts", "list"); strings.TrimSpace(rows.stdout) != "[]" {
		t.Errorf("rows = %s", rows.stdout)
	}
}

func TestChoosingAmongGrantedAccounts(t *testing.T) {
	b := newBrokerHarness(t)
	b.seedAccount("gmail", "third", "3003", vault.Credential{AccessToken: "ya29.fake-access-token-0001-third"})
	c := b.unattendedClient("--allow", "gmail:work", "--allow", "gmail:third")

	r := c.run("call", "gmail", "GET", profilePath)
	env := b.wantError(r, ExitUsage, "account-required")
	if !containsEvery(env.Error.Message, "work", "third") || strings.Contains(env.Error.Message, hiddenAlias) {
		t.Errorf("message = %q", env.Error.Message)
	}
	b.mustAdmin("accounts", "default", "gmail:"+hiddenAlias)
	b.wantError(c.run("call", "gmail", "GET", profilePath), ExitUsage, "account-required")

	b.mustAdmin("accounts", "default", "gmail:work")
	c.mustRun("call", "gmail", "GET", profilePath)
	if sent := b.api.requests(); sent[len(sent)-1].Header.Get("Authorization") != "Bearer "+fakeAccessToken {
		t.Error("the granted default was not used")
	}
}

func TestAClientCannotReachTheProvidersOAuthEndpoints(t *testing.T) {
	b := newBrokerHarness(t)
	b.shutdown()
	b.deps.catalogFS = editProvider(t, b.deps.catalogFS, "google", func(data []byte) []byte {
		return mustReplace(t, data, `revoke_url: "`+b.google.srv.URL+`/revoke"`, `revoke_url: "`+b.api.url("/revoke")+`"`)
	})
	b.serve()
	c := b.unattendedClient()

	for _, path := range []string{"/revoke", "/revoke/", "/%72evoke", "/REVOKE"} {
		b.wantError(c.run("call", "gmail", "POST", path), ExitUsage, "path-not-allowed")
	}
	if len(b.api.requests()) != 0 {
		t.Error("an OAuth endpoint was called")
	}
}

func TestOtherSecretsInAResponseAreWithheld(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	for _, secret := range []string{fakeClientSecret, fakeRefreshToken, clickupToken} {
		b.api.respond(jsonBody(`{"leak":"` + secret + `"}`))
		r := c.run("call", "gmail", "GET", profilePath)
		b.wantError(r, ExitUpstreamServer, "credential-echo")
		if strings.Contains(r.stdout, secret) {
			t.Error("a secret the broker holds reached the client")
		}
		path := filepath.Join(t.TempDir(), "out")
		b.wantError(c.run("call", "gmail", "GET", profilePath, "-o", path), ExitUpstreamServer, "credential-echo")
		if _, err := os.Stat(path); err == nil {
			t.Error("a response holding a secret was written")
		}
	}
}

func TestTheCallIsLoggedBeforeItIsSent(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
	var during string
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		during = b.log()
		jsonBody(`{}`)(n, w, r)
	})

	c.mustRun("call", "gmail", "GET", profilePath)

	if !containsEvery(during, `"outcome":"incomplete"`, `"client":"builder"`, profilePath) {
		t.Errorf("log while sending = %s", during)
	}
	call := decodeJSON[[]map[string]any](t, b.mustAdmin("log"))[0]
	show := b.mustAdmin("log", "show", call["call_id"].(string))
	if !containsEvery(show.stdout, `"client":{"id":"`, `"name":"builder"`, `"cwd":`, `"parent_pid":`) {
		t.Errorf("show = %s", show.stdout)
	}
	b.mustAdmin("log", "verify")
}

func TestACallThatCannotBeLoggedIsNotSent(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	c.mustRun("call", "gmail", "GET", profilePath)
	rawExec(t, b.home, `UPDATE call_log SET status = 500 WHERE event = 'finished'`)
	sent := len(b.api.requests())

	env := b.wantError(c.run("call", "gmail", "GET", profilePath), ExitInternal, "log-unavailable")

	if !containsEvery(env.Error.Message, "not sent", "on the broker") || strings.Contains(env.Error.Message, "`addition") {
		t.Errorf("message = %q", env.Error.Message)
	}

	if len(b.api.requests()) != sent {
		t.Error("an unlogged call reached the provider")
	}
}

func TestRemovalAndLogoutEndAccessAtOnce(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	c.mustRun("accounts", "list")
	id := b.clientRows()[0]["id"].(string)

	r := b.admin(nil, "serve", "clients", "remove", id)
	if r.code != ExitOK {
		t.Fatalf("remove: %s", r.stderr)
	}
	b.wantError(c.run("call", "gmail", "GET", profilePath), ExitNeedsConnect, "remote-denied")
	if len(b.api.requests()) != 0 {
		t.Error("a removed client's call was sent")
	}
	b.wantError(b.admin(nil, "serve", "clients", "remove", id), ExitUsage, "unknown-client")

	b.wantError(c.run("remote", "logout"), ExitNeedsConnect, "remote-denied")
	out := decodeSummary(t, c.mustRun("remote", "logout", "--local").stdout)
	if out["state"] != "logged-out" || out["broker_confirmed"] != false {
		t.Errorf("logout = %v", out)
	}
	b.wantError(c.run("remote", "logout"), ExitUsage, "not-logged-in")
	if rows := c.mustRun("accounts", "list"); strings.TrimSpace(rows.stdout) != "[]" {
		t.Errorf("local rows = %s", rows.stdout)
	}
}

func TestLogout(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	b.wantError(c.run("remote", "login"), ExitPolicyDenied, "human-only")
	c.deps.prompter = &scriptedPrompter{interactive: true}
	b.wantError(c.run("remote", "login"), ExitUsage, "remote-logged-in")
	c.deps.prompter = &scriptedPrompter{}

	b.shutdown()
	b.wantError(c.run("remote", "logout"), ExitUpstreamServer, "broker-unreachable")
	b.wantError(c.run("call", "gmail", "GET", profilePath), ExitUpstreamServer, "broker-unreachable")
	b.wantError(c.run("connect", "gmail", "--as", "x"), ExitUsage, "remote-logged-in")

	out := decodeSummary(t, c.mustRun("remote", "logout", "--local").stdout)
	if out["broker_confirmed"] != false {
		t.Errorf("logout = %v", out)
	}
}

func TestLogoutEndsTheGrantOnTheBroker(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()

	out := decodeSummary(t, c.mustRun("remote", "logout").stdout)

	if out["broker_confirmed"] != true {
		t.Errorf("logout = %v", out)
	}
	if rows := b.clientRows(); len(rows) != 0 {
		t.Errorf("clients = %v", rows)
	}
	b.wantError(c.run("accounts", "list"), ExitNeedsConnect, "remote-denied")
}

func TestRemovalDuringACallWithholdsTheResponse(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		if removed := b.admin(nil, "serve", "clients", "remove", "builder"); removed.code != ExitOK {
			t.Errorf("remove: %s", removed.stderr)
		}
		jsonBody(`{"private":"data"}`)(n, w, r)
	})

	r := c.run("call", "gmail", "GET", profilePath)

	b.wantError(r, ExitNeedsConnect, "remote-denied")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}
}

func TestRemovalStopsRetries(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient("--allow", "gmail:work", "--name", "builder")
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			b.admin(nil, "serve", "clients", "remove", "builder")
		}
		status(429, `{}`, "Retry-After", "1", "Content-Type", "application/json")(n, w, r)
	})

	b.wantError(c.run("call", "gmail", "GET", profilePath), ExitNeedsConnect, "remote-denied")

	if got := len(b.api.requests()); got != 1 {
		t.Errorf("the provider saw %d requests", got)
	}
}

// recordingProxy forwards to the broker, keeping every byte it sees.
type recordingProxy struct {
	srv     *httptest.Server
	backend atomic.Pointer[url.URL]

	mu       sync.Mutex
	seen     []byte
	requests []*http.Request
	bodies   [][]byte
	tamper   func([]byte) []byte
}

func newRecordingProxy(t *testing.T) *recordingProxy {
	p := &recordingProxy{}
	forward := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) { r.SetURL(p.backend.Load()); r.Out.Host = r.In.Host },
		ModifyResponse: func(resp *http.Response) error {
			return p.record(resp)
		},
	}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.keepRequest(r)
		forward.ServeHTTP(w, r)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *recordingProxy) keepRequest(r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	r.Body = io.NopCloser(bytes.NewReader(body))
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, r.URL.String()...)
	for name, values := range r.Header {
		p.seen = append(p.seen, name+strings.Join(values, " ")...)
	}
	p.seen = append(p.seen, body...)
	if r.URL.Path == brokerchan.RPCPath {
		p.requests, p.bodies = append(p.requests, r.Clone(context.Background())), append(p.bodies, body)
	}
}

func (p *recordingProxy) record(resp *http.Response) error {
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seen = append(p.seen, body...)
	if p.tamper != nil {
		body = p.tamper(bytes.Clone(body))
	}
	resp.Body, resp.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	return nil
}

func (p *recordingProxy) saw(plain string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return bytes.Contains(p.seen, []byte(plain))
}

func (p *recordingProxy) setTamper(fn func([]byte) []byte) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tamper = fn
}

// replay sends the n-th request it saw again and returns the status.
func (p *recordingProxy) replay(t *testing.T, n int) int {
	t.Helper()
	p.mu.Lock()
	seen, body := p.requests[n], p.bodies[n]
	p.mu.Unlock()
	req, err := http.NewRequest(seen.Method, p.srv.URL+seen.URL.Path, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header = seen.Header.Clone()
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func TestAProxyLearnsAndChangesNothing(t *testing.T) {
	proxy := newRecordingProxy(t)
	b := newBrokerHarness(t, "--public-url", proxy.srv.URL)
	backend, err := url.Parse(b.url)
	if err != nil {
		t.Fatal(err)
	}
	proxy.backend.Store(backend)
	c := b.unattendedClient()
	b.api.respond(jsonBody(`{"emailAddress":"me@work.example"}`))

	c.mustRun("call", "gmail", "-a", "work", "POST", profilePath, "--data", `{"subject":"quarterly-numbers"}`)
	c.mustRun("accounts", "list")

	for _, plain := range []string{"gmail", "work", "quarterly-numbers", "emailAddress", "me@work.example", "accounts.list", "ci-agent", fakeAccessToken} {
		if proxy.saw(plain) {
			t.Errorf("the proxy saw %q", plain)
		}
	}

	proxy.setTamper(func(body []byte) []byte { body[len(body)-1] ^= 1; return body })
	r := c.run("accounts", "list")
	b.wantError(r, ExitUpstreamServer, "broker-response-invalid")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}
	proxy.setTamper(nil)

	sent := len(b.api.requests())
	if status := proxy.replay(t, 0); status != http.StatusUnauthorized {
		t.Errorf("replay = %d", status)
	}
	if len(b.api.requests()) != sent {
		t.Error("a replayed call was sent again")
	}
}

func TestRemoteLoginNeedsAnEmptyVault(t *testing.T) {
	b := newBrokerHarness(t)
	full := b.brokerDeps()
	full.prompter = &scriptedPrompter{interactive: true, answers: []string{"unused"}}

	b.wantError(b.execute(context.Background(), full, "remote", "login"), ExitUsage, "vault-not-empty")

	c := b.newClient()
	c.mustRun("init", "--key-file")
	c.mustRun("client", "add", "google", "--file", writeClientFile(t, "installed"))
	c.deps.prompter = &scriptedPrompter{interactive: true}
	b.wantError(c.run("remote", "login"), ExitUsage, "vault-not-empty")
}

func TestAThinClientStoresNoAccount(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	s := openVaultAt(t, c.deps.env, c.home)

	if _, err := s.CreateAccount(context.Background(), vault.Account{Provider: "gmail", Alias: "late", Subject: "1"}); err == nil {
		t.Error("a thin client's vault took an account")
	}
	if err := s.WithImmediateTx(context.Background(), func(tx *vault.Tx) error {
		return tx.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "google", ClientID: "id", ClientSecret: "s"})
	}); err == nil {
		t.Error("a thin client's vault took an OAuth client")
	}
}

func TestAmbiguousRemoteIsRefused(t *testing.T) {
	b := newBrokerHarness(t)
	value := b.issue("--allow", "gmail:work", "--reusable", "--expires", "1h")
	full := b.brokerDeps()
	lookup := full.env.LookupEnv
	full.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_REMOTE" {
			return value, true
		}
		return lookup(key)
	}

	for _, args := range [][]string{{"call", "gmail", "GET", profilePath}, {"accounts"}, {"search", "mail"}, {"connect", "gmail", "--as", "x"}} {
		b.wantError(b.execute(context.Background(), full, args...), ExitUsage, "remote-ambiguous")
	}
	if len(b.api.requests()) != 0 {
		t.Error("an ambiguous call was sent")
	}

	c := b.newClient()
	for _, bad := range []string{"", "nonsense"} {
		c.setRemote(bad)
		b.wantError(c.run("accounts"), ExitUsage, "invalid-remote")
	}
}

// remoteCommands is what each command does on a thin client; every command must be listed.
var remoteCommands = map[string]string{
	"": "local", "help": "local", "version": "local", "guide": "local", "providers": "local", "tools": "local", "init": "local",
	"mailbox": "local", "mailbox serve": "local", "remote": "local", "remote login": "local", "remote logout": "local", "auth": "local",
	"call": "forwarded", "search": "forwarded", "describe": "forwarded", "accounts": "forwarded", "accounts list": "forwarded",
	"accounts show": "forwarded", "accounts check": "forwarded", "auth check": "forwarded",
}

func commandPaths(cmd *cobra.Command, prefix string) []string {
	paths := []string{prefix}
	for _, c := range cmd.Commands() {
		paths = append(paths, commandPaths(c, strings.TrimSpace(prefix+" "+c.Name()))...)
	}
	return paths
}

func TestEveryOtherCommandIsRefusedOnAThinClient(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	arguments := map[string][]string{
		"connect": {"gmail", "--as", "x"}, "client add": {"google", "--file", "x"}, "accounts remove": {"gmail:work"},
		"accounts default": {"gmail:work"}, "log show": {"x"}, "vault export": {"-o", "x"}, "vault import": {"x"},
		"log retention set": {"3"}, "log purge": {"--before", "2026-01-01"}, "log export": {"-o", "x"}, "sync init": {"--mailbox", "x"},
		"sync remove": {"x"}, "sync pick": {"x", "y"}, "sync move": {"x"}, "sync home": {"gmail:x"}, "serve clients remove": {"x"},
		"doctor": nil,
	}
	root := newRoot(c.deps)
	for _, path := range commandPaths(root, "") {
		if _, listed := remoteCommands[path]; listed {
			continue
		}
		cmd, _, err := root.Find(strings.Fields(path))
		if err != nil || !cmd.Runnable() {
			continue
		}
		args := append(strings.Fields(path), arguments[path]...)
		if r := c.run(args...); r.code != ExitUsage || !strings.Contains(r.stderr, "remote-logged-in") {
			t.Errorf("%q on a thin client: %d %s %s", path, r.code, r.stdout, r.stderr)
		}
	}
	c.deps.guideFS = shared.Guide
	for path, kind := range remoteCommands {
		if kind == "local" && slices.Contains([]string{"version", "providers", "tools", "guide"}, path) {
			c.mustRun(path)
		}
	}
	if _, err := os.Stat(c.home); err == nil {
		t.Error("a refused command created a data dir")
	}
}

func containsEvery(s string, parts ...string) bool {
	for _, p := range parts {
		if !strings.Contains(s, p) {
			return false
		}
	}
	return true
}
