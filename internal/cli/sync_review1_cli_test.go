package cli

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("the terminal went away") }

func TestSyncInitShowsTheRecoveryKitBeforeAnythingIsWritten(t *testing.T) {
	s := newSyncHarness(t)
	s.deps.tty = failingWriter{}
	s.atTerminal()
	s.wantError(s.run("sync", "init", "--mailbox", s.folder), ExitPolicyDenied, "no-terminal")
	if entries, _ := os.ReadDir(s.folder); len(entries) != 0 {
		t.Error("the group reached the mailbox though its recovery key was never shown")
	}
	s.wantError(s.run("sync", "status"), ExitUsage, "sync-not-configured")
}

func TestAJoinWhoseRequestExpiredTakesAFreshInvite(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.tty.Reset()
	s.atTerminal()
	s.mustRun("sync", "invite")
	first := inviteCodeText.FindString(s.tty.String())
	s.secrets = append(s.secrets, first)
	s.atTerminal(first)
	if r := s.runAt(s.other, "sync", "join", "--mailbox", s.folder, "--key-file"); state(t, r) != "waiting-for-approval" {
		t.Fatalf("join: %s %s", r.stdout, r.stderr)
	}
	s.clock.Advance(20 * time.Minute)
	s.tty.Reset()
	s.atTerminal()
	s.mustRun("sync", "invite")
	second := inviteCodeText.FindString(s.tty.String())
	s.secrets = append(s.secrets, second)
	p := s.atTerminal(second)
	if r := s.runAt(s.other, "sync", "join", "--mailbox", s.folder); r.code != ExitOK || state(t, r) != "waiting-for-approval" || p.reads != 1 {
		t.Fatalf("a join after the request expired: exit %d %s %s (read %d answers)", r.code, r.stdout, r.stderr, p.reads)
	}
	s.atTerminal()
	if r := s.mustRun("sync", "approve"); state(t, r) != "waiting-for-accept" {
		t.Errorf("the fresh request was not found: %s", r.stdout)
	}
}

func TestSyncHomeNeedsARefreshTokenFromTheNewGrant(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")
	const elsewhere = "00000000-0000-4000-8000-0000000e15e0"
	h.replaceCredential("gmail", "work", vault.Credential{RefreshHome: elsewhere, IssuerClientID: fakeClientID})
	h.google.mu.Lock()
	h.google.noRefreshToken = true
	h.google.mu.Unlock()
	h.wantError(h.run("sync", "home", "gmail:work"), ExitNeedsConnect, "no-refresh-token")
	if _, cred := h.storedCredential("gmail", "work"); cred.RefreshHome != elsewhere {
		t.Errorf("the home moved without a refresh token: %+v", cred.RefreshHome)
	}
}

// addTokenApp gives the sync harness the fake token provider, accepting pastedToken.
func (s *syncHarness) addTokenApp() {
	s.t.Helper()
	api := newFakeAPI(s.t)
	s.deps.catalogFS = withProviderFile(s.t, s.deps.catalogFS, tokenApp, tokenProviderYAML(api.host(), tokenProviderOpts{}))
	s.deps.httpClient = &http.Client{Transport: api.srv.Client().Transport, Timeout: 5 * time.Second}
	api.respond(func(_ int, w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+pastedToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"id": json.Number(tokenSubject), "login": tokenIdentity})
	})
	s.secrets = append(s.secrets, pastedToken)
}

func TestATokenConnectPullsFirstLikeAnOAuthConnect(t *testing.T) {
	s := newSyncHarness(t)
	s.addTokenApp()
	s.initSync()
	s.pairOther()
	if r := s.runWithStdin(strings.NewReader(pastedToken+"\n"), "connect", tokenApp, "--as", "me", "--token-stdin"); r.code != ExitOK {
		t.Fatalf("connect: %s %s", r.stdout, r.stderr)
	}
	s.clock.Advance(6 * time.Minute)
	saved := s.deps
	lookup := saved.env.LookupEnv
	s.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return s.other, true
		}
		return lookup(key)
	}
	r := s.runWithStdin(strings.NewReader(pastedToken+"\n"), "connect", tokenApp, "--as", "me", "--token-stdin")
	s.deps = saved
	if r.code != ExitOK {
		t.Fatalf("connect on the other machine: %s %s", r.stdout, r.stderr)
	}
	s.mustRun("sync")
	if claims := decodeJSON[[]map[string]any](t, s.mustRun("sync", "conflicts")); len(claims) != 0 {
		t.Errorf("the token connect did not see the account the other machine had: %v", claims)
	}
}

func TestAWriteWhileTheMailboxIsGoneSaysTheChangeIsLocalOnly(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	if err := os.Rename(s.folder, s.folder+"-away"); err != nil {
		t.Fatal(err)
	}
	r := s.mustRun("accounts", "default", "clickup:main")
	var notice struct {
		Notice struct{ Code, Message string } `json:"notice"`
	}
	if err := json.Unmarshal([]byte(lastLine(r.stderr)), &notice); err != nil || notice.Notice.Code != "sync-pending" {
		t.Errorf("stderr = %q, want a sync-pending notice", r.stderr)
	}
}

func TestTheUIServicesNeverTouchTheMailbox(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	s.connect("home", "gmail")
	s.clock.Advance(6 * time.Minute)
	saved := s.deps
	lookup := saved.env.LookupEnv
	d := s.deps
	d.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return s.other, true
		}
		return lookup(key)
	}
	sd := d.serviceDeps()
	sd.Sync, sd.LocalFiles = false, false
	rows, err := service.New(sd).ListAccounts(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, row := range rows {
		if row.Alias == "home" {
			t.Error("a service without sync pulled from the mailbox")
		}
	}
}

func TestRemovalListsEveryAccountWhoseHomeWasTheRemovedDevice(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	// slack's home moves to the other machine, then back here: its current home is this device.
	st := openVaultAt(s.t, s.deps.env, s.other)
	acct, _ := st.GetAccount(context.Background(), "slack", "team")
	s.secrets = append(s.secrets, "xoxe-1-other-home", "xoxp-other")
	if err := st.PutCredential(context.Background(), acct.ID, vault.Credential{AccessToken: "xoxp-other", RefreshToken: "xoxe-1-other-home"}); err != nil {
		t.Fatal(err)
	}
	s.runAt(s.other, "sync")
	s.mustRun("sync")
	s.replaceCredential("slack", "team", vault.Credential{AccessToken: slackAccess, RefreshToken: slackRefresh})
	s.atTerminal()
	out := decodeSummary(t, s.mustRun("sync", "remove", other[:8]).stdout)
	found := false
	for _, step := range out["exposed"].([]any) {
		m := step.(map[string]any)
		if m["account"] == "slack:team" && strings.Contains(m["step"].(string), "lived on the removed device") {
			found = true
		}
	}
	if !found {
		t.Errorf("slack:team, once kept on the removed device, is not listed with its step: %v", out["exposed"])
	}
}

func TestSyncPickNeverRepeatsAnUnknownReference(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	const typed = "gmail:pk_9001_SECRETLOOKING_0003"
	s.atTerminal()
	env := s.wantError(s.run("sync", "pick", typed, "abcd"), ExitUsage, "unknown-record")
	if strings.Contains(env.Error.Message, "SECRETLOOKING") {
		t.Errorf("message repeats the reference: %q", env.Error.Message)
	}
}
