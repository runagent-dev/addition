package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// syncHarness is the bundle harness's machine (gmail:work, clickup:main and a rotating slack:team) as
// the primary, a second machine with its own data dir, and a folder both share as the mailbox.
type syncHarness struct {
	*bundleHarness
	folder string
	other  string
	// codeNamesMailbox says the invite code carries the mailbox, so `sync join` is not told where it is.
	codeNamesMailbox bool
}

// joinMailbox is what `sync join` is told about the mailbox.
func (s *syncHarness) joinMailbox() []string {
	if s.codeNamesMailbox {
		return nil
	}
	return []string{"--mailbox", s.folder}
}

// newSyncHarness runs its test in parallel with the others like it: its environment is injected, never set.
func newSyncHarness(t *testing.T) *syncHarness {
	t.Helper()
	return newParallelSyncHarness(t)
}

func syncHarnessOn(b *bundleHarness) *syncHarness {
	t := b.t
	t.Helper()
	zero := time.Duration(0)
	b.deps.syncWait = &zero
	return &syncHarness{bundleHarness: b, folder: privateTempDir(t), other: b.elsewhere()}
}

var (
	recoveryKeyText = regexp.MustCompile(`[A-Z2-7]{4}(?:-[A-Z2-7]{1,4}){12}`)
	inviteCodeText  = regexp.MustCompile(`[A-Z2-7]{4}(?:-[A-Z2-7]{1,4}){20,}`)
	pairingWords    = regexp.MustCompile(`Pairing words[^:]*:\s+([a-z]+(?: [a-z]+){5})`)
)

// initSync turns sync on for the primary and returns the recovery key it showed on the terminal.
func (s *syncHarness) initSync() string {
	s.t.Helper()
	s.tty.Reset()
	s.atTerminal()
	r := s.mustRun("sync", "init", "--mailbox", s.folder)
	key := recoveryKeyText.FindString(s.tty.String())
	if key == "" {
		s.t.Fatalf("no recovery key on the terminal: %q", s.tty.String())
	}
	s.secrets = append(s.secrets, key, strings.ReplaceAll(key, "-", ""))
	out := decodeSummary(s.t, r.stdout)
	if out["group"] == nil || out["device"] == nil {
		s.t.Fatalf("sync init output = %s", r.stdout)
	}
	return key
}

func (s *syncHarness) words() string {
	s.t.Helper()
	m := pairingWords.FindStringSubmatch(s.tty.String())
	if m == nil {
		s.t.Fatalf("no pairing words on the terminal: %q", s.tty.String())
	}
	return m[1]
}

func state(t *testing.T, r result) string {
	t.Helper()
	return decodeSummary(t, r.stdout)["state"].(string)
}

// pairOther runs invite, join and approve between the primary and the other machine, as two people would.
func (s *syncHarness) pairOther() {
	s.t.Helper()
	s.pairAt(s.other)
}

// pairAt pairs the machine whose data dir is home with the primary.
func (s *syncHarness) pairAt(home string) {
	s.t.Helper()
	s.tty.Reset()
	s.atTerminal()
	s.mustRun("sync", "invite")
	code := inviteCodeText.FindString(s.tty.String())
	if code == "" {
		s.t.Fatalf("no invite code on the terminal: %q", s.tty.String())
	}
	s.secrets = append(s.secrets, code)

	s.atTerminal(code)
	if r := s.runAt(home, append(append([]string{"sync", "join"}, s.joinMailbox()...), "--key-file")...); r.code != ExitOK || state(s.t, r) != "waiting-for-approval" {
		s.t.Fatalf("join: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	s.tty.Reset()
	s.atTerminal()
	if r := s.mustRun("sync", "approve"); state(s.t, r) != "waiting-for-accept" {
		s.t.Fatalf("approve before the accept: %s", r.stdout)
	}
	primaryWords := s.words()
	s.tty.Reset()
	s.atTerminal("yes")
	if r := s.runAt(home, append([]string{"sync", "join"}, s.joinMailbox()...)...); r.code != ExitOK || state(s.t, r) != "waiting-for-confirm" {
		s.t.Fatalf("join after enroll: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	if got := s.words(); got != primaryWords {
		s.t.Fatalf("the screens show different words: %q vs %q", got, primaryWords)
	}
	s.tty.Reset()
	s.atTerminal("yes")
	if r := s.mustRun("sync", "approve"); state(s.t, r) != "approved" {
		s.t.Fatalf("approve: %s", r.stdout)
	}
	if r := s.runAt(home, "sync"); r.code != ExitOK {
		s.t.Fatalf("sync on the new machine: %s %s", r.stdout, r.stderr)
	}
}

func TestSyncCommandsThatChangeMembershipNeedAPersonAtATerminal(t *testing.T) {
	s := newSyncHarness(t)
	s.deps.prompter = &scriptedPrompter{}
	for _, args := range [][]string{
		{"sync", "init", "--mailbox", s.folder}, {"sync", "invite"}, {"sync", "join", "--mailbox", s.folder},
		{"sync", "join", "--recovery", "--mailbox", s.folder}, {"sync", "approve"}, {"sync", "remove", "abcd"},
		{"sync", "primary", "--take"}, {"sync", "primary", "abcd"}, {"sync", "pick", "gmail:work", "abcd"},
	} {
		s.wantError(s.run(args...), ExitPolicyDenied, "human-only")
	}
	if entries, _ := os.ReadDir(s.folder); len(entries) != 0 {
		t.Error("a refused command wrote to the mailbox")
	}
	s.wantError(s.run("sync", "status"), ExitUsage, "sync-not-configured")
}

func TestTwoMachinesPairThroughTheCLIAndShareTheirAccounts(t *testing.T) {
	s := newSyncHarness(t)
	key := s.initSync()
	if r := s.results[len(s.results)-1]; strings.Contains(r.stdout+r.stderr, key) {
		t.Fatal("the recovery key left the terminal")
	}
	s.pairOther()

	rows := decodeJSON[[]accountRow](t, s.runAt(s.other, "accounts", "list"))
	var refs []string
	for _, row := range rows {
		refs = append(refs, row.Provider+":"+row.Alias)
	}
	slices.Sort(refs)
	if !slices.Equal(refs, []string{"clickup:main", "gmail:work", "slack:team"}) {
		t.Fatalf("the new machine has %v", refs)
	}
	// The synced Google client and refresh token work there: a live check refreshes and asks userinfo.
	if r := s.runAt(s.other, "accounts", "check", "gmail:work", "--live"); r.code != ExitOK || !strings.Contains(r.stdout, `"live":true`) {
		t.Errorf("live check on the new machine: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	// slack's refresh token rotates: it stayed on the primary.
	s.wantError(s.runAt(s.other, "call", "slack", "-a", "team", "GET", "/api/auth.test"), ExitNeedsConnect, "refresh-owned-elsewhere")

	devices := decodeJSON[[]map[string]any](t, s.runAt(s.other, "sync", "devices"))
	if len(devices) != 2 {
		t.Errorf("devices = %v", devices)
	}
	status := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)
	if status["role"] != "member" || status["unpushed"] != 0.0 || status["halted"] != false {
		t.Errorf("status on the new machine = %v", status)
	}
	assertMailboxHoldsNoSecret(t, s.folder, append(s.secrets, fakeClientSecret, fakeRefreshToken, fakeAccessToken, workIdentity,
		"gmail", "clickup", "slack", "google", `"work"`, `"main"`, `"team"`)...)
}

func assertMailboxHoldsNoSecret(t *testing.T, folder string, needles ...string) {
	t.Helper()
	n := 0
	_ = filepath.WalkDir(folder, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		n++
		data, _ := os.ReadFile(path)
		for _, needle := range needles {
			if needle != "" && (bytes.Contains(data, []byte(needle)) || strings.Contains(path, needle)) {
				t.Errorf("mailbox file %s holds %q", filepath.Base(path), needle)
			}
		}
		return nil
	})
	if n == 0 {
		t.Error("the mailbox is empty")
	}
}

func TestAWriteIsPushedAtOnceAndAReadPullsAnUnknownAliasOrAStaleCopy(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	count := func() int {
		n := 0
		_ = filepath.WalkDir(s.folder, func(_ string, d os.DirEntry, _ error) error {
			if d != nil && !d.IsDir() {
				n++
			}
			return nil
		})
		return n
	}
	before := count()
	s.connect("home", "gmail")
	if count() <= before {
		t.Fatal("a connect was not pushed to the mailbox")
	}
	// The other machine pulled moments ago, yet an alias it does not know makes it pull at once.
	show := decodeSummary(t, s.runAt(s.other, "accounts", "show", "gmail:home").stdout)
	if show["alias"] != "home" {
		t.Errorf("show = %v", show)
	}
	s.mustRun("accounts", "default", "gmail:home")
	homeIsDefault := func() bool {
		for _, row := range decodeJSON[[]accountRow](t, s.runAt(s.other, "accounts", "list")) {
			if row.Alias == "home" {
				return row.Default
			}
		}
		return false
	}
	if homeIsDefault() {
		t.Error("a read pulled before the pull interval passed")
	}
	s.clock.Advance(6 * time.Minute)
	if !homeIsDefault() {
		t.Error("a read after the pull interval did not pull")
	}
}

func TestRemovingADeviceListsWhatItCouldHaveReadAndCutsItOff(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	r := s.mustRun("sync", "remove", other[:8])
	out := decodeSummary(t, r.stdout)
	if out["removed"] != other || out["epoch"] != 2.0 || !strings.Contains(out["next"].(string), "addition sync") {
		t.Fatalf("remove output = %s", r.stdout)
	}
	steps := out["exposed"].([]any)
	joined := ""
	for _, step := range steps {
		m := step.(map[string]any)
		joined += m["step"].(string) + "\n"
		if m["account"] == "gmail:work" && (m["action"] != "revoke-grant-and-reconnect" || !strings.Contains(m["step"].(string), "addition sync rotate")) {
			t.Errorf("gmail's grant-wide revocation is not the step: %v", m)
		}
	}
	if !strings.Contains(joined, "client secret") || len(steps) < 3 {
		t.Errorf("steps = %s", joined)
	}
	s.runAt(s.other, "sync")
	if status := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout); status["role"] != "removed" {
		t.Errorf("the removed machine's role = %v", status["role"])
	}
}

func TestTakeoverAndRecoveryNeedTheRecoveryKey(t *testing.T) {
	s := newSyncHarness(t)
	key := s.initSync()
	s.pairOther()
	s.atTerminal("AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA-AAAA")
	s.wantError(s.runAt(s.other, "sync", "primary", "--take"), ExitPolicyDenied, "wrong-recovery-key")
	s.atTerminal(key)
	r := s.runAt(s.other, "sync", "primary", "--take")
	if r.code != ExitOK || decodeSummary(t, r.stdout)["role"] != "primary" {
		t.Fatalf("take: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	s.mustRun("sync")
	if status := decodeSummary(t, s.mustRun("sync", "status").stdout); status["role"] != "removed" {
		t.Errorf("the old primary is %v after the takeover", status["role"])
	}
	// A blank third machine recovers the group from the mailbox alone.
	group := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["group"].(string)
	third := s.elsewhere()
	s.atTerminal(key, group)
	r = s.runAt(third, "sync", "join", "--recovery", "--mailbox", s.folder, "--key-file")
	if r.code != ExitOK || state(t, r) != "recovered" {
		t.Fatalf("recovery: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
	rows := decodeJSON[[]accountRow](t, s.runAt(third, "accounts", "list"))
	if len(rows) != 3 {
		t.Errorf("recovered %d accounts", len(rows))
	}
}

func TestConflictsAreListedAndPickedByAPerson(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	s.mustRun("accounts", "remove", "clickup:main")
	s.runAt(s.other, "sync")
	s.secrets = append(s.secrets, "pk_9001_OTHER_TOKEN_0002")
	s.seedAccount("clickup", "main", "42", vaultAPIKey(clickupToken))
	s.runAt(s.other, "sync")
	s.seedAt(s.other, "clickup", "main", "43", "pk_9001_OTHER_TOKEN_0002")
	s.mustRun("sync")
	s.runAt(s.other, "sync")
	s.mustRun("sync")
	claims := decodeJSON[[]map[string]any](t, s.mustRun("sync", "conflicts"))
	if len(claims) != 2 {
		t.Fatalf("claims = %v", claims)
	}
	s.wantError(s.run("call", "clickup", "-a", "main", "GET", "/api/v2/user"), ExitUsage, "alias-conflict")
	loser := claims[1]["record"].(string)
	s.atTerminal()
	s.mustRun("sync", "pick", "clickup:main", loser[:8])
	s.runAt(s.other, "sync")
	if claims := decodeJSON[[]map[string]any](t, s.runAt(s.other, "sync", "conflicts")); len(claims) != 0 {
		t.Errorf("after the pick the other machine still has %v", claims)
	}
}

func vaultAPIKey(token string) vault.Credential {
	return vault.Credential{Kind: vault.KindAPIKey, AccessToken: token}
}

// seedAt stores an API-token account on another machine, as a connect there would.
func (s *syncHarness) seedAt(home, provider, alias, subject, token string) {
	s.t.Helper()
	ctx := context.Background()
	st := openVaultAt(s.t, s.deps.env, home)
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: provider, Alias: alias, Identity: alias + "@other", Subject: subject})
	if err != nil {
		s.t.Fatal(err)
	}
	if err := st.PutCredential(ctx, acct.ID, vaultAPIKey(token)); err != nil {
		s.t.Fatal(err)
	}
}
