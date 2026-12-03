package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

const (
	clickupToken     = "pk_9001_CLICKUPTOKENVALUE0001"
	slackAccess      = "xoxp-slack-access-0001"
	slackRefresh     = "xoxe-1-slack-refresh-0001"
	chosenPassphrase = "violet-ORBIT-tangent-57-harbour-Quill"
)

// scriptedPrompter answers each secret prompt with the next answer.
type scriptedPrompter struct {
	interactive bool
	answers     []string
	reads       int
}

func (p *scriptedPrompter) Interactive() bool { return p.interactive }

func (p *scriptedPrompter) ReadSecret() (string, error) {
	if p.reads >= len(p.answers) {
		return "", errors.New("no more answers")
	}
	p.reads++
	return p.answers[p.reads-1], nil
}

// bundleHarness is a vault with the Google client, gmail:work (connected through the fake Google),
// a ClickUp token account and a Slack account whose refresh token rotates, plus a terminal.
type bundleHarness struct {
	*harness
	tty *bytes.Buffer
}

func newBundleHarness(t *testing.T) *bundleHarness {
	t.Helper()
	return bundleHarnessOn(newHarness(t))
}

func bundleHarnessOn(h *harness) *bundleHarness {
	h.t.Helper()
	h.addClient()
	h.connect("work", "gmail")
	h.mustRun("accounts", "default", "gmail:work")
	h.seedAccount("clickup", "main", "42", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	h.seedAccount("slack", "team", "U1", vault.Credential{AccessToken: slackAccess, RefreshToken: slackRefresh})
	h.secrets = append(h.secrets, clickupToken, slackAccess, slackRefresh, chosenPassphrase)
	b := &bundleHarness{harness: h, tty: &bytes.Buffer{}}
	h.deps.tty = b.tty
	b.atTerminal()
	return b
}

// atTerminal puts a person at the terminal who answers the prompts in order.
func (b *bundleHarness) atTerminal(answers ...string) *scriptedPrompter {
	p := &scriptedPrompter{interactive: true, answers: answers}
	b.deps.prompter = p
	return p
}

var generatedPassphrase = regexp.MustCompile(`[A-Z2-7]{4}(?:-[A-Z2-7]{4}){5,}`)

// export runs `vault export -o <file>` with a generated passphrase and returns the file and the passphrase.
func (b *bundleHarness) export(args ...string) (string, string, result) {
	b.t.Helper()
	file := filepath.Join(privateTempDir(b.t), "vault.addb")
	b.tty.Reset()
	r := b.run(append([]string{"vault", "export", "-o", file}, args...)...)
	if r.code != ExitOK {
		b.t.Fatalf("export: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	passphrase := generatedPassphrase.FindString(b.tty.String())
	if passphrase == "" {
		b.t.Fatalf("no generated passphrase on the terminal: %q", b.tty.String())
	}
	b.secrets = append(b.secrets, passphrase)
	return file, passphrase, r
}

// elsewhere is another machine: a data dir of its own, not initialised.
func (b *bundleHarness) elsewhere() string {
	return filepath.Join(privateTempDir(b.t), "addition")
}

// runAt runs addition with ADDITION_HOME pointing at home.
func (b *bundleHarness) runAt(home string, args ...string) result {
	saved := b.deps
	defer func() { b.deps = saved }()
	lookup := saved.env.LookupEnv
	b.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return home, true
		}
		return lookup(key)
	}
	return b.run(args...)
}

func (b *bundleHarness) importAt(home, file, passphrase string, args ...string) result {
	b.atTerminal(passphrase)
	return b.runAt(home, append([]string{"vault", "import", file}, args...)...)
}

func openVaultAt(t *testing.T, env vault.Env, home string) *vault.Store {
	t.Helper()
	lookup := env.LookupEnv
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return home, true
		}
		return lookup(key)
	}
	s, err := vault.Open(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func decodeSummary(t *testing.T, s string) map[string]any {
	t.Helper()
	var out map[string]any
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, s)
	}
	return out
}

func accountRefs(t *testing.T, s *vault.Store) []string {
	t.Helper()
	accts, err := s.ListAccounts(context.Background(), "")
	if err != nil {
		t.Fatal(err)
	}
	var refs []string
	for _, a := range accts {
		refs = append(refs, a.Provider+":"+a.Alias)
	}
	return refs
}

func TestExportAndImportNeedAPersonAtATerminal(t *testing.T) {
	b := newBundleHarness(t)
	file := filepath.Join(privateTempDir(t), "vault.addb")

	for name, p := range map[string]secretPrompter{"no terminal": nil, "not interactive": &scriptedPrompter{}} {
		t.Run(name, func(t *testing.T) {
			b.deps.prompter = p
			b.wantError(b.run("vault", "export", "-o", file), ExitPolicyDenied, "human-only")
			if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("export wrote %s without a person at the terminal", file)
			}
			b.wantError(b.runAt(b.elsewhere(), "vault", "import", file), ExitPolicyDenied, "human-only")
		})
	}
}

func TestExportThenImportMovesEveryAccountToAnotherMachine(t *testing.T) {
	b := newBundleHarness(t)

	file, passphrase, r := b.export()

	summary := decodeSummary(t, r.stdout)
	if summary["clients"] != 1.0 || summary["accounts"] != 2.0 {
		t.Errorf("export summary = %v, want 1 client and 2 accounts", summary)
	}
	skipped, _ := summary["skipped"].([]any)
	if len(skipped) != 1 {
		t.Fatalf("skipped = %v, want only slack:team", summary["skipped"])
	}
	if s := skipped[0].(map[string]any); s["account"] != "slack:team" || s["reason"] != "rotating-refresh-token" || s["next"] != "addition connect slack --as team" {
		t.Errorf("skipped = %v", s)
	}
	info, err := os.Stat(file)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("bundle mode = %v, want 0600", info.Mode().Perm())
	}
	data, _ := os.ReadFile(file)
	for _, secret := range []string{fakeClientSecret, fakeAccessToken, fakeRefreshToken, clickupToken, slackRefresh, passphrase} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("the bundle holds a secret in the clear")
		}
	}

	target := b.elsewhere()
	r = b.importAt(target, file, passphrase, "--key-file")
	if r.code != ExitOK {
		t.Fatalf("import: exit %d\nstdout: %s\nstderr: %s", r.code, r.stdout, r.stderr)
	}
	imported := decodeSummary(t, r.stdout)
	if imported["clients"] != 1.0 || imported["accounts"] != 2.0 {
		t.Errorf("import summary = %v", imported)
	}
	if _, err := os.Stat(filepath.Join(target, "master.key")); err != nil {
		t.Errorf("import into a new data dir must create the vault with --key-file: %v", err)
	}

	s := openVaultAt(t, b.deps.env, target)
	ctx := context.Background()
	if refs := accountRefs(t, s); !slices.Equal(refs, []string{"clickup:main", "gmail:work"}) {
		t.Errorf("accounts = %v", refs)
	}
	client, err := s.GetOAuthClient(ctx, "google")
	if err != nil || client.ClientID != fakeClientID || client.ClientSecret != fakeClientSecret {
		t.Errorf("google client = %v, %v", client.ClientID, err)
	}
	gmail, err := s.GetAccount(ctx, "gmail", "work")
	if err != nil {
		t.Fatal(err)
	}
	if gmail.Subject != workSubject || gmail.Identity != workIdentity {
		t.Errorf("gmail:work identity = %q/%q", gmail.Identity, gmail.Subject)
	}
	cred, err := s.GetCredential(ctx, gmail.ID)
	if err != nil {
		t.Fatal(err)
	}
	if cred.RefreshToken != fakeRefreshToken || cred.AccessToken != fakeAccessToken || cred.ExpiresAt.IsZero() {
		t.Errorf("gmail credential did not survive: refresh %v, access %v, expiry %v",
			cred.RefreshToken == fakeRefreshToken, cred.AccessToken == fakeAccessToken, cred.ExpiresAt)
	}
	clickup, err := s.GetAccount(ctx, "clickup", "main")
	if err != nil {
		t.Fatal(err)
	}
	if cred, err := s.GetCredential(ctx, clickup.ID); err != nil || cred.Kind != vault.KindAPIKey || cred.AccessToken != clickupToken {
		t.Errorf("clickup credential did not survive: %v", err)
	}
	if def, err := s.DefaultAccount(ctx, "gmail"); err != nil || def != "work" {
		t.Errorf("gmail default = %q, %v", def, err)
	}

	if rows := auditDetails(t, b.home, "vault-export"); !slices.Equal(rows, []string{`{"accounts":"2","clients":"1"}`}) {
		t.Errorf("export audit = %v, want counts only", rows)
	}
	if rows := auditDetails(t, target, "vault-import"); !slices.Equal(rows, []string{`{"accounts":"2","clients":"1"}`}) {
		t.Errorf("import audit = %v, want counts only", rows)
	}
}

func TestImportRefusesAWrongPassphraseAndChangesNothing(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")

	b.wantError(b.importAt(target, file, passphrase+"-wrong"), ExitUsage, "wrong-passphrase")

	if refs := accountRefs(t, openVaultAt(t, b.deps.env, target)); len(refs) != 0 {
		t.Errorf("accounts after a refused import = %v", refs)
	}
}

func TestImportRefusesAnAliasThatExistsUnlessToldWhatToDo(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	existing, err := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "other@example", Subject: "2002"})
	if err != nil {
		t.Fatal(err)
	}

	env := b.wantError(b.importAt(target, file, passphrase), ExitUsage, "import-conflict")
	if !strings.Contains(env.Error.Message, "gmail:work") {
		t.Errorf("message %q does not name the conflicting account", env.Error.Message)
	}
	if refs := accountRefs(t, s); !slices.Equal(refs, []string{"gmail:work"}) {
		t.Errorf("a refused import changed the vault: %v", refs)
	}

	r := b.importAt(target, file, passphrase, "--skip-existing")
	if r.code != ExitOK {
		t.Fatalf("--skip-existing: exit %d, stderr %s", r.code, r.stderr)
	}
	if refs := accountRefs(t, s); !slices.Equal(refs, []string{"clickup:main", "gmail:work"}) {
		t.Errorf("accounts = %v", refs)
	}
	if kept, _ := s.GetAccount(ctx, "gmail", "work"); kept.Subject != "2002" {
		t.Error("--skip-existing replaced the existing account")
	}

	r = b.importAt(target, file, passphrase, "--replace")
	if r.code != ExitOK {
		t.Fatalf("--replace: exit %d, stderr %s", r.code, r.stderr)
	}
	replaced, _ := s.GetAccount(ctx, "gmail", "work")
	if replaced.Subject != workSubject {
		t.Error("--replace kept the old account")
	}
	if replaced.ID == existing.ID {
		t.Error("--replace must give the account a new record id, so nothing bound to the old one carries over")
	}
}

func TestImportRefusesAnotherOAuthClientForTheSameRoot(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	if err := s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "other.apps.googleusercontent.com", ClientSecret: "GOCSPX-other"}); err != nil {
		t.Fatal(err)
	}
	b.secrets = append(b.secrets, "GOCSPX-other")
	calendar, err := s.CreateAccount(ctx, vault.Account{Provider: "google-calendar", Alias: "home", Subject: "3003"})
	if err != nil {
		t.Fatal(err)
	}

	env := b.wantError(b.importAt(target, file, passphrase), ExitUsage, "import-conflict")
	if !strings.Contains(env.Error.Message, "google") {
		t.Errorf("message %q does not name the client's provider", env.Error.Message)
	}
	// The bundle does not hold google-calendar:home, whose refresh token belongs to the target's client.
	b.wantError(b.importAt(target, file, passphrase, "--replace"), ExitUsage, "import-conflict")

	r := b.importAt(target, file, passphrase, "--skip-existing")
	if r.code != ExitOK {
		t.Fatalf("--skip-existing: exit %d, stderr %s", r.code, r.stderr)
	}
	if refs := accountRefs(t, s); !slices.Equal(refs, []string{"clickup:main", "google-calendar:home"}) {
		t.Errorf("--skip-existing must skip the client and every account under it: %v", refs)
	}
	if c, _ := s.GetOAuthClient(ctx, "google"); c.ClientID != "other.apps.googleusercontent.com" {
		t.Error("--skip-existing replaced the client")
	}

	clients, clientsPassphrase, _ := b.export("--clients-only")
	r = b.importAt(target, clients, clientsPassphrase, "--replace")
	if r.code != ExitOK {
		t.Fatalf("clients-only --replace: exit %d, stderr %s", r.code, r.stderr)
	}
	if c, _ := s.GetOAuthClient(ctx, "google"); c.ClientID != fakeClientID {
		t.Error("a clients-only --replace did not replace the client")
	}
	if a, _ := s.GetAccount(ctx, "google-calendar", "home"); a.ID != calendar.ID || a.Status != vault.AccountNeedsReauth {
		t.Errorf("google-calendar:home status = %q; its token belongs to the replaced client", a.Status)
	}
	if got := decodeSummary(t, r.stdout)["needs_reauth"]; !slices.Equal(toStrings(got), []string{"google-calendar:home"}) {
		t.Errorf("needs_reauth = %v", got)
	}
}

func toStrings(v any) []string {
	items, _ := v.([]any)
	var out []string
	for _, item := range items {
		s, _ := item.(string)
		out = append(out, s)
	}
	return out
}

func TestExportCanTakeSomeAccountsOrOnlyTheClients(t *testing.T) {
	b := newBundleHarness(t)

	_, _, r := b.export("--only", "clickup:main")
	if s := decodeSummary(t, r.stdout); s["clients"] != 0.0 || s["accounts"] != 1.0 {
		t.Errorf("--only clickup:main summary = %v", s)
	}

	_, _, r = b.export("--only", "gmail:work")
	if s := decodeSummary(t, r.stdout); s["clients"] != 1.0 || s["accounts"] != 1.0 {
		t.Errorf("--only gmail:work must bring the client it needs: %v", s)
	}

	file, passphrase, r := b.export("--clients-only")
	if s := decodeSummary(t, r.stdout); s["clients"] != 1.0 || s["accounts"] != 0.0 {
		t.Errorf("--clients-only summary = %v", s)
	}
	target := b.elsewhere()
	if r := b.importAt(target, file, passphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import: exit %d, stderr %s", r.code, r.stderr)
	}
	if refs := accountRefs(t, openVaultAt(t, b.deps.env, target)); len(refs) != 0 {
		t.Errorf("a clients-only bundle imported accounts: %v", refs)
	}

	b.wantError(b.run("vault", "export", "-o", filepath.Join(privateTempDir(t), "x"), "--only", "gmail:nope"), ExitUsage, "unknown-account")
}

func TestAChosenPassphraseMustBeStrongAndTypedTwice(t *testing.T) {
	b := newBundleHarness(t)
	file := filepath.Join(privateTempDir(t), "vault.addb")

	b.atTerminal("hunter2hunter2hunter2", "hunter2hunter2hunter2")
	b.wantError(b.run("vault", "export", "-o", file, "--passphrase"), ExitUsage, "weak-passphrase")

	b.atTerminal(chosenPassphrase, chosenPassphrase+"x")
	b.wantError(b.run("vault", "export", "-o", file, "--passphrase"), ExitUsage, "passphrase-mismatch")
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Error("a refused export left a file")
	}

	b.atTerminal(chosenPassphrase, chosenPassphrase)
	b.mustRun("vault", "export", "-o", file, "--passphrase")
	if r := b.importAt(b.elsewhere(), file, chosenPassphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import with the chosen passphrase: exit %d, stderr %s", r.code, r.stderr)
	}
}

func TestExportNeverOverwritesAFileWithoutForce(t *testing.T) {
	b := newBundleHarness(t)
	file := filepath.Join(privateTempDir(t), "vault.addb")
	if err := os.WriteFile(file, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}

	b.wantError(b.run("vault", "export", "-o", file), ExitUsage, "file-exists")
	if data, _ := os.ReadFile(file); string(data) != "keep me" {
		t.Error("export overwrote a file without --force")
	}

	b.mustRun("vault", "export", "-o", file, "--force")
	if data, _ := os.ReadFile(file); string(data) == "keep me" {
		t.Error("--force did not write the bundle")
	}
}

func TestExportToStdoutSendsTheSummaryToTheTerminal(t *testing.T) {
	b := newBundleHarness(t)

	r := b.mustRun("vault", "export", "-o", "-")

	if !strings.HasPrefix(r.stdout, `{"format":"addition-vault-bundle"`) {
		t.Errorf("stdout does not start with the bundle header: %.80q", r.stdout)
	}
	passphrase := generatedPassphrase.FindString(b.tty.String())
	if passphrase == "" || !strings.Contains(b.tty.String(), `"accounts":2`) {
		t.Errorf("the terminal did not get the passphrase and the summary: %q", b.tty.String())
	}
	b.secrets = append(b.secrets, passphrase)

	file := filepath.Join(privateTempDir(t), "piped.addb")
	if err := os.WriteFile(file, []byte(r.stdout), 0o600); err != nil {
		t.Fatal(err)
	}
	if r := b.importAt(b.elsewhere(), file, passphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import of the piped bundle: exit %d, stderr %s", r.code, r.stderr)
	}
}
