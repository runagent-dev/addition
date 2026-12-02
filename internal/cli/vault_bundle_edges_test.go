package cli

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestImportTreatsANewSecretForTheSameClientIDAsAnotherClient(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	if err := s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: fakeClientID, ClientSecret: "GOCSPX-rotated"}); err != nil {
		t.Fatal(err)
	}
	b.secrets = append(b.secrets, "GOCSPX-rotated")

	b.wantError(b.importAt(target, file, passphrase), ExitUsage, "import-conflict")
	if r := b.importAt(target, file, passphrase, "--skip-existing"); r.code != ExitOK {
		t.Fatalf("--skip-existing: exit %d, stderr %s", r.code, r.stderr)
	}
	if c, _ := s.GetOAuthClient(ctx, "google"); c.ClientSecret != "GOCSPX-rotated" {
		t.Error("--skip-existing replaced the client secret")
	}
}

// A full export whose accounts were all skipped carries no accounts but is not a --clients-only bundle.
func TestReplaceFromAFullBundleWithNoAccountsStillProtectsTheTargetsAccounts(t *testing.T) {
	b := newBundleHarness(t)
	b.mustRun("accounts", "remove", "gmail:work")
	b.mustRun("accounts", "remove", "clickup:main")
	file, passphrase, r := b.export()
	if s := decodeSummary(t, r.stdout); s["accounts"] != 0.0 || s["clients"] != 1.0 {
		t.Fatalf("summary = %v, want the client and no accounts", s)
	}
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	if err := s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "other.apps.googleusercontent.com", ClientSecret: "GOCSPX-other"}); err != nil {
		t.Fatal(err)
	}
	b.secrets = append(b.secrets, "GOCSPX-other")
	if _, err := s.CreateAccount(ctx, vault.Account{Provider: "google-calendar", Alias: "home", Subject: "3003"}); err != nil {
		t.Fatal(err)
	}

	b.wantError(b.importAt(target, file, passphrase, "--replace"), ExitUsage, "import-conflict")
	if a, _ := s.GetAccount(ctx, "google-calendar", "home"); a.Status == vault.AccountNeedsReauth {
		t.Error("a refused import marked the target's account needs-reauth")
	}
}

func TestExportNeverRepeatsATokenGivenToOnly(t *testing.T) {
	b := newBundleHarness(t)

	const pasted = "pk_77_PASTEDWHEREANALIASGOES"
	r := b.run("vault", "export", "-o", filepath.Join(privateTempDir(t), "x"), "--only", "clickup:"+pasted)

	b.wantError(r, ExitUsage, "unknown-account")
	if strings.Contains(r.stderr, pasted) {
		t.Errorf("stderr repeats the token: %s", r.stderr)
	}
}

func TestExportTakesAnAccountNamedTwiceOnce(t *testing.T) {
	b := newBundleHarness(t)

	file, passphrase, r := b.export("--only", "gmail:work,gmail:work")

	if s := decodeSummary(t, r.stdout); s["accounts"] != 1.0 {
		t.Errorf("summary = %v, want one account", s)
	}
	if r := b.importAt(b.elsewhere(), file, passphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import: exit %d, stderr %s", r.code, r.stderr)
	}
}

type brokenTerminal struct{}

func (brokenTerminal) Write([]byte) (int, error) { return 0, errors.New("terminal gone") }

func TestExportLeavesNoBundleWhenThePassphraseCannotBeShown(t *testing.T) {
	b := newBundleHarness(t)
	b.deps.tty = brokenTerminal{}
	file := filepath.Join(privateTempDir(t), "vault.addb")

	r := b.run("vault", "export", "-o", file)

	if r.code == ExitOK {
		t.Fatal("export succeeded without showing its passphrase")
	}
	if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
		t.Error("a bundle nobody can open was left behind")
	}
}

func TestConnectRefusesAGrantWhenTheClientChangedMidway(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.google.onToken = func() {
		s, err := vault.Open(context.Background(), h.deps.env)
		if err != nil {
			t.Error(err)
			return
		}
		defer s.Close()
		if err := s.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "google", ClientID: "new.apps.googleusercontent.com", ClientSecret: "GOCSPX-new"}); err != nil {
			t.Error(err)
		}
	}

	h.wantError(h.run("connect", "gmail", "--as", "work"), ExitNeedsConnect, "client-changed")
	if refs := accountRefsOf(t, h); slices.Contains(refs, "gmail:work") {
		t.Error("a grant from the old client was stored")
	}
}

func accountRefsOf(t *testing.T, h *harness) []string {
	t.Helper()
	s, err := vault.Open(context.Background(), h.deps.env)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	return accountRefs(t, s)
}
