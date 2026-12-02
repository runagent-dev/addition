package cli

import (
	"context"
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// claimOn merges a later provider:alias made on another device into h's vault, holding token, so the alias is in conflict.
func claimOn(t *testing.T, h *harness, provider, alias, token string) {
	t.Helper()
	ctx := context.Background()
	other := filepath.Join(privateTempDir(t), "addition")
	env := h.deps.env
	lookup := env.LookupEnv
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return other, true
		}
		return lookup(key)
	}
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	h.clock.Advance(time.Minute)
	remote := openVaultAt(t, h.deps.env, other)
	acct, _ := remote.CreateAccount(ctx, vault.Account{Provider: provider, Alias: alias, Identity: "other@example"})
	_ = remote.PutCredential(ctx, acct.ID, vault.Credential{Kind: vault.KindAPIKey, AccessToken: token})
	ops, _ := remote.Ops(ctx)
	if err := h.openVault().MergeOps(ctx, ops, rotation); err != nil {
		t.Fatal(err)
	}
}

func TestATokenConnectRefusesAnAliasInConflictBeforeVerifying(t *testing.T) {
	th := newTokenHarness(t)
	th.mustConnectToken("work", pastedToken)
	claimOn(t, th.harness, tokenApp, "work", secondToken)

	th.wantError(th.connectToken("work", pastedToken), ExitUsage, "alias-conflict")

	if th.transport.total() != 0 {
		t.Errorf("%d requests were sent to verify a token for an alias in conflict", th.transport.total())
	}
}

func TestAReconnectWithNoRefreshTokenAnywhereIsStampedWithTheCurrentClient(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	acct := h.seedAccount("gmail", "work", workSubject, vault.Credential{AccessToken: fakeAccessToken + "-old", IssuerClientID: "older-client.apps.googleusercontent.com"})
	_ = acct
	h.google.configure(func(g *fakeGoogle) { g.noRefreshToken = true })

	h.connect("work", "gmail")

	if _, cred := h.storedCredential("gmail", "work"); cred.IssuerClientID != fakeClientID || cred.RefreshToken != "" {
		t.Errorf("stamp = %q; with no refresh token old or new, the client that issued the access token is the issuer", cred.IssuerClientID)
	}
}

func TestImportFirstAfterAnUpgradeClassifiesRefreshTokens(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	db, err := sql.Open("sqlite", filepath.Join(b.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}

	if r := b.importAt(b.home, file, passphrase, "--skip-existing"); r.code != ExitOK {
		t.Fatalf("import: exit %d: %s", r.code, r.stderr)
	}

	s := b.openVault()
	if pending, _ := s.RefreshClassificationPending(context.Background()); pending {
		t.Error("import left the upgrade's refresh tokens unclassified")
	}
}

func TestAnUpgradedRefreshTokenTooLargeToSyncNeverBlocksACommand(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	huge := fakeRefreshToken + strings.Repeat("r", 17<<10)
	h.secrets = append(h.secrets, huge)
	h.seedAccount("gmail", "work", workSubject, vault.Credential{AccessToken: fakeAccessToken + "-seeded", RefreshToken: huge})
	db, err := sql.Open("sqlite", filepath.Join(h.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}

	h.mustRun("accounts", "list")
	if r := h.run("doctor"); r.code != ExitOK && r.code != ExitNeedsConnect {
		t.Fatalf("doctor: exit %d: %s", r.code, r.stderr)
	} // exit 3 is doctor's own "needs action" verdict: the vault-upgrade note
	if rep := decodeDoctor(t, h.run("doctor")); !strings.Contains(rep.check(t, "vault-upgrade").Summary, "gmail:work") {
		t.Error("doctor does not explain why gmail:work's refresh token stays home")
	}

	s := h.openVault()
	acct, _ := s.GetAccount(context.Background(), "gmail", "work")
	if cred, _ := s.GetCredential(context.Background(), acct.ID); cred.RefreshPortable || cred.RefreshToken != huge {
		t.Error("the oversized refresh token was made portable or lost")
	}
}

func TestTheCallLogScrubsATokenTheVaultOnlyHoldsInItsLog(t *testing.T) {
	c := newCallHarness(t)
	const retired = "ya29.retired-only-in-a-conflict"
	claimOn(t, c.harness, "gmail", "work", retired)
	// the conflicted alias would be refused, so call another alias that holds the same API
	c.connect("home", "gmail")
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		jsonBody(`{"echo":"`+retired+`"}`)(n, w, r)
	})
	c.call("-a", "home", "GET", "/gmail/v1/users/me/profile")

	export := filepath.Join(privateTempDir(t), "log.jsonl")
	c.atTerminal()
	c.mustRun("log", "export", "-o", export)
	data, err := os.ReadFile(export)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), retired) {
		t.Error("the call log kept a token the vault still holds in its op log")
	}
}
