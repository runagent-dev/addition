package cli

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestConnectRefusesAnAliasInConflictBeforeAuthorizing(t *testing.T) {
	c := newCallHarness(t)
	claimFromAnotherDevice(t, c.harness)
	c.google.mu.Lock()
	authorizes, exchanges := len(c.google.authorizes), len(c.google.exchanges)
	c.google.mu.Unlock()

	c.wantError(c.run("connect", "gmail", "--as", "work"), ExitUsage, "alias-conflict")
	c.wantError(c.run("connect", "gmail", "--as", "work", "--no-browser"), ExitUsage, "alias-conflict")

	c.google.mu.Lock()
	defer c.google.mu.Unlock()
	if len(c.google.authorizes) != authorizes || len(c.google.exchanges) != exchanges {
		t.Error("an authorization was started for an alias in conflict")
	}
}

func TestAClientsOnlyReplaceWithTheSameClientIDKeepsRefreshTokens(t *testing.T) {
	b := newBundleHarness(t)
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: fakeClientID, ClientSecret: "GOCSPX-rotated-old"})
	b.secrets = append(b.secrets, "GOCSPX-rotated-old")
	gmail, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "home", Subject: "1"})
	_ = s.PutCredential(ctx, gmail.ID, vault.Credential{AccessToken: "ya29.home", RefreshToken: fakeRefreshToken, IssuerClientID: fakeClientID})

	clients, passphrase, _ := b.export("--clients-only")
	r := b.importAt(target, clients, passphrase, "--replace")
	if r.code != ExitOK {
		t.Fatalf("clients-only --replace: exit %d: %s", r.code, r.stderr)
	}

	if cred, _ := s.GetCredential(ctx, gmail.ID); cred.RefreshToken != fakeRefreshToken {
		t.Error("a new secret for the same client id dropped a refresh token that client issued")
	}
	if a, _ := s.GetAccount(ctx, "gmail", "home"); a.Status != vault.AccountActive {
		t.Errorf("gmail:home status = %s, want active", a.Status)
	}
	if c, _ := s.GetOAuthClient(ctx, "google"); c.ClientSecret != fakeClientSecret {
		t.Error("the client secret was not replaced")
	}
}

func TestARevokeNeverReachesAReplacementConnection(t *testing.T) {
	c := newCallHarness(t)
	const replacement = fakeRefreshToken + "-replacement"
	c.secrets = append(c.secrets, replacement)
	c.deps.afterRemoveSelection = func() {
		cred := c.oauthCredential(true)
		cred.RefreshToken = replacement
		c.replaceCredential("gmail", "work", cred)
	}

	c.wantError(c.run("accounts", "remove", "gmail:work", "--revoke"), ExitUsage, "account-changed")

	c.google.mu.Lock()
	defer c.google.mu.Unlock()
	if slices.Contains(c.google.revoked, replacement) {
		t.Error("the replacement connection's token was revoked")
	}
}

func TestDoctorFirstAfterAnUpgradeClassifiesRefreshTokens(t *testing.T) {
	b := newBundleHarness(t)
	db, err := sql.Open("sqlite", filepath.Join(b.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}

	b.run("doctor")

	s := b.openVault()
	if pending, _ := s.RefreshClassificationPending(context.Background()); pending {
		t.Error("doctor left the upgrade's refresh tokens unclassified")
	}
	acct, _ := s.GetAccount(context.Background(), "gmail", "work")
	if cred, _ := s.GetCredential(context.Background(), acct.ID); !cred.RefreshPortable {
		t.Error("gmail's refresh token stayed home after doctor ran first")
	}
}
