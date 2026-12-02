package vault_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAResolvedClientConflictStaysResolvedAfterTheWinnerMovesOn(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
	fa.now = testNow.Add(2 * time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
	fa.now = testNow.Add(3 * time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-c", ClientSecret: "secret-c"})

	_ = a.MergeOps(ctx, opsOf(t, b), rotation)
	_ = b.MergeOps(ctx, opsOf(t, a), rotation)

	for name, s := range map[string]*vault.Store{"a": a, "b": b} {
		if conflicts, _ := s.Conflicts(ctx); len(conflicts) != 0 {
			t.Errorf("device %s conflicts = %+v; a conflict resolved once must not come back", name, conflicts)
		}
	}
}

func TestReplacingAHomeRefreshTokenAppendsAnOpWithoutIt(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-a", RefreshToken: homeRefresh})
	before := len(opsOf(t, s))
	cred, _ := s.GetCredential(ctx, acct.ID)
	cred.RefreshToken, cred.AccessToken = homeRefresh+"-rotated", "xoxp-b"

	if err := s.RefreshCredential(ctx, acct.ID, cred); err != nil {
		t.Fatal(err)
	}

	ops := opsOf(t, s)
	if len(ops) != before+1 || ops[len(ops)-1].Body.Kind != vault.OpConnection {
		t.Fatalf("a rotation of the home refresh token appended %d ops, want one connection op", len(ops)-before)
	}
	if strings.Contains(opsText(t, ops), homeRefresh) {
		t.Error("an op holds the home refresh token")
	}
}

func TestAllSecretsIncludesTokensTheVaultStillHoldsAnywhere(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{Kind: vault.KindAPIKey, AccessToken: "ghp_retired"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{Kind: vault.KindAPIKey, AccessToken: "ghp_current"})
	loser := mkOp(t, tid("remote"), 1, testNow.Add(time.Minute).UnixMilli(), tid("rec-l"), vault.OpConnection, vault.ConnectionFields{
		Provider: "github", Alias: "me", ConnectionID: tid("conn-l"), Scopes: []string{}, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: "ghp_conflicted"}})
	if err := s.MergeOps(ctx, []vault.Op{loser}, rotation); err != nil {
		t.Fatal(err)
	}

	held, err := s.AllSecrets(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range []string{"ghp_retired", "ghp_current", "ghp_conflicted"} {
		if !slices.Contains(held, token) {
			t.Errorf("AllSecrets lacks %s", token)
		}
	}
}

func TestClassificationKeepsHomeARefreshTokenTooLargeToSync(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	huge := "1//" + strings.Repeat("r", 17<<10)
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: huge})

	if err := s.ClassifyRefreshTokens(ctx, func(string) bool { return true }, nil); err != nil {
		t.Fatalf("classification failed: %v", err)
	}
	if cred, _ := s.GetCredential(ctx, acct.ID); cred.RefreshPortable || cred.RefreshToken != huge {
		t.Error("a refresh token too large for an op was made portable, or lost")
	}
	if notes, _ := s.UpgradeNotes(ctx); len(notes) != 1 || !strings.Contains(notes[0], "gmail:work") {
		t.Errorf("notes = %v, want gmail:work explained", notes)
	}
}
