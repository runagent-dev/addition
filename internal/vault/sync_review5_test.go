package vault_test

import (
	"context"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAnUpgradedClientTooLargeOnceEncodedIsParked(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	if err := s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id", ClientSecret: clientSecret}); err != nil {
		t.Fatal(err)
	}
	_ = s.Close()
	db := rawDB(t, f.home)
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}
	// Schema 5 had no limit: a client id within the field limit that grows past the op limit once JSON escapes it.
	if _, err := db.Exec(`UPDATE oauth_clients SET client_id = ?`, strings.Repeat("<", 15000)); err != nil {
		t.Fatal(err)
	}

	s, err := vault.Open(ctx, f.env())
	if err != nil {
		t.Fatalf("the vault did not open after the upgrade: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if notes, _ := s.UpgradeNotes(ctx); len(notes) != 1 || !strings.Contains(notes[0], "google") {
		t.Errorf("notes = %v, want the google client explained", notes)
	}
	assertIncrementalEqualsRebuild(t, s)
}

func TestAForeignConnectionWhoseNamesEchoItsTokenIsRefused(t *testing.T) {
	ctx := context.Background()
	const token = "ghp_echoed-token-value"
	for name, edit := range map[string]func(*vault.ConnectionFields){
		"identity": func(f *vault.ConnectionFields) { f.Identity = "me " + token },
		"subject":  func(f *vault.ConnectionFields) { f.Subject = token },
		"scope":    func(f *vault.ConnectionFields) { f.Scopes = []string{"repo", "x" + token} },
	} {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			f := vault.ConnectionFields{Provider: "github", Alias: "me", ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive,
				Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: token}}
			edit(&f)
			if err := s.MergeOps(ctx, []vault.Op{mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, f)}, rotation); err == nil {
				t.Error("a connection whose names repeat its token was accepted")
			}
		})
	}
}

func TestAnUpgradeNeverCopiesMetadataThatEchoesACredential(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	const token = "ya29.legacy-echoed-access"
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: token})
	_ = s.Close()
	db := rawDB(t, f.home)
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE accounts SET identity = ?, subject = ? WHERE id = ?`, "me "+token, token, acct.ID); err != nil {
		t.Fatal(err)
	}

	s, err := vault.Open(ctx, f.env())
	if err != nil {
		t.Fatalf("the vault did not open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if strings.Contains(opsText(t, opsOf(t, s)), "me "+token) {
		t.Error("an op copied legacy metadata that repeats a token")
	}
	if a, _ := s.GetAccount(ctx, "gmail", "work"); strings.Contains(a.Identity+a.Subject, token) {
		t.Errorf("account = %+v still repeats its token", a)
	}
	if notes, _ := s.UpgradeNotes(ctx); len(notes) != 1 || !strings.Contains(notes[0], "gmail:work") {
		t.Errorf("notes = %v", notes)
	}
}
