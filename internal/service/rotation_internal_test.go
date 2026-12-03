package service

import (
	"context"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

// Every credential type gets its §5.4 step, with the provider's own page from the catalog's rotation data.
func TestEachCredentialTypeGetsItsRotationStepAndPage(t *testing.T) {
	c, st := exposureFixture(t)
	ctx := context.Background()
	seed := func(provider, alias string, cred vault.Credential) {
		acct, err := st.CreateAccount(ctx, vault.Account{Provider: provider, Alias: alias, Identity: alias + "@example", Subject: alias})
		if err != nil {
			t.Fatal(err)
		}
		if err := st.PutCredential(ctx, acct.ID, cred); err != nil {
			t.Fatal(err)
		}
	}
	seed("gmail", "work", vault.Credential{AccessToken: "ya29.a", RefreshToken: "1//r"})
	seed("slack", "team", vault.Credential{AccessToken: "xoxp-a"})
	seed("github", "oauth", vault.Credential{AccessToken: "gho_a"})
	seed("clickup", "main", vault.Credential{Kind: vault.KindAPIKey, AccessToken: "pk_1"})
	seed("clickup", "old", vault.Credential{Kind: vault.KindAPIKey, AccessToken: "pk_2"})
	if err := st.RemoveAccount(ctx, "clickup", "old"); err != nil {
		t.Fatal(err)
	}
	steps, err := exposureList(ctx, c, st, map[string]bool{"gone-device": true})
	if err != nil {
		t.Fatal(err)
	}
	type want struct{ action, url string }
	wants := map[string]want{
		"gmail:work":    {ActionRevokeGrant, ""},
		"slack:team":    {ActionRevoke, ""},
		"github:oauth":  {ActionRevokeOnPage, "https://github.com/settings/applications"},
		"clickup:main":  {ActionRotateToken, "https://app.clickup.com/settings/apps"},
		"clickup:old":   {ActionDeleteTokens, "https://app.clickup.com/settings/apps"},
		"github:gone":   {ActionRevokeAppAccess, "https://github.com/settings/applications"},
		"client:google": {ActionRotateClientSecret, "https://console.developers.google.com/auth/clients"},
	}
	seen := map[string]bool{}
	for _, s := range steps {
		key := s.Account
		if s.Client != "" {
			key = "client:" + s.Client
		}
		w, ok := wants[key]
		if !ok {
			continue
		}
		seen[key] = true
		if s.Action != w.action || s.URL != w.url {
			t.Errorf("%s: action %q url %q, want %q %q (step %q)", key, s.Action, s.URL, w.action, w.url, s.Step)
		}
		if s.URL != "" && !strings.Contains(s.Step, s.URL) {
			t.Errorf("%s: the step does not name its page: %q", key, s.Step)
		}
	}
	for key := range wants {
		if !seen[key] {
			t.Errorf("%s is not on the list", key)
		}
	}
}
