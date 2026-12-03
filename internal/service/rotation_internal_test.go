package service

import (
	"context"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/syncengine"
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
	steps, err := exposureList(ctx, c, st, map[string]bool{"gone-device": true}, nil)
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

// An exposure names one connection: a stored connection of the same record neither stands in for it nor hides it,
// and two exposed connections of one record are two items.
func TestExposuresAreMatchedByConnectionNotRecord(t *testing.T) {
	c, st := exposureFixture(t)
	ctx := context.Background()
	acct, _ := st.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team", Identity: "t@example", Subject: "U1"})
	if err := st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-first"}); err != nil {
		t.Fatal(err)
	}
	first, _ := st.GetAccount(ctx, "slack", "team")
	if err := st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-second"}); err != nil {
		t.Fatal(err)
	}
	second, _ := st.GetAccount(ctx, "slack", "team")
	if first.ConnectionID == second.ConnectionID {
		t.Fatal("a reconnect kept the connection id")
	}
	old := syncengine.Exposure{Record: first.RecordID, Kind: "connection", Connection: first.ConnectionID, Provider: "slack", Alias: "team", Credential: "oauth2"}
	steps, err := exposedSteps(ctx, c, st, []syncengine.Exposure{old})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].Stored || steps[0].Action != ActionRevokeAppAccess {
		t.Errorf("the old connection's exposure gave %+v, want its own no-longer-stored step only", steps)
	}
	both := []syncengine.Exposure{old, {Record: second.RecordID, Kind: "connection", Connection: second.ConnectionID, Provider: "slack", Alias: "team", Credential: "oauth2"}}
	steps, err = exposedSteps(ctx, c, st, both)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, s := range steps {
		ids[newRotationEntry(s).ID] = true
	}
	if len(steps) != 2 || len(ids) != 2 {
		t.Errorf("two exposed connections of one record gave %d steps, %d items", len(steps), len(ids))
	}
}

func TestItemIDsAreFullHashesOfTheirKeys(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 20000; i++ {
		id := newRotationEntry(ExposureStep{target: rotationTarget{Key: accountKey("record", strings.Repeat("c", i%7)+string(rune('a'+i%26))+strings.Repeat("x", i/26))}}).ID
		if len(id) != 64 {
			t.Fatalf("id %q is not a full SHA-256", id)
		}
		if seen[id] {
			t.Fatalf("two keys share the id %s", id)
		}
		seen[id] = true
	}
}

// A page step's reconnect names the method when the account's is not the app's default.
func TestPageStepsNameTheReconnectMethod(t *testing.T) {
	c, st := exposureFixture(t)
	ctx := context.Background()
	acct, _ := st.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "oauth", Identity: "o@example", Subject: "9"})
	_ = st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "gho_a"})
	steps, err := exposureList(ctx, c, st, map[string]bool{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Account == "github:oauth" && !strings.Contains(s.Step, "addition connect github --as oauth --method oauth2") {
			t.Errorf("github:oauth step = %q, want the OAuth method named", s.Step)
		}
	}
}

// A planned revocation is guided to `sync rotate`, which revokes by connection, never to an alias-only command.
func TestRevocationStepsPointToTheWalkThrough(t *testing.T) {
	c, st := exposureFixture(t)
	ctx := context.Background()
	for _, a := range []struct{ provider, alias string }{{"gmail", "work"}, {"slack", "team"}} {
		acct, _ := st.CreateAccount(ctx, vault.Account{Provider: a.provider, Alias: a.alias, Identity: "x@example", Subject: a.alias})
		_ = st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "t-" + a.alias, RefreshToken: "r-" + a.alias})
	}
	steps, err := exposureList(ctx, c, st, map[string]bool{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range steps {
		if s.Action != ActionRevoke && s.Action != ActionRevokeGrant {
			continue
		}
		if strings.Contains(s.Step, "accounts remove") || !strings.Contains(s.Step, "addition sync rotate") {
			t.Errorf("%s: %q", s.Account, s.Step)
		}
	}
}

// An opaque exposure gets the generic step under a fixed name, never anything its op said.
func TestAnOpaqueExposureGetsTheGenericStep(t *testing.T) {
	c, st := exposureFixture(t)
	steps, err := exposedSteps(context.Background(), c, st, []syncengine.Exposure{{Record: "00000000-0000-4000-8000-0000000000d1:3", Kind: syncengine.ExposureOpaque}})
	if err != nil {
		t.Fatal(err)
	}
	if len(steps) != 1 || steps[0].Account != "unreadable-op" || steps[0].Action != ActionRevokeAppAccess || steps[0].URL != "" {
		t.Errorf("steps = %+v", steps)
	}
}
