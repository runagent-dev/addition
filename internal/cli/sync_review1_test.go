package cli

import (
	"context"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// claimFromAnotherDevice merges a later gmail:work made on another device into h's vault, so the alias is in conflict.
func claimFromAnotherDevice(t *testing.T, h *harness) {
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
	acct, _ := remote.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "other@example"})
	_ = remote.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: fakeAccessToken + "-other"})
	ops, _ := remote.Ops(ctx)
	if err := h.openVault().MergeOps(ctx, ops, rotation); err != nil {
		t.Fatal(err)
	}
}

func assertVaultEqualsItsRebuild(t *testing.T, s *vault.Store) {
	t.Helper()
	ctx := context.Background()
	before, _ := s.Snapshot(ctx)
	conflicts, _ := s.Conflicts(ctx)
	if err := s.RebuildFromLog(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Snapshot(ctx)
	again, _ := s.Conflicts(ctx)
	if !reflect.DeepEqual(before, after) || !reflect.DeepEqual(conflicts, again) {
		t.Errorf("the vault differs from its rebuild:\n%+v %+v\n---\n%+v %+v", before, conflicts, after, again)
	}
}

func TestAnImportReplaceLeavesTheStateARebuildWouldGive(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	claimFromAnotherDevice(t, b.harness)
	b.clock.Advance(time.Minute)

	if r := b.importAt(b.home, file, passphrase, "--replace"); r.code != ExitOK {
		t.Fatalf("import --replace: exit %d: %s", r.code, r.stderr)
	}

	assertVaultEqualsItsRebuild(t, b.openVault())
}

func TestARevokeDoesNotMarkASiblingThatReconnectedMeanwhile(t *testing.T) {
	c, _ := googleSiblingsHarness(t)
	c.deps.afterSiblingSelection = func() {
		c.replaceCredential("google-drive", "work", c.oauthCredential(true))
	}

	out := decodeJSON[removedWithSiblings](t, c.mustRun("accounts", "remove", "gmail:work", "--revoke", "--and-siblings"))

	if len(out.AlsoInvalidated) != 0 {
		t.Errorf("also_invalidated = %v; the sibling's new connection was not revoked", out.AlsoInvalidated)
	}
	if got := statusOf(t, c, "google-drive:work"); got != "active" {
		t.Errorf("drive status = %q, want its new connection left active", got)
	}
	s := c.openVault()
	drive, _ := s.GetAccount(context.Background(), "google-drive", "work")
	ops, _ := s.Ops(context.Background())
	for _, op := range ops {
		if op.Body.Record == drive.RecordID && op.Body.Kind == vault.OpStatus {
			t.Error("a status op was written for the sibling")
		}
	}
}

func TestAClientsOnlyReplaceDropsOnlyTheOldClientsRefreshableCredentials(t *testing.T) {
	b := newBundleHarness(t)
	target := b.elsewhere()
	b.runAt(target, "init", "--key-file")
	ctx := context.Background()
	s := openVaultAt(t, b.deps.env, target)
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "other.apps.googleusercontent.com", ClientSecret: "GOCSPX-other"})
	const oldAccess, staticAccess = "ya29.cached-old-client-access", "ya29.static-no-refresh"
	b.secrets = append(b.secrets, "GOCSPX-other", oldAccess, staticAccess)
	gmail, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "home", Subject: "1"})
	_ = s.PutCredential(ctx, gmail.ID, vault.Credential{AccessToken: oldAccess, RefreshToken: "1//old-client-refresh", ExpiresAt: b.clock.Now().Add(time.Hour)})
	drive, _ := s.CreateAccount(ctx, vault.Account{Provider: "google-drive", Alias: "static", Subject: "2"})
	_ = s.PutCredential(ctx, drive.ID, vault.Credential{AccessToken: staticAccess})

	clients, passphrase, _ := b.export("--clients-only")
	r := b.importAt(target, clients, passphrase, "--replace")
	if r.code != ExitOK {
		t.Fatalf("clients-only --replace: exit %d: %s", r.code, r.stderr)
	}

	if cred, _ := s.GetCredential(ctx, gmail.ID); cred.RefreshToken != "" || cred.AccessToken != "" {
		t.Errorf("gmail:home credential = refresh %v access %v; both came from the replaced client", cred.RefreshToken != "", cred.AccessToken != "")
	}
	if a, _ := s.GetAccount(ctx, "gmail", "home"); a.Status != vault.AccountNeedsReauth {
		t.Errorf("gmail:home status = %s, want needs-reauth", a.Status)
	}
	if a, _ := s.GetAccount(ctx, "google-drive", "static"); a.Status != vault.AccountActive {
		t.Errorf("google-drive:static status = %s; a token that is never refreshed does not depend on the client", a.Status)
	}
	if cred, _ := s.GetCredential(ctx, drive.ID); cred.AccessToken != staticAccess {
		t.Error("google-drive:static lost its token")
	}
	ops, _ := s.Ops(ctx)
	for _, op := range ops {
		if strings.Contains(string(op.Body.Fields), oldAccess) {
			t.Error("an op carries the access token that was only this device's cache")
		}
	}
}

func TestUpgradingClassifiesRefreshTokensFromProviderData(t *testing.T) {
	b := newBundleHarness(t)
	db, err := sql.Open("sqlite", filepath.Join(b.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`
		DROP TABLE sync_ops; DROP TABLE sync_conflicts; DROP TABLE credential_history; DROP TABLE home_refresh_tokens;
		DROP INDEX accounts_by_record;
		ALTER TABLE accounts DROP COLUMN record_id; ALTER TABLE accounts DROP COLUMN connection_id;
		ALTER TABLE oauth_clients DROP COLUMN record_id;
		ALTER TABLE credentials DROP COLUMN issuer_client_id; ALTER TABLE credentials DROP COLUMN refresh_portable;
		DELETE FROM meta WHERE key LIKE 'device_%' OR key LIKE 'sync_%';
		UPDATE meta SET value = '5' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}

	b.mustRun("accounts", "list")

	s := b.openVault()
	ops, _ := s.Ops(context.Background())
	latest := map[string]vault.ConnectionFields{}
	for _, op := range ops {
		if op.Body.Kind == vault.OpConnection {
			var f vault.ConnectionFields
			_ = json.Unmarshal(op.Body.Fields, &f)
			latest[f.Provider] = f
		}
	}
	if c := latest["gmail"].Credential; c == nil || c.RefreshToken != fakeRefreshToken {
		t.Errorf("gmail's latest op credential = %+v, want its (non-rotating) refresh token", c)
	}
	if c := latest["slack"].Credential; c == nil || c.RefreshToken != "" || c.RefreshHome == "" {
		t.Errorf("slack's latest op credential = %+v, want its refresh token kept home", c)
	}
	b.mustRun("accounts", "list")
	if again, _ := s.Ops(context.Background()); len(again) != len(ops) {
		t.Error("the classification ran again")
	}
}

func TestAConnectWhoseSubjectRepeatsASecretStoresNothing(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.google.configure(func(g *fakeGoogle) { g.subject = "sub-" + fakeAccessToken })

	h.wantError(h.run("connect", "gmail", "--as", "work"), ExitUpstreamServer, "credential-echo")

	if accounts, _ := h.openVault().ListAccounts(context.Background(), ""); len(accounts) != 0 {
		t.Errorf("%d accounts stored", len(accounts))
	}
}

func TestALiveCheckOfEveryAccountSkipsAnAliasInConflict(t *testing.T) {
	c := newCallHarness(t)
	claimFromAnotherDevice(t, c.harness)
	c.transport.reset()

	rows := decodeJSON[[]struct {
		Provider   string `json:"provider"`
		Alias      string `json:"alias"`
		Live       *bool  `json:"live"`
		LiveReason string `json:"live_reason"`
	}](t, c.mustRun("accounts", "check", "--live"))

	if len(rows) != 1 || rows[0].Live == nil || *rows[0].Live || rows[0].LiveReason != "alias-conflict" {
		t.Errorf("rows = %+v, want gmail:work reported as alias-conflict", rows)
	}
	if c.transport.total() != 0 {
		t.Errorf("%d requests went out for an alias in conflict", c.transport.total())
	}
}
