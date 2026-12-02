package cli

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAnOAuthTokenThatCannotBeRefreshedTravelsAsTheCredential(t *testing.T) {
	th := newTokenHarness(t)
	pointGitHubAtFakes(t, th)
	if r := connectGitHubOAuth(th); r.code != ExitOK {
		t.Fatalf("connect: exit %d: %s", r.code, r.stderr)
	}
	ctx := context.Background()
	ops, _ := th.openVault().Ops(ctx)
	var conn vault.ConnectionFields
	for _, op := range ops {
		if op.Body.Kind == vault.OpConnection {
			_ = json.Unmarshal(op.Body.Fields, &conn)
		}
	}
	if conn.Credential == nil || conn.Credential.AccessToken != fakeAccessToken || conn.Credential.RefreshToken != "" {
		t.Fatalf("github's op credential = %+v; its access token cannot be refreshed, so it is what syncs", conn.Credential)
	}

	other := filepath.Join(privateTempDir(t), "addition")
	env := th.deps.env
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
	receiver := openVaultAt(t, th.deps.env, other)
	if err := receiver.MergeOps(ctx, ops, rotation); err != nil {
		t.Fatal(err)
	}
	acct, _ := receiver.GetAccount(ctx, "github", "me")
	if cred, err := receiver.GetCredential(ctx, acct.ID); err != nil || cred.AccessToken != fakeAccessToken {
		t.Errorf("the receiving vault cannot use github:me: %v", err)
	}
}

func TestAnImportReplaceOfAnAliasInConflictIsRefused(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	claimOn(t, b.harness, "gmail", "work", fakeAccessToken+"-other")
	before := accountRefs(t, b.openVault())

	b.wantError(b.importAt(b.home, file, passphrase, "--replace"), ExitUsage, "alias-conflict")

	s := b.openVault()
	if after := accountRefs(t, s); len(after) != len(before) {
		t.Errorf("accounts %v became %v", before, after)
	}
	if conflicts, _ := s.Conflicts(context.Background()); len(conflicts) != 1 {
		t.Errorf("conflicts = %+v, want the conflict still there for sync pick", conflicts)
	}
}

func TestListingsReportACredentialOfAReplacedClient(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("client", "add", "google", "--file", writeOtherClientFile(t))

	if got := statusOf(t, c, "gmail:work"); got != "needs-reauth" {
		t.Errorf("accounts show status = %q, want needs-reauth", got)
	}
	if rows := c.wantAccounts(1); rows[0].Status != "needs-reauth" {
		t.Errorf("accounts list status = %q, want needs-reauth", rows[0].Status)
	}
	if check := decodeDoctor(t, c.run("doctor")).check(t, "account:gmail:work"); check.Code != "client-changed" {
		t.Errorf("doctor account check = %+v, want client-changed", check)
	}
	if c.google.refreshCount() != 0 || c.transport.total() != 0 {
		t.Error("listing the account reached the network")
	}
}
