package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func (h *harness) openVault() *vault.Store {
	h.t.Helper()
	s, err := vault.Open(context.Background(), h.deps.env)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { _ = s.Close() })
	return s
}

func (h *harness) storedCredential(provider, alias string) (vault.Account, vault.Credential) {
	h.t.Helper()
	s := h.openVault()
	acct, err := s.GetAccount(context.Background(), provider, alias)
	if err != nil {
		h.t.Fatal(err)
	}
	cred, err := s.GetCredential(context.Background(), acct.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	return acct, cred
}

// rotation is the rotation policy of the shipped providers these tests merge.
func rotation(provider string) bool {
	switch provider {
	case "gmail", "google-drive", "google-calendar", "github":
		return false
	}
	return true
}

func writeOtherClientFile(t *testing.T) string {
	t.Helper()
	data, _ := json.Marshal(map[string]any{"installed": map[string]any{"client_id": "9999-other.apps.googleusercontent.com", "client_secret": fakeClientSecret + "-other"}})
	path := filepath.Join(t.TempDir(), "other_client.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestConnectStampsTheCredentialAndRecordsItsHistory(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")

	acct, cred := h.storedCredential("gmail", "work")
	if cred.IssuerClientID != fakeClientID {
		t.Errorf("stamp = %q, want the client that issued the grant", cred.IssuerClientID)
	}
	if !cred.RefreshPortable {
		t.Error("a Google refresh token does not rotate, so it may sync; it was kept home")
	}
	history, err := h.openVault().CredentialHistory(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 1 || history[0].ConnectionID != acct.ConnectionID || history[0].IssuerClientID != fakeClientID || history[0].Identity != workIdentity {
		t.Errorf("history = %+v", history)
	}
}

func TestAReconnectWithoutANewRefreshTokenKeepsTheOldStamp(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")
	acct, _ := h.storedCredential("gmail", "work")
	s := h.openVault()
	cred, _ := s.GetCredential(context.Background(), acct.ID)
	cred.IssuerClientID = "older-client.apps.googleusercontent.com"
	if err := s.RefreshCredential(context.Background(), acct.ID, cred); err != nil {
		t.Fatal(err)
	}
	h.google.configure(func(g *fakeGoogle) { g.noRefreshToken = true })

	h.connect("work", "gmail")

	_, got := h.storedCredential("gmail", "work")
	if got.RefreshToken != fakeRefreshToken || got.IssuerClientID != "older-client.apps.googleusercontent.com" {
		t.Errorf("credential stamp = %q (refresh kept: %v); the stamp belongs to the refresh token it kept", got.IssuerClientID, got.RefreshToken == fakeRefreshToken)
	}
}

func TestACallAfterTheClientWasReplacedNeedsAReconnectWithoutARefresh(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("client", "add", "google", "--file", writeOtherClientFile(t))
	c.expireToken()

	r := c.call("-a", "work", "GET", "/x")

	env := c.wantError(r, ExitNeedsConnect, "client-changed")
	if !strings.Contains(env.Error.Message, "addition connect gmail --as work") {
		t.Errorf("message = %q, want the reconnect command", env.Error.Message)
	}
	if c.google.refreshCount() != 0 {
		t.Errorf("%d refresh grants; the credential must not be refreshed with a client that did not issue it", c.google.refreshCount())
	}
	if len(c.api.requests()) != 0 {
		t.Error("the call was sent")
	}
}

func TestImportAppendsOpsLikeAnyLocalWrite(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	if r := b.importAt(target, file, passphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import: exit %d: %s", r.code, r.stderr)
	}

	s := openVaultAt(t, b.deps.env, target)
	ops, err := s.Ops(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	kinds := map[vault.OpKind]int{}
	for _, op := range ops {
		kinds[op.Body.Kind]++
	}
	if kinds[vault.OpClient] != 1 || kinds[vault.OpConnection] != 2 || kinds[vault.OpDefault] != 1 {
		t.Errorf("ops after import = %v, want the client, both accounts and the default", kinds)
	}
	before := accountRefs(t, s)
	if err := s.RebuildFromLog(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after := accountRefs(t, s); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("rebuilding the imported vault from its log gave %v, want %v", after, before)
	}
	if def, _ := s.DefaultAccount(context.Background(), "gmail"); def != "work" {
		t.Errorf("default after rebuild = %q", def)
	}
}

func TestAnAliasInConflictIsRefusedOnUse(t *testing.T) {
	c := newCallHarness(t)
	other := filepath.Join(privateTempDir(t), "addition")
	env := c.deps.env
	lookup := env.LookupEnv
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return other, true
		}
		return lookup(key)
	}
	if _, err := vault.Init(context.Background(), env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	c.clock.Advance(time.Minute) // the other device's creation comes later in log order
	remote := openVaultAt(t, c.deps.env, other)
	acct, _ := remote.CreateAccount(context.Background(), vault.Account{Provider: "gmail", Alias: "work", Identity: "other@example"})
	_ = remote.PutCredential(context.Background(), acct.ID, vault.Credential{AccessToken: fakeAccessToken + "-other"})
	ops, _ := remote.Ops(context.Background())
	if err := c.openVault().MergeOps(context.Background(), ops, rotation); err != nil {
		t.Fatal(err)
	}

	c.wantError(c.call("-a", "work", "GET", "/x"), ExitUsage, "alias-conflict")
	c.wantError(c.run("accounts", "show", "gmail:work"), ExitUsage, "alias-conflict")
	if len(c.api.requests()) != 0 {
		t.Error("a call went out on an alias in conflict")
	}
}

// downgradeToSchemaFive undoes schema 6 on a vault, as a binary from before sync left it.
const downgradeToSchemaFive = `
	DROP TABLE IF EXISTS sync_ops; DROP TABLE IF EXISTS sync_conflicts; DROP TABLE IF EXISTS credential_history;
	DROP TABLE IF EXISTS home_refresh_tokens; DROP TABLE IF EXISTS sync_groups; DROP TABLE IF EXISTS sync_record_groups;
	DROP TABLE IF EXISTS sync_connection_owners; DROP TABLE IF EXISTS upgrade_parked;
	DROP INDEX IF EXISTS accounts_by_record;
	ALTER TABLE accounts DROP COLUMN record_id; ALTER TABLE accounts DROP COLUMN connection_id;
	ALTER TABLE oauth_clients DROP COLUMN record_id;
	ALTER TABLE credentials DROP COLUMN issuer_client_id; ALTER TABLE credentials DROP COLUMN refresh_portable;
	DELETE FROM meta WHERE key LIKE 'device_%' OR key LIKE 'sync_%';
	UPDATE meta SET value = '5' WHERE key = 'schema_version'`
