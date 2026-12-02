package cli

import (
	"context"
	"database/sql"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestARemoveIsRefusedWhenTheAccountWasReconnectedMeanwhile(t *testing.T) {
	c := newCallHarness(t)
	before, _ := c.storedCredential("gmail", "work")
	c.deps.beforeRemoveCommit = func() { c.replaceCredential("gmail", "work", c.oauthCredential(true)) }

	c.wantError(c.run("accounts", "remove", "gmail:work", "--revoke"), ExitUsage, "account-changed")

	after, _ := c.storedCredential("gmail", "work")
	if after.RecordID != before.RecordID || after.ConnectionID == before.ConnectionID {
		t.Errorf("gmail:work = %+v; the reconnected account must stay as it is", after)
	}
}

// Google can revoke across the clients of one Cloud project, so a sibling with another or no stamp is still
// treated as affected, and flagged as unverified.
func TestSiblingsOfAnotherOrUnknownClientAreInvalidatedAndFlagged(t *testing.T) {
	c, _ := googleSiblingsHarness(t)
	c.attachApp("google-calendar", "work", workSubject)
	c.stampedBy("google-drive", "work", "another-client.apps.googleusercontent.com")
	c.stampedBy("google-calendar", "work", "")

	out := decodeJSON[struct {
		AlsoInvalidated []string `json:"also_invalidated"`
		Unverified      []string `json:"unverified_issuer"`
	}](t, c.mustRun("accounts", "remove", "gmail:work", "--revoke", "--and-siblings"))

	both := []string{"google-calendar:work", "google-drive:work"}
	if !slices.Equal(out.AlsoInvalidated, both) || !slices.Equal(out.Unverified, both) {
		t.Errorf("also_invalidated = %v, unverified_issuer = %v; want both siblings, both flagged", out.AlsoInvalidated, out.Unverified)
	}
	if got := statusOf(t, c, "google-drive:work"); got != "needs-reauth" {
		t.Errorf("drive status = %q, want needs-reauth", got)
	}
}

func TestDoctorShowsWhatTheUpgradeHadToDrop(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")
	db, err := sql.Open("sqlite", filepath.Join(h.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, stmt := range []string{downgradeToSchemaFive,
		`UPDATE accounts SET subject = '` + strings.Repeat("s", 5000) + `'`} {
		if _, err := db.Exec(stmt); err != nil {
			t.Fatal(err)
		}
	}

	rep := decodeDoctor(t, h.run("doctor"))

	check := rep.check(t, "vault-upgrade")
	if check.Status != "warn" || !strings.Contains(check.Summary, "gmail:work") {
		t.Errorf("vault-upgrade check = %+v, want gmail:work explained", check)
	}
}

func TestExportAndImportKeepTheIssuingClient(t *testing.T) {
	b := newBundleHarness(t)
	file, passphrase, _ := b.export()
	target := b.elsewhere()
	if r := b.importAt(target, file, passphrase, "--key-file"); r.code != ExitOK {
		t.Fatalf("import: exit %d: %s", r.code, r.stderr)
	}

	s := openVaultAt(t, b.deps.env, target)
	acct, _ := s.GetAccount(context.Background(), "gmail", "work")
	if cred, _ := s.GetCredential(context.Background(), acct.ID); cred.IssuerClientID != fakeClientID {
		t.Errorf("imported stamp = %q, want the issuing client kept", cred.IssuerClientID)
	}
}

func TestDoctorLiveSkipsAnAliasInConflict(t *testing.T) {
	c := newCallHarness(t)
	claimFromAnotherDevice(t, c.harness)
	c.transport.reset()

	rep, _ := c.liveReport()

	if probe := rep.check(t, "live:gmail:work"); probe.Code != "alias-conflict" {
		t.Errorf("live check = %+v, want alias-conflict", probe)
	}
	if c.transport.total() != 0 {
		t.Errorf("%d requests went out for an alias in conflict", c.transport.total())
	}
}

func TestLiveChecksReportAReplacedClientAsClientChanged(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("client", "add", "google", "--file", writeOtherClientFile(t))

	rows := decodeJSON[[]struct {
		LiveReason string `json:"live_reason"`
	}](t, c.mustRun("accounts", "check", "gmail:work", "--live"))
	if len(rows) != 1 || rows[0].LiveReason != "client-changed" {
		t.Errorf("check rows = %+v, want client-changed", rows)
	}

	d := newCallHarness(t)
	d.mustRun("client", "add", "google", "--file", writeOtherClientFile(t))
	rep, _ := d.liveReport()
	if check := rep.check(t, "account:gmail:work"); check.Code != "client-changed" {
		t.Errorf("doctor account check = %+v, want client-changed, found before any probe", check)
	}
}

var _ = vault.KindOAuth2
