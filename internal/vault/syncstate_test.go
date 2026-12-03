package vault_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestSyncStateValuesAreSealed(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	const value = "sync-state-secret-value-0001"
	if err := s.SetSyncValue(ctx, "config", value); err != nil {
		t.Fatal(err)
	}
	got, found, err := s.SyncValue(ctx, "config")
	if err != nil || !found || got != value {
		t.Fatalf("SyncValue = %q %v %v", got, found, err)
	}
	if _, found, _ := s.SyncValue(ctx, "missing"); found {
		t.Error("a missing key was found")
	}
	if strings.Contains(dumpAllText(t, f.home), value) {
		t.Error("a sync state value is in the database in plaintext")
	}
	if _, err := rawDB(t, f.home).Exec(`UPDATE sync_state SET key = 'other' WHERE key = 'config'`); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.SyncValue(ctx, "other"); err == nil {
		t.Error("a value moved to another key still opened")
	}
}

func TestTheOutboxKeepsTheSealedBytesPerGroup(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	dev, _ := s.Device(ctx)
	const group, other = "group-one", "group-two"
	blob := []byte(`{"t":"op","outbox-marker-0001":true}`)
	if err := s.PutOutbox(ctx, vault.OutboxEntry{Group: group, Device: dev.ID, Seq: 1, Name: "n1", Blob: blob}); err != nil {
		t.Fatal(err)
	}
	pending, _ := s.Outbox(ctx, group, dev.ID, true)
	if len(pending) != 1 || string(pending[0].Blob) != string(blob) || pending[0].Uploaded {
		t.Fatalf("outbox = %+v", pending)
	}
	if elsewhere, _ := s.Outbox(ctx, other, dev.ID, true); len(elsewhere) != 0 {
		t.Error("an op sealed for one group is queued for another")
	}
	if last, _ := s.LastOutboxSeq(ctx, other, dev.ID); last != 0 {
		t.Error("another group's outbox counts this group's ops")
	}
	_ = s.MarkUploaded(ctx, group, dev.ID, 1)
	if pending, _ := s.Outbox(ctx, group, dev.ID, true); len(pending) != 0 {
		t.Error("an uploaded entry is still pending")
	}
	if all, _ := s.Outbox(ctx, group, dev.ID, false); len(all) != 1 || string(all[0].Blob) != string(blob) {
		t.Error("the outbox lost the bytes it sent")
	}
	if strings.Contains(dumpAllText(t, f.home), "outbox-marker-0001") {
		t.Error("an outbox blob is in the database in plaintext")
	}
}

func TestARefreshTokenKeptOnAnotherDeviceNamesItsHome(t *testing.T) {
	ctx := context.Background()
	home, _ := newStore(t)
	other, _ := newStore(t)
	slack, _ := home.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = home.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-access", RefreshToken: "xoxe-1-home-refresh"})
	if err := other.MergeOps(ctx, opsOf(t, home), rotation); err != nil {
		t.Fatal(err)
	}
	homeDevice, _ := home.Device(ctx)
	acct, _ := other.GetAccount(ctx, "slack", "team")
	cred, err := other.GetCredential(ctx, acct.ID)
	if err != nil || cred.RefreshHome != homeDevice.ID || cred.RefreshToken != "" || cred.AccessToken != "" {
		t.Errorf("credential elsewhere = %+v, %v; want no token and its home named", cred, err)
	}
	if got, _ := home.GetCredential(ctx, slack.ID); got.RefreshHome != "" || got.RefreshToken != "xoxe-1-home-refresh" {
		t.Errorf("credential at home = %+v", got)
	}
	// A write on the other device keeps the home in its op instead of erasing the credential.
	acct.Identity = "renamed@example"
	if _, err := other.UpdateAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	if err := home.MergeOps(ctx, opsOf(t, other), rotation); err != nil {
		t.Fatal(err)
	}
	if got, _ := home.GetCredential(ctx, slack.ID); got.RefreshToken != "xoxe-1-home-refresh" {
		t.Errorf("the home lost its token after another device's write: %+v", got)
	}
}

func TestARotatedDeviceKeepsItsHomeTokens(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	slack, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-access", RefreshToken: "xoxe-1-home-refresh"})
	old, oldKeys, err := s.RotateDevice(ctx)
	if err != nil {
		t.Fatal(err)
	}
	now, _ := s.Device(ctx)
	if now.ID == old.ID || oldKeys.Ed25519 == nil {
		t.Fatal("the device id did not change")
	}
	if former, _ := s.FormerDeviceIDs(ctx); len(former) != 1 || former[0] != old.ID {
		t.Errorf("former ids = %v", former)
	}
	if err := s.RebuildFromLog(ctx); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetCredential(ctx, slack.ID); got.RefreshToken != "xoxe-1-home-refresh" || got.RefreshHome != "" {
		t.Errorf("after rotating the device, its own home token = %+v", got)
	}
	_ = s.SetDefaultAccount(ctx, "slack", "team")
	ops := opsOf(t, s)
	if last := ops[len(ops)-1]; last.Author != now.ID {
		t.Errorf("a new op is authored by %s, want the new id", last.Author)
	}
}

func TestDroppingOpsRebuildsTheStateWithoutThem(t *testing.T) {
	ctx := context.Background()
	a, _ := newStore(t)
	b, _ := newStore(t)
	acct, _ := a.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = a.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "gho_dropped"})
	_ = b.MergeOps(ctx, opsOf(t, a), rotation)
	author, _ := a.Device(ctx)
	err := b.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		n, err := tx.DropOps(ctx, author.ID, func(int64) bool { return true })
		if err != nil || n == 0 {
			t.Errorf("dropped %d, %v", n, err)
		}
		return tx.Rebuild(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if accounts, _ := b.ListAccounts(ctx, ""); len(accounts) != 0 {
		t.Errorf("accounts after dropping their ops = %+v", accounts)
	}
}

func TestRepublishedOpsMergeWhereTheOriginalsDid(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow
	for _, s := range []*vault.Store{a, b} {
		acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
		_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "gho_same_time"})
	}
	_ = a.MergeOps(ctx, opsOf(t, b), rotation)
	before := canonical(t, a, true)
	var bodies []vault.OpBody
	devB, _ := b.Device(ctx)
	for _, op := range opsOf(t, b) {
		if op.Author == devB.ID {
			bodies = append(bodies, op.Body)
		}
	}
	if _, _, err := b.RotateDevice(ctx); err != nil {
		t.Fatal(err)
	}
	var republished []vault.Op
	if err := b.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var err error
		republished, err = tx.Republish(ctx, bodies)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c, _ := newStore(t)
	_ = c.MergeOps(ctx, opsOf(t, a), rotation)
	_ = c.MergeOps(ctx, republished, rotation)
	if got := canonical(t, c, true); got != before {
		t.Errorf("equal HLC times after a rejoin picked another winner:\n%s\n---\n%s", got, before)
	}
}

func TestPickingAnAliasSettlesItEverywhere(t *testing.T) {
	for _, keepLater := range []bool{false, true} {
		ctx := context.Background()
		a, fa := newStore(t)
		b, fb := newStore(t)
		fa.now, fb.now = testNow, testNow.Add(time.Minute)
		var records []string
		for _, s := range []*vault.Store{a, b} {
			acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@" + acct0(len(records))})
			_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "ya29.x", RefreshToken: "1//r", RefreshPortable: true})
			records = append(records, acct.RecordID)
		}
		_ = a.MergeOps(ctx, opsOf(t, b), rotation)
		_ = b.MergeOps(ctx, opsOf(t, a), rotation)
		claims, err := a.ConflictClaims(ctx)
		if err != nil || len(claims) != 2 || !claims[0].Holder || claims[0].RecordID != records[0] || claims[1].Identity != "me@b" {
			t.Fatalf("claims = %+v, %v", claims, err)
		}
		keep := records[0]
		if keepLater {
			keep = records[1]
		}
		fa.now = testNow.Add(time.Hour)
		if err := a.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.PickAlias(ctx, "gmail", "work", keep) }); err != nil {
			t.Fatal(err)
		}
		_ = b.MergeOps(ctx, opsOf(t, a), rotation)
		for name, s := range map[string]*vault.Store{"a": a, "b": b} {
			acct, err := s.GetAccount(ctx, "gmail", "work")
			if conflicts, _ := s.Conflicts(ctx); err != nil || acct.RecordID != keep || len(conflicts) != 0 {
				t.Errorf("keepLater=%v device %s: holder %s, %d conflicts", keepLater, name, acct.RecordID, len(conflicts))
			}
		}
		err = a.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.PickAlias(ctx, "gmail", "work", keep) })
		if err == nil {
			t.Error("a pick with no conflict left succeeded")
		}
	}
}

func acct0(i int) string { return string(rune('a' + i)) }

func TestPickingAClientSettlesItEverywhere(t *testing.T) {
	for _, keepLater := range []bool{false, true} {
		ctx := context.Background()
		a, fa := newStore(t)
		b, fb := newStore(t)
		fa.now, fb.now = testNow, testNow.Add(time.Minute)
		_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
		_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
		_ = a.MergeOps(ctx, opsOf(t, b), rotation)
		_ = b.MergeOps(ctx, opsOf(t, a), rotation)
		claims, _ := a.ConflictClaims(ctx)
		if len(claims) != 2 || claims[0].ClientID != "client-a" || claims[1].ClientID != "client-b" {
			t.Fatalf("claims = %+v", claims)
		}
		keep, want := claims[0].RecordID, "client-a"
		if keepLater {
			keep, want = claims[1].RecordID, "client-b"
		}
		fb.now = testNow.Add(time.Hour)
		if err := b.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.PickClient(ctx, "google", keep) }); err != nil {
			t.Fatal(err)
		}
		_ = a.MergeOps(ctx, opsOf(t, b), rotation)
		for name, s := range map[string]*vault.Store{"a": a, "b": b} {
			client, _ := s.GetOAuthClient(ctx, "google")
			if conflicts, _ := s.Conflicts(ctx); client.ClientID != want || len(conflicts) != 0 {
				t.Errorf("keepLater=%v device %s: client %s, conflicts %+v", keepLater, name, client.ClientID, conflicts)
			}
		}
	}
}

func TestAHomeMoveSupersedesTheOldHomesParkedTokenAndHistoryKeepsEveryHome(t *testing.T) {
	ctx := context.Background()
	home, fh := newStore(t)
	other, _ := newStore(t)
	slack, _ := home.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = home.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-a", RefreshToken: "xoxe-1-old-home"})
	_ = other.MergeOps(ctx, opsOf(t, home), rotation)
	acct, _ := other.GetAccount(ctx, "slack", "team")
	if err := other.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-b", RefreshToken: "xoxe-1-new-home"}); err != nil {
		t.Fatal(err)
	}
	if err := home.MergeOps(ctx, opsOf(t, other), rotation); err != nil {
		t.Fatal(err)
	}
	var parked int
	if err := rawDB(t, fh.home).QueryRow(`SELECT count(*) FROM home_refresh_tokens`).Scan(&parked); err != nil {
		t.Fatal(err)
	}
	if parked != 1 {
		t.Errorf("the old home parks %d refresh tokens after the home moved, want its own kept, superseded", parked)
	}
	if got, _ := home.GetCredential(ctx, slack.ID); got.RefreshToken != "" {
		t.Error("the old home still uses its refresh token after the home moved")
	}
	homeDevice, _ := home.Device(ctx)
	otherDevice, _ := other.Device(ctx)
	history, err := home.CredentialHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var homes []string
	for _, h := range history {
		homes = append(homes, h.RefreshHomes...)
	}
	if !slices.Contains(homes, homeDevice.ID) || !slices.Contains(homes, otherDevice.ID) {
		t.Errorf("history homes = %v, want both devices", homes)
	}
}

func TestAVoidedHomeMoveGivesTheOldHomeItsTokenBack(t *testing.T) {
	ctx := context.Background()
	home, _ := newStore(t)
	other, _ := newStore(t)
	slack, _ := home.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = home.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-a", RefreshToken: "xoxe-1-old-home"})
	_ = other.MergeOps(ctx, opsOf(t, home), rotation)
	acct, _ := other.GetAccount(ctx, "slack", "team")
	_ = other.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-b", RefreshToken: "xoxe-1-new-home"})
	_ = home.MergeOps(ctx, opsOf(t, other), rotation)
	otherDevice, _ := other.Device(ctx)
	err := home.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if _, err := tx.DropOps(ctx, otherDevice.ID, func(int64) bool { return true }); err != nil {
			return err
		}
		return tx.Rebuild(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := home.GetCredential(ctx, slack.ID); got.RefreshToken != "xoxe-1-old-home" || got.RefreshHome != "" {
		t.Errorf("after the move was voided, the old home's credential = %+v", got)
	}
}

func TestASchemaFiveVaultWithOAuthAndTokenAccountsOpens(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id-1", ClientSecret: clientSecret})
	gmail, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work"})
	_ = s.PutCredential(ctx, gmail.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})
	slack, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-legacy", RefreshToken: "xoxe-1-legacy"})
	github, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = s.PutCredential(ctx, github.ID, vault.Credential{Kind: vault.KindAPIKey, AccessToken: "ghp_schema_five"})
	_ = s.Close()
	if _, err := rawDB(t, f.home).Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}
	s, err := vault.Open(ctx, f.env())
	if err != nil {
		t.Fatalf("a schema-5 vault does not open: %v", err)
	}
	defer s.Close()
	for _, want := range []struct {
		id     int64
		access string
	}{{gmail.ID, accessToken}, {slack.ID, "xoxp-legacy"}, {github.ID, "ghp_schema_five"}} {
		if cred, err := s.GetCredential(ctx, want.id); err != nil || cred.AccessToken != want.access {
			t.Errorf("account %d after the upgrade: %+v, %v", want.id, cred, err)
		}
	}
}

func TestClientHistorySurvivesTheClientOpBeingDropped(t *testing.T) {
	ctx := context.Background()
	a, _ := newStore(t)
	b, _ := newStore(t)
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-of-a-cut-off-device", ClientSecret: "secret"})
	_ = a.MergeOps(ctx, opsOf(t, b), rotation)
	author, _ := b.Device(ctx)
	if err := a.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if _, err := tx.DropOps(ctx, author.ID, func(int64) bool { return true }); err != nil {
			return err
		}
		return tx.Rebuild(ctx)
	}); err != nil {
		t.Fatal(err)
	}
	history, err := a.ClientHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(history, func(c vault.ClientHistoryEntry) bool { return c.ClientID == "client-of-a-cut-off-device" && !c.Current }) {
		t.Errorf("client history = %+v, want the dropped client kept, not current", history)
	}
}
