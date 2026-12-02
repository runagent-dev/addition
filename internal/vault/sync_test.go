package vault_test

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"math/rand"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestRecordsGetStableUniqueIDs(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id-1", ClientSecret: clientSecret})
	a, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_, _ = s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "home"})
	_ = s.PutCredential(ctx, a.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})

	client, _ := s.GetOAuthClient(ctx, "google")
	gotA, _ := s.GetAccount(ctx, "gmail", "work")
	gotB, _ := s.GetAccount(ctx, "gmail", "home")
	if !isUUID(client.RecordID) || !isUUID(gotA.RecordID) || !isUUID(gotB.RecordID) || gotA.RecordID == gotB.RecordID {
		t.Errorf("record ids = %q, %q, %q; want distinct UUIDs", client.RecordID, gotA.RecordID, gotB.RecordID)
	}
	if a.RecordID != gotA.RecordID {
		t.Errorf("CreateAccount returned record id %q, stored %q", a.RecordID, gotA.RecordID)
	}
	if !isUUID(gotA.ConnectionID) {
		t.Errorf("connection id = %q, want a UUID chosen when the credential was stored", gotA.ConnectionID)
	}
	_, _ = s.UpdateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work", Status: vault.AccountNeedsReauth})
	if again, _ := s.GetAccount(ctx, "gmail", "work"); again.RecordID != gotA.RecordID || again.ConnectionID != gotA.ConnectionID {
		t.Error("an update changed the account's record or connection id")
	}
	_ = s.PutCredential(ctx, a.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})
	if again, _ := s.GetAccount(ctx, "gmail", "work"); again.RecordID != gotA.RecordID || again.ConnectionID == gotA.ConnectionID {
		t.Error("a new credential (a reconnect) must keep the record id and choose a new connection id")
	}
}

func isUUID(s string) bool {
	if len(s) != 36 || strings.Count(s, "-") != 4 {
		return false
	}
	_, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	return err == nil
}

func TestEveryLocalWriteAppendsOneOpInItsTransaction(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	before := len(opsOf(t, s))

	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id-1", ClientSecret: clientSecret})
	err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		acct, err := tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work", Scopes: []string{"a"}})
		if err != nil {
			return err
		}
		return tx.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true, IssuerClientID: "id-1"})
	})
	if err != nil {
		t.Fatal(err)
	}
	acct, _ := s.GetAccount(ctx, "gmail", "work")
	_ = s.SetDefaultAccount(ctx, "gmail", "work")
	acct.Status = vault.AccountNeedsReauth
	_, _ = s.UpdateAccount(ctx, acct)
	_ = s.RemoveAccount(ctx, "gmail", "work")

	ops := opsOf(t, s)[before:]
	var kinds []string
	for _, op := range ops {
		kinds = append(kinds, string(op.Body.Kind))
	}
	want := []string{"client", "connection", "default", "status", "tombstone"}
	if strings.Join(kinds, ",") != strings.Join(want, ",") {
		t.Fatalf("op kinds = %v, want %v (one connection op for create + credential)", kinds, want)
	}
	conn := decodeFields[vault.ConnectionFields](t, ops[1])
	if ops[1].Body.Record != acct.RecordID || conn.ConnectionID != acct.ConnectionID || conn.Alias != "work" || conn.Credential == nil ||
		conn.Credential.RefreshToken != refreshToken || conn.Credential.IssuerClientID != "id-1" || conn.Credential.AccessToken != "" {
		t.Errorf("connection op = %+v / %+v; want the whole connection, its portable refresh token and stamp, and no refreshable access token", ops[1].Body, conn)
	}
	status := decodeFields[vault.StatusFields](t, ops[3])
	if status.ConnectionID != acct.ConnectionID || status.Status != vault.AccountNeedsReauth {
		t.Errorf("status op = %+v, want it to name the connection it judged", status)
	}
	device, _ := s.Device(ctx)
	for i, op := range ops {
		if op.Author != device.ID || op.Body.Origin != device.ID || op.Body.Version != vault.OpVersion {
			t.Errorf("op %d author %q origin %q version %d; want this device and the current version", i, op.Author, op.Body.Origin, op.Body.Version)
		}
		if i > 0 && (op.Seq != ops[i-1].Seq+1 || !ops[i-1].Body.HLC.Less(op.Body.HLC)) {
			t.Errorf("op %d: seq %d hlc %v after seq %d hlc %v; want consecutive seqs and rising HLCs", i, op.Seq, op.Body.HLC, ops[i-1].Seq, ops[i-1].Body.HLC)
		}
	}
}

func TestAFailedTransactionAppendsNoOp(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	before := len(opsOf(t, s))
	_ = s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		_, _ = tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
		return context.Canceled
	})
	if after := len(opsOf(t, s)); after != before {
		t.Errorf("%d ops after a rolled-back write, want %d", after, before)
	}
}

func TestARefreshAppendsAnOpOnlyWhenTheSyncedCredentialChanges(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	acct, _ = s.GetAccount(ctx, "gmail", "work")
	before := len(opsOf(t, s))

	cred, _ := s.GetCredential(ctx, acct.ID)
	cred.AccessToken = "ya29.next"
	_ = s.RefreshCredential(ctx, acct.ID, cred)
	if n := len(opsOf(t, s)); n != before {
		t.Errorf("a refresh that changed only the access token appended %d ops; the access token is each device's cache", n-before)
	}
	cred.IssuerClientID = "id-1"
	_ = s.RefreshCredential(ctx, acct.ID, cred)
	ops := opsOf(t, s)
	if len(ops) != before+1 || ops[len(ops)-1].Body.Kind != vault.OpConnection {
		t.Fatalf("stamping the credential appended %d ops, want one connection op", len(ops)-before)
	}
	if conn := decodeFields[vault.ConnectionFields](t, ops[len(ops)-1]); conn.ConnectionID != acct.ConnectionID {
		t.Errorf("a refresh changed the connection id to %q, want %q kept", conn.ConnectionID, acct.ConnectionID)
	}
	if got, _ := s.GetCredential(ctx, acct.ID); got.Revision != cred.Revision+2 {
		t.Errorf("revision = %d, want each refresh to bump it", got.Revision)
	}
}

func TestARotatingRefreshTokenNeverEntersAnOp(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	const rotating, rotated = "xoxe-1-rotating-refresh", "xoxe-1-rotated-refresh"
	const refreshable, static = "xoxp-refreshable-access", "gho_static-access-token"
	slack, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: refreshable, RefreshToken: rotating, ExpiresAt: testNow.Add(time.Hour)})
	_ = s.RefreshCredential(ctx, slack.ID, vault.Credential{AccessToken: refreshable + "-2", RefreshToken: rotated, ExpiresAt: testNow.Add(2 * time.Hour)})
	github, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = s.PutCredential(ctx, github.ID, vault.Credential{AccessToken: static})

	ops := opsOf(t, s)
	text := opsText(t, ops)
	for _, secret := range []string{rotating, rotated, refreshable} {
		if strings.Contains(text, secret) {
			t.Errorf("an op holds %q: rotating refresh tokens and refreshable access tokens stay on this device", secret)
		}
	}
	if !strings.Contains(text, static) {
		t.Error("the non-refreshable access token is the credential and must be in its op")
	}
	device, _ := s.Device(ctx)
	var slackConn vault.ConnectionFields
	for _, op := range ops {
		if op.Body.Kind == vault.OpConnection && op.Body.Record == slack.RecordID {
			slackConn = decodeFields[vault.ConnectionFields](t, op)
		}
	}
	if slackConn.Credential == nil || slackConn.Credential.RefreshHome != device.ID {
		t.Errorf("slack credential in its op = %+v, want its refresh token marked as kept on this device", slackConn.Credential)
	}
	if got, _ := s.GetCredential(ctx, slack.ID); got.RefreshToken != rotated || got.RefreshPortable {
		t.Errorf("local slack credential = %+v, want the rotated token kept here and not portable", got)
	}
	if dump := dumpAllText(t, f.home); strings.Contains(dump, rotated) || strings.Contains(dump, static) {
		t.Error("a token is in the database in plaintext")
	}
}

func TestTheSyncTablesHoldNoNameOrSecretInPlainColumns(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, _ := newStore(t)
	for _, s := range []*vault.Store{a, b} {
		_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "plain-client-id", ClientSecret: clientSecret})
		acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "secretalias", Identity: "someone@example.org", Scopes: []string{"scope-x"}})
		_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	}
	if err := a.MergeOps(ctx, opsOf(t, b), rotation); err != nil {
		t.Fatal(err)
	}
	if conflicts, _ := a.Conflicts(ctx); len(conflicts) == 0 {
		t.Fatal("expected conflicts to be recorded for this check")
	}
	db := rawDB(t, fa.home)
	for _, table := range []string{"sync_ops", "sync_conflicts", "credential_history"} {
		rows, err := db.Query(`SELECT * FROM ` + table)
		if err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		cols, _ := rows.Columns()
		for rows.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			_ = rows.Scan(ptrs...)
			for i, v := range vals {
				text, _ := v.(string)
				for _, name := range []string{"gmail", "google", "secretalias", "someone@example.org", "scope-x", "plain-client-id", clientSecret, accessToken, refreshToken} {
					if strings.Contains(text, name) {
						t.Errorf("%s.%s holds %q in plaintext", table, cols[i], name)
					}
				}
			}
		}
		_ = rows.Close()
	}
}

func TestTwoOfflineCreationsOfOneAliasEndInOneAccountAndOneConflict(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	for _, s := range []*vault.Store{a, b} {
		acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work"})
		_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	}
	first, _ := a.GetAccount(ctx, "gmail", "work")
	second, _ := b.GetAccount(ctx, "gmail", "work")
	opsA, opsB := opsOf(t, a), opsOf(t, b)

	if err := a.MergeOps(ctx, opsB, rotation); err != nil {
		t.Fatal(err)
	}
	if err := b.MergeOps(ctx, opsA, rotation); err != nil {
		t.Fatal(err)
	}

	for name, s := range map[string]*vault.Store{"a": a, "b": b} {
		accounts, _ := s.ListAccounts(ctx, "gmail")
		if len(accounts) != 1 || accounts[0].RecordID != first.RecordID {
			t.Errorf("device %s has %d gmail accounts (%+v), want only the earlier creation %s", name, len(accounts), accounts, first.RecordID)
		}
		conflicts, err := s.Conflicts(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(conflicts) != 1 || conflicts[0].Kind != vault.ConflictAlias || conflicts[0].RecordID != second.RecordID ||
			conflicts[0].Provider != "gmail" || conflicts[0].Alias != "work" {
			t.Errorf("device %s conflicts = %+v, want the later gmail:work kept as one alias conflict", name, conflicts)
		}
	}
	if canonical(t, a, true) != canonical(t, b, true) {
		t.Errorf("the devices did not converge:\n%s\n---\n%s", canonical(t, a, true), canonical(t, b, true))
	}
}

func TestTwoOfflineClientAddsForOneRootEndInOneConflict(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
	opsA, opsB := opsOf(t, a), opsOf(t, b)

	_ = a.MergeOps(ctx, opsB, rotation)
	_ = b.MergeOps(ctx, opsA, rotation)

	for name, s := range map[string]*vault.Store{"a": a, "b": b} {
		client, _ := s.GetOAuthClient(ctx, "google")
		if client.ClientID != "client-a" || client.ClientSecret != "secret-a" {
			t.Errorf("device %s google client = %s, want the first add in log order", name, client.ClientID)
		}
		conflicts, _ := s.Conflicts(ctx)
		if len(conflicts) != 1 || conflicts[0].Kind != vault.ConflictClient || conflicts[0].Provider != "google" {
			t.Errorf("device %s conflicts = %+v, want one client conflict for google", name, conflicts)
		}
	}
}

func TestAClientReplacedAfterSeeingTheOtherIsNoConflict(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
	_ = b.MergeOps(ctx, opsOf(t, a), rotation)
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
	_ = a.MergeOps(ctx, opsOf(t, b), rotation)

	for name, s := range map[string]*vault.Store{"a": a, "b": b} {
		client, _ := s.GetOAuthClient(ctx, "google")
		conflicts, _ := s.Conflicts(ctx)
		if client.ClientID != "client-b" || len(conflicts) != 0 {
			t.Errorf("device %s: client %s, conflicts %+v; want the later replacement and no conflict", name, client.ClientID, conflicts)
		}
	}
}

func TestAStatusOpNamingAnOldConnectionIsIgnored(t *testing.T) {
	conn := func(id string) vault.ConnectionFields {
		return vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: id, Status: vault.AccountActive}
	}
	ops := []vault.Op{
		mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, conn(tid("conn-1"))),
		mkOp(t, tid("dev-a"), 2, 300, tid("rec-1"), vault.OpConnection, conn(tid("conn-2"))),
		mkOp(t, tid("dev-b"), 1, 400, tid("rec-1"), vault.OpStatus, vault.StatusFields{ConnectionID: tid("conn-1"), Status: vault.AccountNeedsReauth}),
	}
	if got := vault.Derive(ops).Accounts[tid("rec-1")]; got.Status != vault.AccountActive || got.ConnectionID != tid("conn-2") {
		t.Errorf("account = %+v; a status judging conn-1 must not touch the newer conn-2", got)
	}
	ops = append(ops, mkOp(t, tid("dev-b"), 2, 500, tid("rec-1"), vault.OpStatus, vault.StatusFields{ConnectionID: tid("conn-2"), Status: vault.AccountNeedsReauth}))
	if got := vault.Derive(ops).Accounts[tid("rec-1")]; got.Status != vault.AccountNeedsReauth {
		t.Errorf("status = %s, want a status naming the current connection applied", got.Status)
	}
}

func TestATombstoneBeatsAnOlderRepublishedCreate(t *testing.T) {
	create := mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("c1"), Status: vault.AccountActive})
	tomb := mkOp(t, tid("dev-b"), 1, 200, tid("rec-1"), vault.OpTombstone, vault.TombstoneFields{Provider: "gmail", Alias: "work"})
	republished := create
	republished.Author, republished.Seq = tid("dev-a-rejoined"), 1 // a new device id, the original author and time kept

	state := vault.Derive([]vault.Op{create, tomb, republished})
	if _, live := state.Accounts[tid("rec-1")]; live {
		t.Error("a re-published older create brought a deleted account back")
	}
	if _, kept := state.Tombstones[tid("rec-1")]; !kept {
		t.Error("the tombstone was not kept")
	}
	newer := mkOp(t, tid("dev-a"), 2, 300, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("c2"), Status: vault.AccountActive})
	if _, live := vault.Derive([]vault.Op{create, tomb, newer}).Accounts[tid("rec-1")]; !live {
		t.Error("a connection written after the removal lost to it; the last write wins per record")
	}
}

func TestEqualHLCTimesAreOrderedByOriginalAuthor(t *testing.T) {
	x := mkOp(t, tid("dev-x"), 1, 100, "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-x")})
	y := mkOp(t, tid("dev-y"), 1, 100, "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-y")})
	accounts := []vault.Op{
		mkOp(t, tid("dev-x"), 2, 50, tid("rec-x"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "x", ConnectionID: tid("cx"), Status: vault.AccountActive}),
		mkOp(t, tid("dev-y"), 2, 50, tid("rec-y"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "y", ConnectionID: tid("cy"), Status: vault.AccountActive}),
	}
	republishedX := x
	republishedX.Author = tid("dev-z") // re-published by a rejoined device: the original author still decides
	for _, order := range [][]vault.Op{{x, y}, {y, x}, {y, republishedX}} {
		if got := vault.Derive(append(order, accounts...)).Defaults["gmail"]; got != "y" {
			t.Errorf("default = %q, want the higher original author to win a tie", got)
		}
	}
}

// TestDerivingIsIndependentOfArrivalOrder applies the merged logs of three devices in random orders, with
// duplicates, op by op, and checks every order ends where a full derivation does.
func TestDerivingIsIndependentOfArrivalOrder(t *testing.T) {
	var all []vault.Op
	for i, name := range []string{"laptop", "server", "box"} {
		d := newDevice(t, name, int64(100+i))
		for range 60 {
			d.step()
		}
		all = append(all, opsOf(t, d.s)...)
	}
	want := vault.Derive(all)
	if len(want.Accounts) == 0 || len(want.Tombstones) == 0 {
		t.Fatalf("the random logs produced %d accounts and %d tombstones; the test needs both", len(want.Accounts), len(want.Tombstones))
	}
	rng := rand.New(rand.NewSource(7))
	for round := range 25 {
		order := append([]vault.Op(nil), all...)
		for range rng.Intn(10) {
			order = append(order, all[rng.Intn(len(all))])
		}
		rng.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
		var replica vault.Replica
		for _, op := range order {
			replica.Apply(op)
		}
		if got := replica.State(); !sameState(got, want) {
			t.Fatalf("round %d: incremental state differs from the full derivation:\n%+v\n---\n%+v", round, got, want)
		}
	}
}

// TestTheTablesAreTheStateDerivedFromTheLog makes random local writes, with the clock jumping both ways,
// and checks after each batch that rebuilding the tables from the log changes nothing.
func TestTheTablesAreTheStateDerivedFromTheLog(t *testing.T) {
	d := newDevice(t, "laptop", 42)
	for batch := range 8 {
		for range 25 {
			d.step()
		}
		before := canonical(t, d.s, false)
		if err := d.s.RebuildFromLog(context.Background()); err != nil {
			t.Fatalf("batch %d: rebuild: %v", batch, err)
		}
		if after := canonical(t, d.s, false); after != before {
			t.Fatalf("batch %d: rebuilding from the log changed the tables:\n%s\n---\n%s", batch, before, after)
		}
	}
}

func TestTheLogAloneRebuildsWipedTables(t *testing.T) {
	d := newDevice(t, "laptop", 9)
	for range 120 {
		d.step()
	}
	before := canonical(t, d.s, true)
	if _, err := rawDB(t, d.f.home).Exec(`DELETE FROM credentials; DELETE FROM accounts; DELETE FROM oauth_clients; DELETE FROM meta WHERE key LIKE 'default_account:%'`); err != nil {
		t.Fatal(err)
	}
	if err := d.s.RebuildFromLog(context.Background()); err != nil {
		t.Fatal(err)
	}
	if after := canonical(t, d.s, true); after != before {
		t.Errorf("tables rebuilt from the log alone differ:\n%s\n---\n%s", before, after)
	}
}

func TestMergingInAnyOrderConverges(t *testing.T) {
	ctx := context.Background()
	var logs [][]vault.Op
	for i, name := range []string{"laptop", "server", "box"} {
		d := newDevice(t, name, int64(i+1))
		for range 40 {
			d.step()
		}
		logs = append(logs, opsOf(t, d.s))
	}
	x, _ := newStore(t)
	y, _ := newStore(t)
	for _, log := range logs {
		if err := x.MergeOps(ctx, log, rotation); err != nil {
			t.Fatal(err)
		}
	}
	for i := len(logs) - 1; i >= 0; i-- {
		half := len(logs[i]) / 2
		_ = y.MergeOps(ctx, logs[i][half:], rotation)
		_ = y.MergeOps(ctx, logs[i][:half], rotation)
		_ = y.MergeOps(ctx, logs[i][:half], rotation) // a repeat changes nothing
	}
	if canonical(t, x, true) != canonical(t, y, true) {
		t.Errorf("two devices merging the same ops in different orders differ:\n%s\n---\n%s", canonical(t, x, true), canonical(t, y, true))
	}
	cx, _ := x.Conflicts(ctx)
	cy, _ := y.Conflicts(ctx)
	if len(cx) != len(cy) {
		t.Errorf("conflicts %d vs %d", len(cx), len(cy))
	}
}

func TestHLCIsMonotonicAcrossRestartsAndABackwardClock(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	write := func(s *vault.Store, alias string) vault.HLC {
		t.Helper()
		if _, err := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: alias}); err != nil {
			t.Fatal(err)
		}
		ops := opsOf(t, s)
		return ops[len(ops)-1].Body.HLC
	}
	first := write(s, "a")
	if first.Wall != testNow.UnixMilli() {
		t.Errorf("HLC wall = %d, want the clock's %d", first.Wall, testNow.UnixMilli())
	}
	_ = s.Close()
	f.now = testNow.Add(-time.Hour)
	s = mustOpen(t, f)
	second := write(s, "b")
	third := write(s, "c")
	f.now = testNow.Add(time.Hour)
	fourth := write(s, "d")
	if !first.Less(second) || !second.Less(third) || !third.Less(fourth) {
		t.Errorf("HLCs %v %v %v %v are not strictly rising across a restart and a clock set back", first, second, third, fourth)
	}
	if fourth.Wall != testNow.Add(time.Hour).UnixMilli() || fourth.Logical != 0 {
		t.Errorf("after the clock passed the HLC, it = %v, want the clock with no logical count", fourth)
	}
}

func TestMergingObservesTheRemoteClock(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	future := testNow.Add(24 * time.Hour).UnixMilli()
	remote := mkOp(t, tid("dev-remote"), 1, future, "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-x")})
	if err := s.MergeOps(ctx, []vault.Op{remote}, rotation); err != nil {
		t.Fatal(err)
	}
	_, _ = s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "after"})
	ops := opsOf(t, s)
	if last := ops[len(ops)-1]; !remote.Body.HLC.Less(last.Body.HLC) {
		t.Errorf("a local write after merging has HLC %v, want it after the remote %v", last.Body.HLC, remote.Body.HLC)
	}
}

func TestDeviceKeysAreMadeOnceAndTheirPrivateHalvesSealed(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	dev, err := s.Device(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !isUUID(dev.ID) || len(dev.X25519Public) != 32 || len(dev.Ed25519Public) != ed25519.PublicKeySize {
		t.Fatalf("device = %+v, want a UUID and two 32-byte public keys", dev)
	}
	keys, err := s.DeviceKeys(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(keys.X25519.PublicKey().Bytes()) != string(dev.X25519Public) {
		t.Error("the X25519 private key does not match the public half")
	}
	if !ed25519.Verify(dev.Ed25519Public, []byte("m"), ed25519.Sign(keys.Ed25519, []byte("m"))) {
		t.Error("the Ed25519 private key does not match the public half")
	}
	dump := dumpAllText(t, f.home)
	for _, private := range [][]byte{keys.X25519.Bytes(), keys.Ed25519.Seed()} {
		for _, form := range []string{hex.EncodeToString(private), base64.StdEncoding.EncodeToString(private), base64.RawURLEncoding.EncodeToString(private), string(private)} {
			if strings.Contains(dump, form) {
				t.Error("a device private key is in the database unsealed")
			}
		}
	}
	_ = s.Close()
	again, _ := mustOpen(t, f).Device(ctx)
	if again.ID != dev.ID || string(again.Ed25519Public) != string(dev.Ed25519Public) {
		t.Error("reopening the vault changed the device")
	}
}

func TestCredentialHistoryRecordsEveryConnectionWithoutSecrets(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work", Subject: "sub-1", Scopes: []string{"a"}})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, IssuerClientID: "client-1", RefreshPortable: true})
	first, _ := s.GetAccount(ctx, "gmail", "work")
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken + "2", RefreshToken: refreshToken + "2", IssuerClientID: "client-2", RefreshPortable: true})
	cred, _ := s.GetCredential(ctx, acct.ID)
	_ = s.RefreshCredential(ctx, acct.ID, cred)
	_ = s.RemoveAccount(ctx, "gmail", "work")

	history, err := s.CredentialHistory(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(history) != 2 {
		t.Fatalf("%d history entries, want one per connection (2), kept after removal", len(history))
	}
	h := history[0]
	if h.ConnectionID != first.ConnectionID || h.AccountRecordID != first.RecordID || h.Provider != "gmail" || h.Alias != "work" || h.Kind != vault.KindOAuth2 ||
		h.Identity != "me@work" || h.Subject != "sub-1" || h.IssuerClientID != "client-1" || len(h.Scopes) != 1 || !h.ConnectedAt.Equal(testNow) {
		t.Errorf("history[0] = %+v", h)
	}
	if history[1].IssuerClientID != "client-2" {
		t.Errorf("history[1] issuer = %q, want client-2", history[1].IssuerClientID)
	}
	for _, entry := range history {
		for _, secret := range []string{accessToken, refreshToken} {
			if strings.Contains(strings.Join([]string{entry.Identity, entry.Subject, entry.IssuerClientID, strings.Join(entry.Scopes, " ")}, " "), secret) {
				t.Error("a history entry holds a token")
			}
		}
	}
}

func TestMigratingASchemaFiveVaultKeepsItsDataAndAssignsIDs(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id-1", ClientSecret: clientSecret})
	gmail, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work", Scopes: []string{"a"}})
	_ = s.PutCredential(ctx, gmail.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, ExpiresAt: testNow.Add(time.Hour)})
	github, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = s.PutCredential(ctx, github.ID, vault.Credential{Kind: vault.KindAPIKey, AccessToken: "ghp_migrated"})
	_ = s.SetDefaultAccount(ctx, "gmail", "work")
	_ = s.Close()
	if _, err := rawDB(t, f.home).Exec(`
		DROP TABLE sync_ops; DROP TABLE sync_conflicts; DROP TABLE credential_history; DROP TABLE home_refresh_tokens;
		DROP INDEX accounts_by_record;
		ALTER TABLE accounts DROP COLUMN record_id; ALTER TABLE accounts DROP COLUMN connection_id;
		ALTER TABLE oauth_clients DROP COLUMN record_id;
		ALTER TABLE credentials DROP COLUMN issuer_client_id; ALTER TABLE credentials DROP COLUMN refresh_portable;
		DELETE FROM meta WHERE key LIKE 'device_%' OR key LIKE 'sync_%';
		UPDATE meta SET value = '5' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}

	s = mustOpen(t, f)

	client, _ := s.GetOAuthClient(ctx, "google")
	accounts, _ := s.ListAccounts(ctx, "")
	if client.ClientSecret != clientSecret || !isUUID(client.RecordID) || len(accounts) != 2 {
		t.Fatalf("after migrating: client %+v, %d accounts", client, len(accounts))
	}
	for _, a := range accounts {
		if !isUUID(a.RecordID) || !isUUID(a.ConnectionID) {
			t.Errorf("%s:%s has record id %q and connection id %q, want UUIDs", a.Provider, a.Alias, a.RecordID, a.ConnectionID)
		}
	}
	if accounts[0].RecordID == accounts[1].RecordID {
		t.Error("two accounts share a record id")
	}
	cred, err := s.GetCredential(ctx, gmail.ID)
	if err != nil || cred.RefreshToken != refreshToken || cred.AccessToken != accessToken || cred.IssuerClientID != "" || cred.RefreshPortable {
		t.Errorf("migrated credential = %+v, %v; want the same tokens, unstamped, its refresh token kept home until classified", cred, err)
	}
	if def, _ := s.DefaultAccount(ctx, "gmail"); def != "work" {
		t.Errorf("default = %q, want work", def)
	}
	if dev, err := s.Device(ctx); err != nil || !isUUID(dev.ID) {
		t.Errorf("device after migrating = %+v, %v", dev, err)
	}
	if len(opsOf(t, s)) == 0 {
		t.Fatal("the migration did not seed the log from the existing data")
	}
	before := canonical(t, s, false)
	if err := s.RebuildFromLog(ctx); err != nil {
		t.Fatal(err)
	}
	if after := canonical(t, s, false); after != before {
		t.Errorf("the seeded log does not rebuild the migrated tables:\n%s\n---\n%s", before, after)
	}
}
