package vault_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// unescaped is op with its fields as another encoder might send them: HTML characters left unescaped.
func unescaped(op vault.Op) vault.Op {
	text := strings.NewReplacer(`\u003c`, "<", `\u003e`, ">", `\u0026`, "&").Replace(string(op.Body.Fields))
	op.Body.Fields = json.RawMessage(text)
	return op
}

func TestOpsAreHashedAndStoredInOneCanonicalEncoding(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	var ops []vault.Op
	for i := range 24 {
		record, connection := fmt.Sprintf("00000000-0000-4000-8000-%012d", i), fmt.Sprintf("00000000-0000-4000-9000-%012d", i)
		conn := func(identity string) vault.ConnectionFields {
			return vault.ConnectionFields{Provider: "gmail", Alias: fmt.Sprintf("a%d", i), ConnectionID: connection, Identity: identity,
				Scopes: []string{}, Status: vault.AccountActive}
		}
		x := unescaped(mkOp(t, tid("dev-a"), int64(i+1), int64(100+i), record, vault.OpConnection, conn(fmt.Sprintf("x<%d&>", i))))
		y := unescaped(mkOp(t, tid("dev-b"), int64(i+1), int64(100+i), record, vault.OpConnection, conn(fmt.Sprintf("y%d", i))))
		y.Body.Origin = x.Body.Origin
		ops = append(ops, x, y)
	}
	if err := s.MergeOps(ctx, ops, rotation); err != nil {
		t.Fatal(err)
	}
	assertIncrementalEqualsRebuild(t, s)
}

func TestAnOpThatOnlyFitsBeforeEscapingIsRefusedOrKept(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	scopes := make([]string, 100)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("%03d", i) + strings.Repeat("<", 600)
	}
	op := unescaped(mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{
		Provider: "gmail", Alias: "work", ConnectionID: tid("conn-1"), Scopes: scopes, Status: vault.AccountActive}))

	if err := s.MergeOps(ctx, []vault.Op{op}, rotation); err != nil {
		return // refused whole: fine
	}
	assertIncrementalEqualsRebuild(t, s)
}

func TestAnUpgradedConnectionTooLargeForOneOpIsParked(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "wide"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})
	_ = s.Close()
	scopes := make([]string, 100)
	for i := range scopes {
		scopes[i] = fmt.Sprintf("%03d", i) + strings.Repeat("s", 697)
	}
	wide, _ := json.Marshal(scopes)
	db := rawDB(t, f.home)
	if _, err := db.Exec(downgradeToSchemaFive); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE accounts SET scopes = ? WHERE id = ?`, string(wide), acct.ID); err != nil {
		t.Fatal(err)
	}

	s, err := vault.Open(ctx, f.env())
	if err != nil {
		t.Fatalf("the vault did not open after the upgrade: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if a, _ := s.GetAccount(ctx, "gmail", "wide"); a.Status != vault.AccountNeedsReauth {
		t.Errorf("gmail:wide status = %s, want needs-reauth", a.Status)
	}
	if notes, _ := s.UpgradeNotes(ctx); len(notes) != 1 || !strings.Contains(notes[0], "gmail:wide") {
		t.Errorf("notes = %v", notes)
	}
	var parked int
	if err := rawDB(t, f.home).QueryRow(`SELECT count(*) FROM upgrade_parked`).Scan(&parked); err != nil || parked != 1 {
		t.Errorf("parked rows = %d, %v; the legacy data must be kept", parked, err)
	}
	if strings.Contains(dumpAllText(t, f.home), strings.Repeat("s", 697)) {
		t.Error("the parked legacy data is in plaintext")
	}
	assertIncrementalEqualsRebuild(t, s)
}

func TestAStampAsLongAsAClientIDIsAccepted(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	long := strings.Repeat("9", 5000) + ".apps.googleusercontent.com"
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	if err := s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true, IssuerClientID: long}); err != nil {
		t.Fatalf("a credential stamped with a long client id was refused: %v", err)
	}
}

func TestAClientConflictClearsWhicheverLineAdoptsTheOther(t *testing.T) {
	ctx := context.Background()
	for _, adopter := range []string{"winner", "loser"} {
		t.Run(adopter, func(t *testing.T) {
			a, fa := newStore(t)
			b, fb := newStore(t)
			fa.now, fb.now = testNow, testNow.Add(time.Minute)
			_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
			_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
			if adopter == "winner" {
				fa.now = testNow.Add(2 * time.Minute)
				_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
			} else {
				fb.now = testNow.Add(2 * time.Minute)
				_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
			}
			_ = a.MergeOps(ctx, opsOf(t, b), rotation)
			_ = b.MergeOps(ctx, opsOf(t, a), rotation)
			for name, s := range map[string]*vault.Store{"a": a, "b": b} {
				if conflicts, _ := s.Conflicts(ctx); len(conflicts) != 0 {
					t.Errorf("device %s conflicts = %+v, want none once both lines hold one client", name, conflicts)
				}
			}
		})
	}
}

func TestAForeignExpiryOutsideASaneRangeIsRefused(t *testing.T) {
	ctx := context.Background()
	for _, year := range []int{1500, 1999} {
		s, _ := newStore(t)
		op := mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{Provider: "github", Alias: "me",
			ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive,
			Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: "ghp_x", ExpiresAt: time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC)}})
		if err := s.MergeOps(ctx, []vault.Op{op}, rotation); err == nil {
			t.Errorf("an expiry in %d was accepted", year)
		}
	}
}

func TestAClientRecordIDReusedAcrossRootsMergesWithTwoConflicts(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	shared := tid("shared")
	ops := []vault.Op{
		mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpClient, vault.ClientFields{Root: "google", ClientID: "a", ClientSecret: "sa"}),
		mkOp(t, tid("dev-b"), 1, 200, shared, vault.OpClient, vault.ClientFields{Root: "google", ClientID: "b", ClientSecret: "sb"}),
		mkOp(t, tid("dev-a"), 2, 100, tid("rec-2"), vault.OpClient, vault.ClientFields{Root: "github", ClientID: "c", ClientSecret: "sc"}),
		mkOp(t, tid("dev-b"), 2, 200, shared, vault.OpClient, vault.ClientFields{Root: "github", ClientID: "d", ClientSecret: "sd"}),
	}
	if err := s.MergeOps(ctx, ops, rotation); err != nil {
		t.Fatalf("a valid merge rolled back: %v", err)
	}
	if conflicts, _ := s.Conflicts(ctx); len(conflicts) != 2 {
		t.Errorf("conflicts = %+v, want one per root", conflicts)
	}
}

func TestAConnectionIDIsBoundToItsAccountOnFirstSight(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	acct, _ = s.GetAccount(ctx, "gmail", "work")
	before, _ := s.CredentialHistory(ctx)
	reuse := mkOp(t, tid("remote"), 1, testNow.UnixMilli(), tid("rec-other"), vault.OpConnection, vault.ConnectionFields{
		Provider: "github", Alias: "other", ConnectionID: acct.ConnectionID, Identity: "intruder", Scopes: []string{}, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: "ghp_other"}})

	if err := s.MergeOps(ctx, []vault.Op{reuse}, rotation); err == nil {
		t.Error("an op reusing another account's connection id was accepted")
	}
	if after, _ := s.CredentialHistory(ctx); len(after) != len(before) || after[0].Identity != "me@work" {
		t.Errorf("history = %+v, want it untouched", after)
	}
}
