package vault_test

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// assertIncrementalEqualsRebuild checks that rebuilding from the log changes no row and no conflict.
func assertIncrementalEqualsRebuild(t *testing.T, s *vault.Store) {
	t.Helper()
	ctx := context.Background()
	before, err := s.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conflictsBefore, _ := s.Conflicts(ctx)
	if err := s.RebuildFromLog(ctx); err != nil {
		t.Fatal(err)
	}
	after, _ := s.Snapshot(ctx)
	conflictsAfter, _ := s.Conflicts(ctx)
	if !reflect.DeepEqual(before, after) {
		t.Errorf("rebuilding changed the tables:\n%+v\n---\n%+v", before, after)
	}
	if !reflect.DeepEqual(conflictsBefore, conflictsAfter) {
		t.Errorf("rebuilding changed the conflicts: %+v vs %+v", conflictsBefore, conflictsAfter)
	}
}

const homeRefresh = "xoxe-1-home-only-refresh"

// losingDevice returns device b, whose gmail:work (a home-only refresh token) lost its alias to a's earlier one.
func losingDevice(t *testing.T) (a, b *vault.Store) {
	t.Helper()
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	acct, _ := a.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = a.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	mine, _ := b.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = b.PutCredential(ctx, mine.ID, vault.Credential{AccessToken: "xoxp-cached", RefreshToken: homeRefresh, IssuerClientID: "client-b"})
	if err := b.MergeOps(ctx, opsOf(t, a)); err != nil {
		t.Fatal(err)
	}
	if conflicts, _ := b.Conflicts(ctx); len(conflicts) != 1 {
		t.Fatalf("setup: %d conflicts, want b's account kept aside", len(conflicts))
	}
	return a, b
}

func TestALosingAccountPromotedLaterGetsItsHomeRefreshTokenBack(t *testing.T) {
	ctx := context.Background()
	_, b := losingDevice(t)

	if err := b.RemoveAccount(ctx, "gmail", "work"); err != nil {
		t.Fatal(err)
	}

	got, err := b.GetAccount(ctx, "gmail", "work")
	if err != nil {
		t.Fatalf("after removing the holder, gmail:work = %v; the other claimant takes the alias in the same write", err)
	}
	cred, err := b.GetCredential(ctx, got.ID)
	if err != nil || cred.RefreshToken != homeRefresh || cred.IssuerClientID != "client-b" {
		t.Errorf("promoted credential = %+v, %v; want its home refresh token back", cred, err)
	}
	if conflicts, _ := b.Conflicts(ctx); len(conflicts) != 0 {
		t.Errorf("conflicts after the removal = %+v, want none", conflicts)
	}
	assertIncrementalEqualsRebuild(t, b)
}

func TestAHomeRefreshTokenIsNotReattachedUnderAnotherStamp(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-cached", RefreshToken: homeRefresh, IssuerClientID: "client-1"})
	acct, _ = s.GetAccount(ctx, "slack", "team")
	dev, _ := s.Device(ctx)
	restamp := func(seq int64, wall int64, issuer string) vault.Op {
		return mkOp(t, tid("remote"), seq, wall, acct.RecordID, vault.OpConnection, vault.ConnectionFields{
			Provider: "slack", Alias: "team", ConnectionID: acct.ConnectionID, Scopes: []string{}, Status: vault.AccountActive,
			Credential: &vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshHome: dev.ID, IssuerClientID: issuer}})
	}
	future := testNow.Add(time.Hour).UnixMilli()

	if err := s.MergeOps(ctx, []vault.Op{restamp(1, future, "client-2")}); err != nil {
		t.Fatal(err)
	}
	if cred, _ := s.GetCredential(ctx, acct.ID); cred.RefreshToken != "" {
		t.Error("a home refresh token issued by client-1 was relabelled as client-2's")
	}
	if err := s.MergeOps(ctx, []vault.Op{restamp(2, future+1, "client-1")}); err != nil {
		t.Fatal(err)
	}
	if cred, _ := s.GetCredential(ctx, acct.ID); cred.RefreshToken != homeRefresh {
		t.Error("the parked home refresh token was lost instead of kept for its own stamp")
	}
}

func TestEveryLocalWriteLeavesTheStateARebuildWouldGive(t *testing.T) {
	d := newDevice(t, "laptop", 77)
	_, other := losingDevice(t)
	if err := d.s.MergeOps(context.Background(), opsOf(t, other)); err != nil {
		t.Fatal(err)
	}
	for range 60 {
		d.step()
		assertIncrementalEqualsRebuild(t, d.s)
		if t.Failed() {
			return
		}
	}
}

func TestStatusOpsNameTheJudgedConnectionOnly(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	judged, _ := s.GetAccount(ctx, "gmail", "work")
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken + "2", RefreshPortable: true})

	err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		_, err := tx.MarkNeedsReauth(ctx, judged)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.GetAccount(ctx, "gmail", "work"); got.Status != vault.AccountActive {
		t.Errorf("status = %s; a judgement of an older connection must not touch the newer one", got.Status)
	}
	if last := opsOf(t, s)[len(opsOf(t, s))-1]; last.Body.Kind == vault.OpStatus {
		t.Error("a status op was written for a connection that is no longer current")
	}
}

func TestCredentialHistoryMergesPerConnectionWhateverTheOrder(t *testing.T) {
	ctx := context.Background()
	a, _ := newStore(t)
	acct, _ := a.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@work"})
	_ = a.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken, RefreshPortable: true})
	cred, _ := a.GetCredential(ctx, acct.ID)
	cred.IssuerClientID = "client-learned"
	_ = a.RefreshCredential(ctx, acct.ID, cred)

	local, _ := a.CredentialHistory(ctx)
	if len(local) != 1 || local[0].IssuerClientID != "client-learned" {
		t.Fatalf("history = %+v, want the issuer a refresh stamped", local)
	}
	ops := opsOf(t, a)
	reversed := make([]vault.Op, len(ops))
	for i, op := range ops {
		reversed[len(ops)-1-i] = op
	}
	x, _ := newStore(t)
	y, _ := newStore(t)
	_ = x.MergeOps(ctx, ops)
	for _, op := range reversed {
		_ = y.MergeOps(ctx, []vault.Op{op})
	}
	hx, _ := x.CredentialHistory(ctx)
	hy, _ := y.CredentialHistory(ctx)
	if !reflect.DeepEqual(hx, hy) || !reflect.DeepEqual(hx, local) {
		t.Errorf("history differs by arrival order:\n%+v\n%+v\n%+v", local, hx, hy)
	}
}

func TestTheHLCCarriesIntoTheWallTimeInsteadOfWrapping(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	future := testNow.Add(time.Hour).UnixMilli()
	remote := mkOp(t, tid("remote"), 1, future, "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-x")})
	remote.Body.HLC.Logical = math.MaxUint32
	if err := s.MergeOps(ctx, []vault.Op{remote}); err != nil {
		t.Fatal(err)
	}
	_, _ = s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "after"})
	ops := opsOf(t, s)
	if got := ops[len(ops)-1].Body.HLC; got != (vault.HLC{Wall: future + 1}) {
		t.Errorf("HLC after a maxed counter = %v, want the next millisecond with the counter reset", got)
	}
}

func TestATokenTypeIsStoredOnlyWhenItIsAShortWord(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "me"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, TokenType: "Bearer " + accessToken})

	if cred, _ := s.GetCredential(ctx, acct.ID); cred.TokenType != "Bearer" {
		t.Errorf("token type = %q, want Bearer in place of provider text", cred.TokenType)
	}
	if strings.Count(opsText(t, opsOf(t, s)), accessToken) > 1 || strings.Contains(dumpAllText(t, f.home), accessToken) {
		t.Error("the echoed token reached an op or a plain column")
	}
}

func TestMalformedOpsAreRefusedWhole(t *testing.T) {
	ctx := context.Background()
	good := vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive}
	with := func(edit func(*vault.ConnectionFields)) vault.ConnectionFields {
		f := good
		edit(&f)
		return f
	}
	cred := func(c vault.CredentialFields) func(*vault.ConnectionFields) {
		return func(f *vault.ConnectionFields) { f.Credential = &c }
	}
	cases := map[string]vault.Op{
		"author not a UUID": mkOp(t, "dev-a", 1, 100, tid("rec-1"), vault.OpConnection, good),
		"record not a UUID": mkOp(t, tid("dev-a"), 1, 100, "rec-1", vault.OpConnection, good),
		"unknown kind":      mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), "rename", good),
		"bad alias":         mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, with(func(f *vault.ConnectionFields) { f.Alias = "Bad Alias" })),
		"unknown status":    mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, with(func(f *vault.ConnectionFields) { f.Status = "pwned" })),
		"huge identity":     mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, with(func(f *vault.ConnectionFields) { f.Identity = strings.Repeat("x", 100000) })),
		"refresh and home": mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection,
			with(cred(vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshToken: "r", RefreshHome: tid("dev-a")}))),
		"refreshable access token": mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection,
			with(cred(vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshToken: "r", AccessToken: "a"}))),
		"api key with refresh": mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection,
			with(cred(vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: "a", RefreshToken: "r"}))),
		"bad token type": mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection,
			with(cred(vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer secret", AccessToken: "a"}))),
		"status for bad connection": mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpStatus, vault.StatusFields{ConnectionID: "x", Status: vault.AccountActive}),
		"default record mismatch":   mkOp(t, tid("dev-a"), 1, 100, "github", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-1")}),
		"client without id":         mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpClient, vault.ClientFields{Root: "google", ClientSecret: "s"}),
		"unknown field": func() vault.Op {
			op := mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, good)
			op.Body.Fields = json.RawMessage(strings.Replace(string(op.Body.Fields), "{", `{"extra":1,`, 1))
			return op
		}(),
	}
	valid := mkOp(t, tid("dev-b"), 1, 100, tid("rec-2"), vault.OpConnection, with(func(f *vault.ConnectionFields) { f.Alias = "home"; f.ConnectionID = tid("conn-2") }))
	for name, bad := range cases {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			before := len(opsOf(t, s))
			if err := s.MergeOps(ctx, []vault.Op{valid, bad}); err == nil {
				t.Fatal("a malformed op was accepted")
			}
			if len(opsOf(t, s)) != before {
				t.Error("part of a refused batch was stored")
			}
			if accounts, _ := s.ListAccounts(ctx, ""); len(accounts) != 0 {
				t.Error("part of a refused batch was applied")
			}
			if _, live := vault.Derive([]vault.Op{bad}).Accounts[tid("rec-1")]; live {
				t.Error("deriving applied a malformed op")
			}
		})
	}
}

func TestALocalWriteThatWouldMakeAMalformedOpIsRefused(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	if _, err := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: strings.Repeat("x", 100000)}); err == nil {
		t.Fatal("an account whose op would be malformed was stored")
	}
	if _, err := s.GetAccount(ctx, "gmail", "work"); err == nil {
		t.Error("the refused account is in the table")
	}
}

func TestRefreshClassificationMakesNonRotatingRefreshTokensPortable(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	gmail, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
	_ = s.PutCredential(ctx, gmail.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})
	slack, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, slack.ID, vault.Credential{AccessToken: "xoxp-a", RefreshToken: homeRefresh})

	if err := s.ClassifyRefreshTokens(ctx, func(provider string) bool { return provider == "gmail" }); err != nil {
		t.Fatal(err)
	}

	text := opsText(t, opsOf(t, s))
	if !strings.Contains(text, refreshToken) || strings.Contains(text, homeRefresh) {
		t.Error("classification must put the non-rotating refresh token in an op and keep the rotating one home")
	}
	if cred, _ := s.GetCredential(ctx, slack.ID); cred.RefreshToken != homeRefresh || cred.RefreshPortable {
		t.Errorf("slack credential = %+v, want it unchanged", cred)
	}
}
