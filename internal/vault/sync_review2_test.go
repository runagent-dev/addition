package vault_test

import (
	"context"
	"math"
	"math/rand"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// TestIncrementalApplicationEqualsARebuildAfterEveryStep runs devices that write and merge each other's ops
// in random orders, and after every step checks the incrementally applied vault against a full rebuild.
func TestIncrementalApplicationEqualsARebuildAfterEveryStep(t *testing.T) {
	ctx := context.Background()
	for seed := range int64(6) {
		devices := []*device{newDevice(t, "laptop", seed*10+1), newDevice(t, "server", seed*10+2), newDevice(t, "box", seed*10+3)}
		rng := rand.New(rand.NewSource(seed))
		for step := range 45 {
			d := devices[rng.Intn(len(devices))]
			if rng.Intn(4) == 0 {
				from := devices[rng.Intn(len(devices))]
				ops := opsOf(t, from.s)
				rng.Shuffle(len(ops), func(i, j int) { ops[i], ops[j] = ops[j], ops[i] })
				if err := d.s.MergeOps(ctx, ops[:rng.Intn(len(ops)+1)], rotation); err != nil {
					t.Fatalf("seed %d step %d: merge: %v", seed, step, err)
				}
			} else {
				d.step()
			}
			history, _ := d.s.CredentialHistory(ctx)
			assertIncrementalEqualsRebuild(t, d.s)
			if again, _ := d.s.CredentialHistory(ctx); !reflect.DeepEqual(history, again) {
				t.Errorf("seed %d step %d: the history changed on a rebuild", seed, step)
			}
			if t.Failed() {
				t.Fatalf("seed %d step %d diverged", seed, step)
			}
		}
	}
}

func TestTokenTypesAreOnlyTheKnownOnes(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	i := 0
	for given, want := range map[string]string{"bearer": "Bearer", "BEARER": "Bearer", "dpop": "DPoP", "mac": "MAC", "N_A": "N_A",
		"ghp_x1": "Bearer", "tok3n": "Bearer", "bot": "Bearer", "": "Bearer"} {
		i++
		acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "t" + strconv.Itoa(i)})
		_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: accessToken, TokenType: given})
		if cred, _ := s.GetCredential(ctx, acct.ID); cred.TokenType != want {
			t.Errorf("token type %q stored as %q, want %q", given, cred.TokenType, want)
		}
	}
}

func TestARefreshTokenOfARotatingProviderIsRefusedOnMerge(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	op := mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{Provider: "slack", Alias: "team",
		ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshToken: "xoxe-1-rotating"}})

	if err := s.MergeOps(ctx, []vault.Op{op}, rotation); err == nil {
		t.Fatal("a rotating provider's refresh token was accepted")
	}
	if strings.Contains(opsText(t, opsOf(t, s)), "xoxe-1-rotating") {
		t.Error("the refused op was stored")
	}
}

func TestAParkedTokenIsNotHandedToAnotherAccountReusingItsConnectionID(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	acct, _ := s.CreateAccount(ctx, vault.Account{Provider: "slack", Alias: "team"})
	_ = s.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "xoxp-cached", RefreshToken: homeRefresh, IssuerClientID: "client-1"})
	acct, _ = s.GetAccount(ctx, "slack", "team")
	dev, _ := s.Device(ctx)
	thief := mkOp(t, tid("remote"), 1, testNow.UnixMilli(), tid("rec-thief"), vault.OpConnection, vault.ConnectionFields{
		Provider: "slack", Alias: "other", ConnectionID: acct.ConnectionID, Scopes: []string{}, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshHome: dev.ID, IssuerClientID: "client-1"}})

	if err := s.MergeOps(ctx, []vault.Op{thief}, rotation); err != nil {
		t.Fatal(err)
	}
	other, err := s.GetAccount(ctx, "slack", "other")
	if err != nil {
		t.Fatal(err)
	}
	if cred, _ := s.GetCredential(ctx, other.ID); cred.RefreshToken != "" {
		t.Error("a parked refresh token went to another account that reused its connection id")
	}
}

func TestClockBoundsOnMergedOpsAndLocalTicks(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	ahead := mkOp(t, tid("remote"), 1, testNow.Add(25*time.Hour).UnixMilli(), "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-x")})
	if err := s.MergeOps(ctx, []vault.Op{ahead}, rotation); err == nil {
		t.Error("an op dated more than a day ahead was accepted")
	}
	maxed := mkOp(t, tid("remote"), 1, testNow.UnixMilli(), "gmail", vault.OpDefault, vault.DefaultFields{Provider: "gmail", Account: tid("rec-x")})
	maxed.Body.HLC.Logical = math.MaxUint32
	if err := s.MergeOps(ctx, []vault.Op{maxed}, rotation); err == nil {
		t.Error("an op with its logical counter near the maximum was accepted")
	}
	wall := testNow.Add(time.Hour).UnixMilli()
	if _, err := rawDB(t, f.home).Exec(`INSERT OR REPLACE INTO meta (key, value) VALUES ('sync_hlc', ? || '.' || ?)`, wall, int64(math.MaxUint32)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "after"}); err != nil {
		t.Fatal(err)
	}
	ops := opsOf(t, s)
	if got := ops[len(ops)-1].Body.HLC; got != (vault.HLC{Wall: wall + 1}) {
		t.Errorf("a local tick after a counter at its bound = %v, want the next millisecond", got)
	}
}

func swapOps(t *testing.T, seq int64, wall int64) []vault.Op {
	conn := func(_, conn, alias string) vault.ConnectionFields {
		return vault.ConnectionFields{Provider: "gmail", Alias: alias, ConnectionID: tid(conn), Scopes: []string{}, Status: vault.AccountActive}
	}
	return []vault.Op{
		mkOp(t, tid("remote"), seq, wall, tid("rec-1"), vault.OpConnection, conn("rec-1", "conn-1", "b")),
		mkOp(t, tid("remote"), seq+1, wall+1, tid("rec-2"), vault.OpConnection, conn("rec-2", "conn-2", "a")),
	}
}

func TestAnAliasSwapMergesInOneBatchOrTwo(t *testing.T) {
	ctx := context.Background()
	start := []vault.Op{
		mkOp(t, tid("remote"), 1, 100, tid("rec-1"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "a", ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive}),
		mkOp(t, tid("remote"), 2, 101, tid("rec-2"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "b", ConnectionID: tid("conn-2"), Scopes: []string{}, Status: vault.AccountActive}),
	}
	swap := swapOps(t, 3, 200)
	for name, batches := range map[string][][]vault.Op{"one batch": {swap}, "two batches": {swap[:1], swap[1:]}} {
		t.Run(name, func(t *testing.T) {
			s, _ := newStore(t)
			if err := s.MergeOps(ctx, start, rotation); err != nil {
				t.Fatal(err)
			}
			for _, batch := range batches {
				if err := s.MergeOps(ctx, batch, rotation); err != nil {
					t.Fatalf("merging the swap: %v", err)
				}
			}
			a, _ := s.GetAccount(ctx, "gmail", "a")
			b, _ := s.GetAccount(ctx, "gmail", "b")
			if a.RecordID != tid("rec-2") || b.RecordID != tid("rec-1") {
				t.Errorf("after the swap a = %s, b = %s", a.RecordID, b.RecordID)
			}
			assertIncrementalEqualsRebuild(t, s)
		})
	}
}

func TestAClientConflictAndAnAliasConflictMayShareARecordID(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	shared := tid("rec-9")
	ops := []vault.Op{
		mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpClient, vault.ClientFields{Root: "google", ClientID: "a", ClientSecret: "sa"}),
		mkOp(t, tid("dev-b"), 1, 200, shared, vault.OpClient, vault.ClientFields{Root: "google", ClientID: "b", ClientSecret: "sb"}),
		mkOp(t, tid("dev-a"), 2, 100, tid("rec-2"), vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("conn-1"), Scopes: []string{}, Status: vault.AccountActive}),
		mkOp(t, tid("dev-b"), 2, 200, shared, vault.OpConnection, vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("conn-2"), Scopes: []string{}, Status: vault.AccountActive}),
	}
	if err := s.MergeOps(ctx, ops, rotation); err != nil {
		t.Fatal(err)
	}
	conflicts, _ := s.Conflicts(ctx)
	if len(conflicts) != 2 || conflicts[0].RecordID != shared || conflicts[1].RecordID != shared || conflicts[0].Kind == conflicts[1].Kind {
		t.Errorf("conflicts = %+v, want one alias and one client conflict for the same record id", conflicts)
	}
}

func TestHistoryTiesBreakLikeDerivation(t *testing.T) {
	ctx := context.Background()
	conn := func(issuer, identity string) vault.ConnectionFields {
		return vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: tid("conn-1"), Identity: identity, Scopes: []string{}, Status: vault.AccountActive,
			Credential: &vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshToken: "r", IssuerClientID: issuer}}
	}
	x := mkOp(t, tid("dev-a"), 1, 100, tid("rec-1"), vault.OpConnection, conn("client-x", "x@work"))
	y := mkOp(t, tid("dev-b"), 1, 100, tid("rec-1"), vault.OpConnection, conn("client-y", "y@work"))
	y.Body.Origin = x.Body.Origin // the same time and original author: only the op's hash decides
	var histories [][]vault.HistoryEntry
	for _, order := range [][]vault.Op{{x, y}, {y, x}} {
		s, _ := newStore(t)
		for _, op := range order {
			if err := s.MergeOps(ctx, []vault.Op{op}, rotation); err != nil {
				t.Fatal(err)
			}
		}
		h, _ := s.CredentialHistory(ctx)
		histories = append(histories, h)
		state := vault.Derive(order)
		if len(h) != 1 || h[0].Identity != state.Accounts[tid("rec-1")].Identity {
			t.Errorf("history %+v disagrees with derivation's winner %q", h, state.Accounts[tid("rec-1")].Identity)
		}
	}
	if !reflect.DeepEqual(histories[0], histories[1]) {
		t.Errorf("history depends on arrival order: %+v vs %+v", histories[0], histories[1])
	}
}

func TestALosingClientLineThatAdoptsTheWinnerIsNoLongerInConflict(t *testing.T) {
	ctx := context.Background()
	a, fa := newStore(t)
	b, fb := newStore(t)
	fa.now, fb.now = testNow, testNow.Add(time.Minute)
	_ = a.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: "secret-b"})
	fb.now = testNow.Add(2 * time.Minute)
	_ = b.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "secret-a"})

	_ = a.MergeOps(ctx, opsOf(t, b), rotation)
	_ = b.MergeOps(ctx, opsOf(t, a), rotation)

	for name, s := range map[string]*vault.Store{"a": a, "b": b} {
		if conflicts, _ := s.Conflicts(ctx); len(conflicts) != 0 {
			t.Errorf("device %s conflicts = %+v, want none once both lines hold the same client", name, conflicts)
		}
		if c, _ := s.GetOAuthClient(ctx, "google"); c.ClientID != "client-a" {
			t.Errorf("device %s client = %s", name, c.ClientID)
		}
	}
}

func TestUpgradingNormalisesLegacyRowsInsteadOfFailing(t *testing.T) {
	ctx := context.Background()
	s, f := newStore(t)
	longClientID := strings.Repeat("9", 5000) + ".apps.googleusercontent.com"
	_ = s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: longClientID, ClientSecret: clientSecret})
	odd, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "odd", Identity: "me@work"})
	_ = s.PutCredential(ctx, odd.ID, vault.Credential{AccessToken: accessToken})
	huge, _ := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "huge"})
	_ = s.PutCredential(ctx, huge.ID, vault.Credential{AccessToken: accessToken, RefreshToken: refreshToken})
	_ = s.Close()
	db := rawDB(t, f.home)
	if _, err := db.Exec(`
		DROP TABLE sync_ops; DROP TABLE sync_conflicts; DROP TABLE credential_history; DROP TABLE home_refresh_tokens;
		DROP TABLE sync_groups; DROP TABLE sync_record_groups;
		DROP INDEX accounts_by_record;
		ALTER TABLE accounts DROP COLUMN record_id; ALTER TABLE accounts DROP COLUMN connection_id;
		ALTER TABLE oauth_clients DROP COLUMN record_id;
		ALTER TABLE credentials DROP COLUMN issuer_client_id; ALTER TABLE credentials DROP COLUMN refresh_portable;
		DELETE FROM meta WHERE key LIKE 'device_%' OR key LIKE 'sync_%';
		UPDATE meta SET value = '5' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE credentials SET token_type = 'Bearer x9 secretish' WHERE account_id = ?`, odd.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE accounts SET subject = ? WHERE id = ?`, strings.Repeat("s", 5000), huge.ID); err != nil {
		t.Fatal(err)
	}

	s = mustOpen(t, f)

	if c, err := s.GetOAuthClient(ctx, "google"); err != nil || c.ClientID != longClientID {
		t.Errorf("the long client id did not survive: %v", err)
	}
	if cred, _ := s.GetCredential(ctx, odd.ID); cred.TokenType != "Bearer" || cred.AccessToken != accessToken {
		t.Errorf("odd credential = %+v, want its token kept and its type normalised", cred)
	}
	if a, err := s.GetAccount(ctx, "gmail", "huge"); err != nil || a.Status != vault.AccountNeedsReauth {
		t.Errorf("gmail:huge = %+v, %v; an account the log cannot carry needs a reconnect", a, err)
	}
	notes, err := s.UpgradeNotes(ctx)
	if err != nil || len(notes) != 1 || !strings.Contains(notes[0], "gmail:huge") {
		t.Errorf("upgrade notes = %v, %v; want gmail:huge explained", notes, err)
	}
	assertIncrementalEqualsRebuild(t, s)
}
