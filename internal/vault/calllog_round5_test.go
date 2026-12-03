package vault_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestMigrationLeavesAnExistingHeadAlone(t *testing.T) {
	s, f := newStore(t)
	appendCall(t, s, "c", vault.CallStarted, `{}`)
	if _, err := rawDB(t, f.home).Exec(`UPDATE meta SET value = '4' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if n, err := mustOpen(t, f).VerifyCallLog(context.Background()); err != nil || n != 1 {
		t.Errorf("verify after re-running the migration = %d, %v; want the chain and its head untouched", n, err)
	}
}

func TestAMissingRetentionRecordStopsPruningAndIsReported(t *testing.T) {
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "old", vault.CallFinished, `{}`)
	f.now = testNow
	if _, err := rawDB(t, f.home).Exec(`DELETE FROM meta WHERE key = 'call_log_retention_days'`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if removed, err := s.PruneCalls(ctx); removed != 0 || !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("PruneCalls = %d, %v; want nothing pruned and the missing record reported", removed, err)
	}
	if _, err := s.CallLogRetention(ctx); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("CallLogRetention = %v, want the missing record reported", err)
	}
	if _, err := s.VerifyCallLog(ctx); err == nil || !strings.Contains(err.Error(), "retention") {
		t.Errorf("verify = %v, want the missing retention record reported", err)
	}
	if _, err := s.SetCallLogRetention(ctx, 90); err != nil {
		t.Fatal(err)
	}
	if _, err := s.VerifyCallLog(ctx); err != nil {
		t.Errorf("verify after retention set re-sealed the record: %v", err)
	}
}

func TestAPurgeStoppedByTamperReportsWhatEarlierBatchesRemoved(t *testing.T) {
	t.Cleanup(vault.SetCallPurgeBatch(2))
	s, f := newStore(t)
	f.now = oldNow
	for i := range 4 {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallFinished, `{}`)
	}
	f.now = testNow
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET status = 500 WHERE id = 3`); err != nil {
		t.Fatal(err)
	}
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	var stopped *vault.PurgeStoppedError
	if !errors.As(err, &stopped) || !errors.Is(err, vault.ErrCallLogTampered) || stopped.Removed != 2 || removed != 2 {
		t.Errorf("PurgeCalls = %d, %v; want 2 rows removed before the tampered batch, reported", removed, err)
	}
}

// longCall writes one call with three others between its start and its end, then a row to keep.
func longCall(t *testing.T) (*vault.Store, *fakeEnv) {
	t.Cleanup(vault.SetCallPurgeBatch(2))
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "long", vault.CallStarted, `{}`)
	for i := range 3 {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallFinished, `{}`)
	}
	appendCall(t, s, "long", vault.CallFinished, `{}`)
	appendCall(t, s, "d", vault.CallFinished, `{}`)
	f.now = testNow
	appendCall(t, s, "fresh", vault.CallFinished, `{}`)
	return s, f
}

func TestAPurgeWidensABatchOnlyToTakeALongCallWhole(t *testing.T) {
	s, _ := longCall(t)
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 6 {
		t.Fatalf("PurgeCalls = %d, %v; want all 6 old rows", removed, err)
	}
	purges, _ := callEvents(t, s, vault.CallQuery{Events: []string{vault.CallPurged}})
	var sizes []int64
	for _, p := range purges {
		sizes = append(sizes, p.PurgedRows)
	}
	slices.Sort(sizes)
	if !slices.Equal(sizes, []int64{1, 5}) {
		t.Errorf("batches removed %v rows, want the call's 5 rows in one and the last row in another", sizes)
	}
	if _, err := s.VerifyCallLog(context.Background()); err != nil {
		t.Errorf("verify after the purge: %v", err)
	}
}

func TestATamperedEndOfALongCallLeavesItsStart(t *testing.T) {
	s, f := longCall(t)
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET status = 500 WHERE id = 5`); err != nil {
		t.Fatal(err)
	}
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if removed != 0 || !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("PurgeCalls = %d, %v; want nothing removed and the tampering reported", removed, err)
	}
}

func TestAPurgeTakesAChainOfOverlappingCallsInOneBatch(t *testing.T) {
	t.Cleanup(vault.SetCallPurgeBatch(10))
	s, f := newStore(t)
	f.now = oldNow
	const calls = 400
	appendCall(t, s, "c0", vault.CallStarted, `{}`)
	for i := 1; i < calls; i++ {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallStarted, `{}`)
		appendCall(t, s, fmt.Sprintf("c%d", i-1), vault.CallFinished, `{}`)
	}
	appendCall(t, s, fmt.Sprintf("c%d", calls-1), vault.CallFinished, `{}`)
	f.now = testNow

	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 2*calls {
		t.Fatalf("PurgeCalls = %d, %v; want all %d rows", removed, err, 2*calls)
	}
	if purges, _ := callEvents(t, s, vault.CallQuery{Events: []string{vault.CallPurged}}); len(purges) != 1 {
		t.Errorf("%d batches, want one: no point inside the chain splits no call", len(purges))
	}
}

func TestAPurgeKeepsALongCallWhoseEndIsStillRetained(t *testing.T) {
	t.Cleanup(vault.SetCallPurgeBatch(1))
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "long", vault.CallStarted, `{}`)
	appendCall(t, s, "c", vault.CallFinished, `{}`)
	f.now = testNow
	appendCall(t, s, "long", vault.CallFinished, `{}`)
	if removed, err := s.PurgeCalls(context.Background(), cutoff); err != nil || removed != 0 {
		t.Errorf("PurgeCalls = %d, %v; want nothing: the call's end is newer than the cut-off", removed, err)
	}
}

func TestCallLogColumnsKeepTheirStorageClass(t *testing.T) {
	s, f := newStore(t)
	appendCall(t, s, "c", vault.CallStarted, `{}`)
	for _, statement := range []string{
		`UPDATE call_log SET event = CAST(event AS BLOB)`,
		`UPDATE call_log SET status = 'two hundred'`,
		`UPDATE call_log SET row_hash = CAST(row_hash AS BLOB)`,
	} {
		if _, err := rawDB(t, f.home).Exec(statement); err == nil {
			t.Errorf("%s was accepted", statement)
		}
	}
}
