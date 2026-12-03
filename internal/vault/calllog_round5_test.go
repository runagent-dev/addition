package vault_test

import (
	"context"
	"errors"
	"fmt"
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

func TestAPurgeGetsPastACallLongerThanABatch(t *testing.T) {
	t.Cleanup(vault.SetCallPurgeBatch(2))
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "long", vault.CallStarted, `{}`)
	for i := range 3 {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallFinished, `{}`)
	}
	appendCall(t, s, "long", vault.CallFinished, `{}`)
	f.now = testNow
	appendCall(t, s, "fresh", vault.CallFinished, `{}`)

	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 5 {
		t.Fatalf("PurgeCalls = %d, %v; want all 5 old rows, in batches of at most 2", removed, err)
	}
	purges, _ := callEvents(t, s, vault.CallQuery{Events: []string{vault.CallPurged}})
	for _, p := range purges {
		if p.PurgedRows > 2 {
			t.Errorf("one batch removed %d rows, past its limit of 2", p.PurgedRows)
		}
	}
	if _, err := s.VerifyCallLog(context.Background()); err != nil {
		t.Errorf("verify after the purge: %v", err)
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
