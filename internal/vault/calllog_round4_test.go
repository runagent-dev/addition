package vault_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAPendingHeadIsTamperNotAGenesis(t *testing.T) {
	_, f := newStore(t)
	if _, err := rawDB(t, f.home).Exec(`UPDATE meta SET value = 'pending' WHERE key = 'call_log_head'`); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, f)
	if _, err := s.VerifyCallLog(context.Background()); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("verify = %v, want an unauthenticated head reported as tamper", err)
	}
}

func TestMigratingAnOlderVaultSealsTheGenesisHead(t *testing.T) {
	_, f := newStore(t)
	if _, err := rawDB(t, f.home).Exec(`DROP TABLE call_log; DELETE FROM meta WHERE key LIKE 'call_log%'; UPDATE meta SET value = '4' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	s := mustOpen(t, f)
	if n, err := s.VerifyCallLog(context.Background()); err != nil || n != 0 {
		t.Errorf("verify after migrating = %d, %v; want an empty valid log", n, err)
	}
	var head string
	_ = rawDB(t, f.home).QueryRow(`SELECT value FROM meta WHERE key = 'call_log_head'`).Scan(&head)
	if head == "" || head == "pending" {
		t.Errorf("head after migrating = %q, want a sealed genesis head", head)
	}
}

func TestAForgedRetentionIsIgnoredAndReported(t *testing.T) {
	s, f := newStore(t)
	f.now = testNow.Add(-10 * 24 * time.Hour)
	appendCall(t, s, "ten-days-old", vault.CallFinished, `{}`)
	f.now = testNow
	if _, err := rawDB(t, f.home).Exec(`INSERT INTO meta (key, value) VALUES ('call_log_retention_days', '1')
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.PruneCalls(context.Background()); removed != 0 || !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("PruneCalls = %d, %v; want no pruning at all under a forged retention, reported as tamper", removed, err)
	}
	if _, err := s.VerifyCallLog(context.Background()); !errors.Is(err, vault.ErrCallLogTampered) || !strings.Contains(err.Error(), "retention") {
		t.Errorf("verify = %v, want the retention record reported", err)
	}
}

func TestAPurgeWorksInBoundedBatches(t *testing.T) {
	t.Cleanup(vault.SetCallPurgeBatch(2))
	s, f := newStore(t)
	f.now = oldNow
	for i := range 5 {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallFinished, `{}`)
	}
	f.now = testNow
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 5 {
		t.Fatalf("PurgeCalls = %d, %v; want all 5 old rows", removed, err)
	}
	if _, err := s.VerifyCallLog(context.Background()); err != nil {
		t.Errorf("verify after a batched purge: %v", err)
	}
	purges, _ := callEvents(t, s, vault.CallQuery{Events: []string{vault.CallPurged}})
	if len(purges) < 3 {
		t.Errorf("%d purged rows, want one per batch of at most 2", len(purges))
	}
}
