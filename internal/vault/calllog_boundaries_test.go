package vault_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

const oldTime = "2026-01-01T00:00:00.000000000Z"

func setCreatedAt(t *testing.T, f *fakeEnv, id int64, at string) {
	t.Helper()
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET created_at = ? WHERE id = ?`, at, id); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyRejectsAHeadResetToAnOlderRow(t *testing.T) {
	s, f := newStore(t)
	for i := range 3 {
		appendCall(t, s, string(rune('a'+i)), vault.CallStarted, `{}`)
	}
	var id int64
	var hash string
	db := rawDB(t, f.home)
	if err := db.QueryRow(`SELECT id, row_hash FROM call_log WHERE id = 2`).Scan(&id, &hash); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`DELETE FROM call_log WHERE id = 3; UPDATE meta SET value = ? WHERE key = 'call_log_head'`, "2:"+hash); err != nil {
		t.Fatal(err)
	}
	if err := verifyErr(t, s); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("verify = %v, want ErrCallLogTampered for a head rewritten without the key", err)
	}
}

func TestVerifyRejectsATimestampInAnotherFormat(t *testing.T) {
	s, f := newStore(t)
	id := appendCall(t, s, "c", vault.CallStarted, `{}`)
	var stored string
	if err := rawDB(t, f.home).QueryRow(`SELECT created_at FROM call_log WHERE id = ?`, id).Scan(&stored); err != nil {
		t.Fatal(err)
	}
	at, _ := time.Parse(time.RFC3339Nano, stored)
	setCreatedAt(t, f, id, at.Format(time.RFC3339))
	if err := verifyErr(t, s); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("verify = %v, want a non-canonical timestamp of the same instant flagged", err)
	}
}

func TestAPurgeStopsAtTheFirstRowNewerThanTheCutoff(t *testing.T) {
	s, f := newStore(t)
	for _, id := range []string{"a", "b", "c"} {
		appendCall(t, s, id, vault.CallStarted, `{}`)
	}
	setCreatedAt(t, f, 1, oldTime)
	setCreatedAt(t, f, 3, oldTime) // the clock went backwards after row 2
	removed, err := s.PurgeCalls(context.Background(), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || removed != 1 {
		t.Errorf("PurgeCalls = %d, %v; want only row 1, the prefix before the first newer row", removed, err)
	}
}

func TestAPurgeNeverSplitsACall(t *testing.T) {
	s, f := newStore(t)
	appendCall(t, s, "c0", vault.CallStarted, `{}`)
	appendCall(t, s, "c0", vault.CallFinished, `{}`)
	appendCall(t, s, "c1", vault.CallStarted, `{}`)
	appendCall(t, s, "c1", vault.CallFinished, `{}`)
	for id := int64(1); id <= 3; id++ {
		setCreatedAt(t, f, id, oldTime)
	}
	removed, err := s.PurgeCalls(context.Background(), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || removed != 2 {
		t.Errorf("PurgeCalls = %d, %v; want c0's 2 rows, keeping c1's started with its finished", removed, err)
	}
	rows, _ := callEvents(t, s, vault.CallQuery{CallID: "c1"})
	if len(rows) != 2 {
		t.Errorf("c1 has %d rows after the purge, want 2", len(rows))
	}
}

func TestSettingTheRetentionAndPruningAreOneTransaction(t *testing.T) {
	s, f := newStore(t)
	appendCall(t, s, "old", vault.CallStarted, `{}`)
	setCreatedAt(t, f, 1, oldTime)
	if _, err := rawDB(t, f.home).Exec(`CREATE TRIGGER no_delete BEFORE DELETE ON call_log BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if _, err := s.SetCallLogRetention(ctx, 30); err == nil {
		t.Fatal("the retention was set although its prune failed")
	}
	if days, _ := s.CallLogRetention(ctx); days != vault.DefaultCallLogRetentionDays {
		t.Errorf("retention = %d after a failed prune, want it unchanged", days)
	}
}
