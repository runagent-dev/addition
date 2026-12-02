package vault_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

var (
	oldNow  = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cutoff  = time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	rowsSQL = `SELECT count(*) FROM call_log`
)

func rowCount(t *testing.T, f *fakeEnv) int {
	t.Helper()
	var n int
	if err := rawDB(t, f.home).QueryRow(rowsSQL).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestVerifyRejectsAHeadResetToAnOlderRow(t *testing.T) {
	s, f := newStore(t)
	for _, id := range []string{"a", "b", "c"} {
		appendCall(t, s, id, vault.CallStarted, `{}`)
	}
	var hash string
	db := rawDB(t, f.home)
	if err := db.QueryRow(`SELECT row_hash FROM call_log WHERE id = 2`).Scan(&hash); err != nil {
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
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET created_at = ? WHERE id = ?`, testNow.Format(time.RFC3339), id); err != nil {
		t.Fatal(err)
	}
	if err := verifyErr(t, s); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("verify = %v, want a non-canonical timestamp of the same instant flagged", err)
	}
}

func TestAppendRefusesToExtendATamperedChain(t *testing.T) {
	tamper := map[string]string{
		"head rewritten":    `UPDATE meta SET value = 'x' WHERE key = 'call_log_head'`,
		"newest row edited": `UPDATE call_log SET row_hash = 'feed' WHERE id = 2`,
		"newest row gone":   `DELETE FROM call_log WHERE id = 2`,
	}
	for name, statements := range tamper {
		t.Run(name, func(t *testing.T) {
			s, f := newStore(t)
			appendCall(t, s, "a", vault.CallStarted, `{}`)
			appendCall(t, s, "a", vault.CallFinished, `{}`)
			if _, err := rawDB(t, f.home).Exec(statements); err != nil {
				t.Fatal(err)
			}
			_, err := s.AppendCall(context.Background(), vault.CallRecord{CallID: "b", Event: vault.CallStarted})
			if !errors.Is(err, vault.ErrCallLogTampered) {
				t.Errorf("AppendCall = %v, want ErrCallLogTampered", err)
			}
		})
	}
}

func TestAPurgeDeletesNothingFromATamperedChain(t *testing.T) {
	tamper := map[string]string{
		"a row it would delete": `UPDATE call_log SET status = 500 WHERE id = 1`,
		"the head":              `UPDATE meta SET value = 'x' WHERE key = 'call_log_head'`,
	}
	for name, statements := range tamper {
		t.Run(name, func(t *testing.T) {
			s, f := newStore(t)
			f.now = oldNow
			appendCall(t, s, "old", vault.CallFinished, `{}`)
			f.now = testNow
			appendCall(t, s, "new", vault.CallFinished, `{}`)
			if _, err := rawDB(t, f.home).Exec(statements); err != nil {
				t.Fatal(err)
			}
			if _, err := s.PurgeCalls(context.Background(), cutoff); !errors.Is(err, vault.ErrCallLogTampered) {
				t.Errorf("PurgeCalls = %v, want ErrCallLogTampered", err)
			}
			if n := rowCount(t, f); n != 2 {
				t.Errorf("%d rows left, want both kept", n)
			}
		})
	}
}

func TestAPurgeStopsAtTheFirstRowNewerThanTheCutoff(t *testing.T) {
	s, f := newStore(t)
	for i, at := range []time.Time{oldNow, testNow, oldNow} { // the clock went backwards after row 2
		f.now = at
		appendCall(t, s, string(rune('a'+i)), vault.CallFinished, `{}`)
	}
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 1 {
		t.Errorf("PurgeCalls = %d, %v; want only row 1, the prefix before the first newer row", removed, err)
	}
}

func TestAPurgeNeverSplitsACall(t *testing.T) {
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "c0", vault.CallStarted, `{}`)
	appendCall(t, s, "c0", vault.CallFinished, `{}`)
	appendCall(t, s, "c1", vault.CallStarted, `{}`)
	f.now = testNow
	appendCall(t, s, "c1", vault.CallFinished, `{}`)
	removed, err := s.PurgeCalls(context.Background(), cutoff)
	if err != nil || removed != 2 {
		t.Errorf("PurgeCalls = %d, %v; want c0's 2 rows, keeping c1's started with its finished", removed, err)
	}
	if rows, _ := callEvents(t, s, vault.CallQuery{CallID: "c1"}); len(rows) != 2 {
		t.Errorf("c1 has %d rows after the purge, want 2", len(rows))
	}
}

func TestAPurgeKeepsACallStillInFlight(t *testing.T) {
	s, f := newStore(t)
	f.now = testNow.Add(-2 * time.Hour)
	appendCall(t, s, "running", vault.CallStarted, `{}`)
	f.now = testNow
	removed, err := s.PurgeCalls(context.Background(), testNow.Add(time.Hour))
	if err != nil || removed != 0 {
		t.Errorf("PurgeCalls = %d, %v; want a started row younger than 24h with no closing row kept", removed, err)
	}
	f.now = testNow.Add(25 * time.Hour)
	if removed, err := s.PurgeCalls(context.Background(), testNow.Add(time.Hour)); err != nil || removed != 1 {
		t.Errorf("PurgeCalls = %d, %v; want a started row dead for over 24h removed", removed, err)
	}
}

func TestSettingTheRetentionAndPruningAreOneTransaction(t *testing.T) {
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "old", vault.CallFinished, `{}`)
	f.now = testNow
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
