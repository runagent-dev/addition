package vault_test

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func appendCall(t *testing.T, s *vault.Store, callID, event string, details string) int64 {
	t.Helper()
	id, err := s.AppendCall(context.Background(), vault.CallRecord{
		CallID: callID, Event: event, Provider: "gmail", Method: "GET", Host: "gmail.googleapis.com",
		Status: 200, ClaimedAgent: "claude-code", Details: []byte(details),
	})
	if err != nil {
		t.Fatalf("AppendCall: %v", err)
	}
	return id
}

func callEvents(t *testing.T, s *vault.Store, q vault.CallQuery) ([]vault.CallRecord, error) {
	t.Helper()
	var out []vault.CallRecord
	err := s.CallEvents(context.Background(), q, func(r vault.CallRecord) bool {
		out = append(out, r)
		return true
	})
	return out, err
}

func verifyErr(t *testing.T, s *vault.Store) error {
	t.Helper()
	_, err := s.VerifyCallLog(context.Background())
	return err
}

func TestCallLogRoundTripsSealedDetails(t *testing.T) {
	s, f := newStore(t)
	appendCall(t, s, "c1", vault.CallStarted, `{"path":"/gmail/v1/users/me/profile"}`)
	appendCall(t, s, "c1", vault.CallFinished, `{"response_body":{"text":"hello"}}`)

	got, err := callEvents(t, s, vault.CallQuery{CallID: "c1", Ascending: true, WithDetails: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].Event != vault.CallStarted || got[1].Event != vault.CallFinished {
		t.Fatalf("events = %+v", got)
	}
	if string(got[0].Details) != `{"path":"/gmail/v1/users/me/profile"}` || got[1].ClaimedAgent != "claude-code" {
		t.Errorf("details or plain columns lost: %+v", got)
	}
	if text := dumpAllText(t, f.home); strings.Contains(text, "/gmail/v1/users/me/profile") || strings.Contains(text, "hello") {
		t.Error("the sealed details are stored in plaintext")
	}
}

func TestASealedCallBlobOpensOnlyInItsOwnRow(t *testing.T) {
	s, f := newStore(t)
	first := appendCall(t, s, "c1", vault.CallStarted, `{"path":"/one"}`)
	second := appendCall(t, s, "c2", vault.CallStarted, `{"path":"/two"}`)
	db := rawDB(t, f.home)
	if _, err := db.Exec(`UPDATE call_log SET sealed = (SELECT sealed FROM call_log WHERE id = ?) WHERE id = ?`, first, second); err != nil {
		t.Fatal(err)
	}
	if _, err := callEvents(t, s, vault.CallQuery{CallID: "c2", WithDetails: true}); err == nil {
		t.Error("a blob moved to another row opened there")
	}
	if _, err := callEvents(t, s, vault.CallQuery{CallID: "c1", WithDetails: true}); err != nil {
		t.Errorf("the untouched row no longer opens: %v", err)
	}
}

func TestVerifyDetectsAChangedRemovedOrReorderedRow(t *testing.T) {
	tamper := map[string]string{
		"changed status":     `UPDATE call_log SET status = 201 WHERE id = 2`,
		"changed agent":      `UPDATE call_log SET claimed_agent = 'someone-else' WHERE id = 3`,
		"changed sealed":     `UPDATE call_log SET sealed = (SELECT sealed FROM call_log WHERE id = 1) WHERE id = 2`,
		"removed middle":     `DELETE FROM call_log WHERE id = 2`,
		"removed first":      `DELETE FROM call_log WHERE id = 1`,
		"removed last":       `DELETE FROM call_log WHERE id = 4`,
		"reordered":          `UPDATE call_log SET id = -2 WHERE id = 2; UPDATE call_log SET id = 2 WHERE id = 3; UPDATE call_log SET id = 3 WHERE id = -2`,
		"rehashed by sha256": `UPDATE call_log SET status = 201, row_hash = lower(hex(randomblob(32))) WHERE id = 4`,
	}
	for name, statements := range tamper {
		t.Run(name, func(t *testing.T) {
			s, f := newStore(t)
			for i := range 4 {
				appendCall(t, s, fmt.Sprintf("c%d", i/2), []string{vault.CallStarted, vault.CallFinished}[i%2], `{}`)
			}
			if err := verifyErr(t, s); err != nil {
				t.Fatalf("an untouched log fails verify: %v", err)
			}
			if _, err := rawDB(t, f.home).Exec(statements); err != nil {
				t.Fatal(err)
			}
			if err := verifyErr(t, s); !errors.Is(err, vault.ErrCallLogTampered) {
				t.Errorf("verify = %v, want ErrCallLogTampered", err)
			}
		})
	}
}

func TestAPurgeKeepsTheChainVerifiable(t *testing.T) {
	s, f := newStore(t)
	for i := range 6 {
		appendCall(t, s, fmt.Sprintf("c%d", i), vault.CallStarted, `{}`)
	}
	// Rows 1-3 are older than the cut-off.
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET created_at = '2026-01-01T00:00:00.000000000Z' WHERE id <= 3`); err != nil {
		t.Fatal(err)
	}
	removed, err := s.PurgeCalls(context.Background(), time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC))
	if err != nil || removed != 3 {
		t.Fatalf("PurgeCalls = %d, %v; want 3 rows removed", removed, err)
	}
	if n, err := s.VerifyCallLog(context.Background()); err != nil || n != 4 {
		t.Errorf("verify after purge = %d rows, %v; want the 3 kept rows and the purged row", n, err)
	}
	rows, _ := callEvents(t, s, vault.CallQuery{})
	if rows[0].Event != vault.CallPurged || rows[0].PurgedRows != 3 || rows[0].PurgedThrough == "" {
		t.Errorf("newest row = %+v, want a purged row naming 3 rows and the last removed hash", rows[0])
	}
	if _, err := rawDB(t, f.home).Exec(`DELETE FROM call_log WHERE id = 4`); err != nil {
		t.Fatal(err)
	}
	if err := verifyErr(t, s); !errors.Is(err, vault.ErrCallLogTampered) {
		t.Errorf("removing the first kept row after a purge: verify = %v, want ErrCallLogTampered", err)
	}
}

func TestRetentionDefaultsTo90DaysAndPrunesThroughAPurge(t *testing.T) {
	s, f := newStore(t)
	ctx := context.Background()
	if days, err := s.CallLogRetention(ctx); err != nil || days != vault.DefaultCallLogRetentionDays || days != 90 {
		t.Fatalf("retention = %d, %v; want 90", days, err)
	}
	if err := s.SetCallLogRetention(ctx, 0); err == nil {
		t.Error("a retention of 0 days was accepted")
	}
	if err := s.SetCallLogRetention(ctx, 30); err != nil {
		t.Fatal(err)
	}
	appendCall(t, s, "old", vault.CallStarted, `{}`)
	appendCall(t, s, "new", vault.CallStarted, `{}`)
	if _, err := rawDB(t, f.home).Exec(`UPDATE call_log SET created_at = '2026-10-01T00:00:00.000000000Z' WHERE call_id = 'old'`); err != nil {
		t.Fatal(err)
	}
	if removed, err := s.PruneCalls(ctx); err != nil || removed != 1 {
		t.Fatalf("PruneCalls = %d, %v; want the row older than 30 days removed", removed, err)
	}
	if days, _ := s.CallLogRetention(ctx); days != 30 {
		t.Errorf("retention = %d, want 30", days)
	}
}

func TestAppendCallGivesUpWhenTheWriterLockOutlivesItsDeadline(t *testing.T) {
	s, f := newStore(t)
	db := rawDB(t, f.home)
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), `BEGIN IMMEDIATE`); err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = conn.ExecContext(context.Background(), `ROLLBACK`) }()
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := s.AppendCall(ctx, vault.CallRecord{CallID: "c", Event: vault.CallStarted, Method: "GET"}); err == nil {
		t.Fatal("AppendCall wrote while another connection held the writer lock")
	}
}

// Separate Stores have separate connection pools, as separate processes do.
func TestConcurrentWritersKeepOneValidChain(t *testing.T) {
	_, f := newStore(t)
	var wg sync.WaitGroup
	for w := range 2 {
		s := mustOpen(t, f)
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range 10 {
				if _, err := s.AppendCall(context.Background(), vault.CallRecord{
					CallID: fmt.Sprintf("w%d-%d", w, i), Event: vault.CallStarted, Method: "GET", Details: []byte(`{}`),
				}); err != nil {
					t.Errorf("writer %d: %v", w, err)
				}
			}
		}()
	}
	wg.Wait()
	if n, err := mustOpen(t, f).VerifyCallLog(context.Background()); err != nil || n != 20 {
		t.Errorf("verify = %d rows, %v; want 20 and a valid chain", n, err)
	}
}
