package vault_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestASummaryBackfillLetsCallsBeLoggedWhileItWorks(t *testing.T) {
	s, f := newStore(t)
	big := `{"response_body":{"text":"` + strings.Repeat("x", 1<<20) + `"}}`
	var ids []int64
	for i := range 12 {
		ids = append(ids, appendCall(t, s, fmt.Sprintf("old%d", i), vault.CallStarted, big))
	}
	other := mustOpen(t, f)
	derived, logged := 0, 0
	n, err := s.BackfillCallSummaries(context.Background(), func(details []byte) []byte {
		derived++
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		if _, err := other.AppendCall(ctx, vault.CallRecord{CallID: fmt.Sprintf("new%d", derived), Event: vault.CallStarted,
			Provider: "gmail", Method: "GET", Summary: []byte(`{}`)}); err == nil {
			logged++
		}
		return []byte(fmt.Sprintf(`{"path":"/%d"}`, len(details)))
	})
	if err != nil || n != len(ids) || derived != len(ids) {
		t.Fatalf("backfill summarised %d of %d rows over %d derivations: %v", n, len(ids), derived, err)
	}
	if logged != derived {
		t.Errorf("only %d of %d calls could be logged during the backfill: it holds the writer lock", logged, derived)
	}
	for _, id := range ids {
		if sum, found, err := s.CallSummary(context.Background(), id); err != nil || !found || string(sum) != fmt.Sprintf(`{"path":"/%d"}`, len(big)) {
			t.Fatalf("row %d summary = %q, %v, %v", id, sum, found, err)
		}
	}
	if err := verifyErr(t, s); err != nil {
		t.Errorf("verify after a backfill: %v", err)
	}
}
