package netserve_test

import (
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/netserve"
)

func TestARefusedTakeKeepsWhatWasEarnedTowardTheNext(t *testing.T) {
	t.Parallel()
	rate := netserve.NewRate(1, 1, 8)
	now := time.Unix(1000, 0)
	rate.Take("proxy", 1, now)

	admitted := 0
	for range 10 {
		now = now.Add(600 * time.Millisecond)
		if rate.Take("proxy", 1, now) {
			admitted++
		}
	}

	if admitted != 5 {
		t.Errorf("%d of 10 requests admitted over 6 seconds at 1 a second", admitted)
	}
}

func TestAChargeSpendsWhatIsThereAndNoMore(t *testing.T) {
	t.Parallel()
	rate := netserve.NewRate(1, 3, 8)
	now := time.Unix(1000, 0)

	rate.Charge("proxy", 5, now)

	if rate.Take("proxy", 1, now) {
		t.Error("a charged bucket still admits")
	}
	if !rate.Take("proxy", 1, now.Add(time.Second)) {
		t.Error("a charge ran the bucket into debt")
	}
}
