package syncengine

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/vault"
)

// A rate limit met while fetching a backlog ends the pull at once with the wait the mailbox asked for,
// rather than fetching on and calling the read incomplete.
func TestARateLimitDuringAPullStopsItWithTheWaitAsked(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	const burst = 3
	b.box.mu.Lock()
	start := b.box.gets
	b.box.onGet = func(n int) error {
		if n > start+burst {
			return &mailbox.BusyError{RetryAfter: 30 * time.Second}
		}
		return nil
	}
	b.box.mu.Unlock()
	_, err := b.eng.Pull(context.Background())
	if errors.Is(err, ErrIncomplete) {
		t.Fatalf("a rate limit was taken for an incomplete read: %v", err)
	}
	if wait, ok := mailbox.RetryAfter(err); !ok || wait != 30*time.Second {
		t.Fatalf("pull = %v, want the 30s wait", err)
	}
	b.box.mu.Lock()
	gets := b.box.gets - start
	b.box.mu.Unlock()
	if gets != burst+1 {
		t.Errorf("the pull asked for %d blobs; it should stop at the first refusal (%d)", gets, burst+1)
	}
}

// A wait longer than the push's deadline is handed back at once, with the wait, not as a timeout.
func TestAnUploadRateLimitedPastItsDeadlineHandsTheWaitBack(t *testing.T) {
	w := newWorld(t)
	a := w.node("a")
	a.init()
	a.connect("github", "late", vault.Credential{AccessToken: "gho_late"})
	a.box.mu.Lock()
	a.box.onPut = func([]byte) error { return &mailbox.BusyError{RetryAfter: 2 * time.Minute} }
	a.box.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	started := time.Now()
	_, err := a.eng.Push(ctx)
	if wait, ok := mailbox.RetryAfter(err); !ok || wait < time.Minute {
		t.Fatalf("push = %v, want the rate limit's wait", err)
	}
	if time.Since(started) > time.Second {
		t.Error("the push sat out its deadline instead of handing the wait back")
	}
}

// An engine pinned to one reading of the config sends nothing once the stored config moves on: not when
// it moved before the step began, and not when it moves between the step's start and an upload.
func TestAPinnedEngineSendsNothingAfterTheConfigMoves(t *testing.T) {
	w := newWorld(t)
	a := w.node("a")
	a.init()
	ctx := context.Background()
	snapshot, _, err := LoadConfig(ctx, a.store)
	a.must(err)
	moveConfig := func() {
		cfg, _, err := LoadConfig(ctx, a.store)
		a.must(err)
		cfg.Group, cfg.Location = strings.Repeat("cd", 32), "https://elsewhere.example"
		a.must(putJSON(ctx, a.store, keyConfig, cfg))
	}
	restore := func() { a.must(putJSON(ctx, a.store, keyConfig, snapshot)) }

	pinned := New(Options{Store: a.store, Mailbox: a.box, Rotates: rotation, Now: w.clock.Now, Pinned: &snapshot})
	moveConfig()
	a.box.mu.Lock()
	before := a.box.requests
	a.box.mu.Unlock()
	if _, err := pinned.Sync(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("a sync after the config moved = %v", err)
	}
	a.box.mu.Lock()
	if a.box.requests != before {
		t.Errorf("%d requests went to the old mailbox after the config moved", a.box.requests-before)
	}
	a.box.mu.Unlock()

	restore()
	a.connect("github", "racing", vault.Credential{AccessToken: "gho_racing"})
	pinned.beforeSeal = moveConfig
	var put []string
	a.box.mu.Lock()
	a.box.onPut = func(blob []byte) error { put = append(put, string(blob)); return nil }
	a.box.mu.Unlock()
	if _, err := pinned.Push(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("a push whose config moved before the upload = %v", err)
	}
	if len(put) != 0 {
		t.Errorf("%d blobs were uploaded after the config moved", len(put))
	}
}
