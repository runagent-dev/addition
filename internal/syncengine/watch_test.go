package syncengine

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// A rate limit met while a watch step fetches a backlog ends its pull at once with the wait the mailbox
// asked for, rather than fetching on and calling the read incomplete.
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
	_, err := b.pinnedEngine().Pull(context.Background())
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

// A wait longer than a watch push's deadline is handed back at once, with the wait, not as a timeout.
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
	_, err := a.pinnedEngine().Push(ctx)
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
	pin, err := PinNow(ctx, a.store)
	a.must(err)
	moveConfig := func() {
		cfg, _, err := LoadConfig(ctx, a.store)
		a.must(err)
		cfg.Group, cfg.Location = strings.Repeat("cd", 32), "https://elsewhere.example"
		a.must(putJSON(ctx, a.store, keyConfig, cfg))
	}
	restore := func() { a.must(putJSON(ctx, a.store, keyConfig, snapshot)) }

	pinned := New(Options{Store: a.store, Mailbox: a.box, Rotates: rotation, Now: w.clock.Now, Pinned: &pin})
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

// pinnedEngine is n's engine pinned to the config and membership it has now, as a watch step opens it.
func (n *node) pinnedEngine() *Engine {
	n.w.t.Helper()
	pin, err := PinNow(context.Background(), n.store)
	n.must(err)
	return New(Options{Store: n.store, Mailbox: n.box, Rotates: rotation, Now: n.w.clock.Now, Pinned: &pin})
}

// A blob fetch refused because the config moved on is that, not an incomplete read.
func TestAConfigChangeDuringAFetchIsReportedAsSuch(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.connect("github", "two", vault.Credential{AccessToken: "gho_two"})
	a.sync()
	ctx := context.Background()
	eng := b.pinnedEngine()
	b.box.mu.Lock()
	b.box.onGet = func(int) error {
		cfg, _, _ := LoadConfig(ctx, b.store)
		cfg.Location = "https://elsewhere.example"
		return putJSON(ctx, b.store, keyConfig, cfg)
	}
	b.box.mu.Unlock()
	if _, err := eng.Pull(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("pull = %v, want ErrConfigChanged", err)
	}
}

// A 503 the bucket kept answering is not a rate limit: the pull stays an incomplete read, as before.
func TestAPlainBusyFetchIsAnIncompleteRead(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.sync()
	b.box.mu.Lock()
	b.box.onGet = func(int) error { return mailbox.ErrBusy }
	b.box.mu.Unlock()
	if _, err := b.eng.Pull(context.Background()); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("pull = %v, want ErrIncomplete", err)
	}
}

// A watch step keeps what it fetched before a rate limit, so a backlog larger than the burst catches up.
func TestABacklogLargerThanTheBurstCatchesUpAcrossRateLimits(t *testing.T) {
	w := newWorldOn(t, backendServe)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	const burst = 6
	ctx := context.Background()
	for attempt := range 30 {
		b.box.mu.Lock()
		start := b.box.gets
		b.box.onGet = func(n int) error {
			if n > start+burst {
				return &mailbox.BusyError{RetryAfter: time.Second}
			}
			return nil
		}
		b.box.mu.Unlock()
		_, err := b.pinnedEngine().Pull(ctx)
		if err == nil {
			if _, _, ok := b.account("github", "acct11"); !ok {
				t.Fatal("the pull finished without the whole backlog")
			}
			return
		}
		if _, ok := mailbox.RetryAfter(err); !ok {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	t.Fatal("thirty rate-limited attempts never caught up with the backlog")
}

// A step on the old group stops writing once another process switched this vault to a new group: it never
// overwrites the new chain or stamps the new group's last pull.
func TestAnOldGroupStepNeverWritesOverANewGroup(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.sync()
	ctx := context.Background()
	eng := b.pinnedEngine()
	newGroup := strings.Repeat("cd", 32)
	switched := false
	eng.beforeMerge = func() {
		if switched {
			return
		}
		switched = true
		b.must(putJSON(ctx, b.store, keyConfig, Config{Group: newGroup, Location: "https://new.example"}))
		b.must(b.store.SetSyncValue(ctx, keyHead, "new-head"))
		b.must(putJSON(ctx, b.store, keyChanges, [][]byte{}))
	}
	if _, err := eng.Pull(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("pull = %v, want ErrConfigChanged", err)
	}
	cfg, _, err := loadRawConfig(ctx, b.store)
	b.must(err)
	head, _, _ := b.store.SyncValue(ctx, keyHead)
	if cfg.Group != newGroup || !cfg.LastPull.IsZero() || head != "new-head" {
		t.Errorf("the new group's state was written over: group %s, last pull %v, head %q", cfg.Group, cfg.LastPull, head)
	}
}

// A move another process records mid-step stops the step on the old group: nothing more is applied or sent.
func TestAMoveRecordedMidStepStopsTheOldGroupStep(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.sync()
	b.connect("github", "local", vault.Credential{AccessToken: "gho_local"})
	ctx := context.Background()
	eng := b.pinnedEngine()
	moved := false
	eng.beforeMerge = func() {
		if moved {
			return
		}
		moved = true
		_, box, err := a.move(w.destination(backendFolder))
		a.must(err)
		a.box = box
		_, err = b.eng.Pull(ctx) // another process on b learns of the move
		b.must(err)
	}
	var put int
	b.box.mu.Lock()
	b.box.onPut = func([]byte) error { put++; return nil }
	b.box.mu.Unlock()
	if _, err := eng.Sync(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("sync = %v, want ErrConfigChanged", err)
	}
	if put != 0 {
		t.Errorf("%d blobs went to the old group after the move was recorded", put)
	}
}

// Two takeovers with one number: the device whose own takeover lost sees the count stay and the winner change.
func TestStatusNamesTheWinningTakeoverNotJustItsNumber(t *testing.T) {
	ctx := context.Background()
	_, _, b, c, rk := threeWithKey(t)
	b.box.hideAll, c.box.hideAll = true, true
	b.must(b.eng.take(ctx, mustConfig(t, b), rk))
	c.must(c.eng.take(ctx, mustConfig(t, c), rk))
	before := map[*node]Status{b: b.status(), c: c.status()}
	b.box.reveal()
	c.box.reveal()
	b.sync()
	c.sync()
	loser := b
	if b.status().Role == RolePrimary {
		loser = c
	}
	after := loser.status()
	if after.Takeovers != before[loser].Takeovers || after.Takeover == "" || after.Takeover == before[loser].Takeover {
		t.Errorf("the losing device's view: takeover %d %q before, %d %q after", before[loser].Takeovers, before[loser].Takeover, after.Takeovers, after.Takeover)
	}
}

// rateLimitAfter makes n's mailbox answer 429 once burst more blobs were fetched; first, when set, answers a
// plain busy (a 503 the store kept giving) to the fetch it names.
func rateLimitAfter(n *node, burst int, first map[int]error) {
	n.box.mu.Lock()
	defer n.box.mu.Unlock()
	start := n.box.gets
	n.box.onGet = func(got int) error {
		if err := first[got-start]; err != nil {
			return err
		}
		if got > start+burst {
			return &mailbox.BusyError{RetryAfter: time.Second}
		}
		return nil
	}
}

// A foreground pull keeps S1d's answer to a rate-limited fetch: an incomplete read.
func TestAForegroundPullCallsARateLimitedFetchIncomplete(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.sync()
	rateLimitAfter(b, 0, nil)
	if _, err := b.eng.Pull(context.Background()); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("pull = %v, want ErrIncomplete", err)
	}
}

// A 429 anywhere in a watch step's read wins over an earlier 503, so its wait is kept.
func TestARateLimitWinsOverAnEarlierFailedFetch(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	for i := range 4 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_%d", i)})
	}
	a.sync()
	rateLimitAfter(b, 2, map[int]error{1: mailbox.ErrBusy})
	_, err := b.pinnedEngine().Pull(context.Background())
	if _, ok := mailbox.RetryAfter(err); !ok {
		t.Fatalf("pull = %v, want the rate limit's wait", err)
	}
}

// A watch step whose bucket refuses a blob read says so, so the watch can try its own credentials.
func TestADeniedBlobReadIsReportedAsDenied(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.connect("github", "one", vault.Credential{AccessToken: "gho_one"})
	a.sync()
	b.box.mu.Lock()
	b.box.onGet = func(int) error { return mailbox.ErrDenied }
	b.box.mu.Unlock()
	if _, err := b.pinnedEngine().Pull(context.Background()); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("pull = %v, want ErrDenied", err)
	}
}

// A rate-limited read applies nothing of what it fetched until it has read everything listed, so a removed
// device's ops past its cutoff, listed before the removal, are never applied for a moment.
func TestAPartialReadAppliesNoOpBeforeTheChangesListedAfterIt(t *testing.T) {
	w := newWorldOn(t, backendServe)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	for _, n := range []*node{a, b, c} {
		n.sync()
	}
	known := w.blobs()
	c.connect("github", "late", vault.Credential{AccessToken: "gho_late"})
	c.sync()
	for name := range w.blobs() {
		if _, ok := known[name]; !ok {
			a.box.hide(name) // a removes c without having seen these
		}
	}
	_, err := a.eng.Remove(context.Background(), c.id())
	a.must(err)
	ctx := context.Background()
	names, _, err := b.box.Mailbox.List(ctx, w.group(a), "")
	b.must(err)
	before := 0 // the unseen blobs listed ahead of the removal: the read stops right there
	burst := -1
	for _, name := range names {
		if seen, _ := b.store.BlobSeen(ctx, name); seen {
			continue
		}
		data, err := b.box.Mailbox.Get(ctx, w.group(a), name)
		b.must(err)
		if ch, err := parseChangeBlob(data); err == nil && ch.Kind == membership.Remove {
			burst = before
			break
		}
		before++
	}
	if burst < 2 {
		t.Fatalf("the removal is listed before the removed device's ops (%d blobs ahead)", burst)
	}
	rateLimitAfter(b, burst, nil)
	if _, err := b.pinnedEngine().Pull(ctx); err == nil {
		t.Fatal("the rate limit did not cut the read short")
	}
	if _, _, ok := b.account("github", "late"); ok {
		t.Fatal("an op past the removed device's cutoff was applied from a partial read")
	}
	for range 10 {
		rateLimitAfter(b, burst, nil)
		if _, err := b.pinnedEngine().Pull(ctx); err == nil {
			break
		}
	}
	if st := b.status(); !slices.Contains(st.Removed, c.id()) {
		t.Fatal("the removal never arrived")
	}
	if _, _, ok := b.account("github", "late"); ok {
		t.Error("the removed device's late op was applied")
	}
}

// A rate-limited read resumes where it stopped, whatever order the mailbox lists in: a backlog of n blobs
// takes about n/burst steps, not more because waiting ops are fetched again and again.
func TestARateLimitedReadResumesWhereItStopped(t *testing.T) {
	w := newWorld(t) // a folder lists by name, as a bucket does
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.sync()
	seen := len(w.blobs())
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	const burst = 5
	backlog := len(w.blobs()) - seen
	ctx := context.Background()
	for attempt := range backlog/burst + 2 {
		rateLimitAfter(b, burst, nil)
		if _, err := b.pinnedEngine().Pull(ctx); err == nil {
			if _, _, ok := b.account("github", "acct11"); !ok {
				t.Fatal("the read finished without the whole backlog")
			}
			return
		} else if _, ok := mailbox.RetryAfter(err); !ok {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
	}
	t.Fatalf("a backlog of %d blobs did not arrive in %d steps of %d", backlog, backlog/burst+2, burst)
}

// The moved state a guarded write checks is read under the writer lock with the write, never taken from an
// earlier unlocked read that caught the head and the chain apart.
func TestAGuardedWriteJudgesTheHeadUnderTheLock(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	ctx := context.Background()
	eng := b.pinnedEngine()
	_, box, err := a.move(w.destination(backendFolder))
	a.must(err)
	a.box = box
	_, err = b.eng.Pull(ctx)
	b.must(err)
	stored, err := loadChain(ctx, b.store)
	b.must(err)
	torn := stored.changes[:len(stored.changes)-1] // what an unlocked reader sees mid-commit: the new head, the old chain
	raw := make([][]byte, 0, len(torn))
	for _, c := range torn {
		raw = append(raw, c.Marshal())
	}
	b.must(putJSON(ctx, b.store, keyChanges, raw))
	_, _ = eng.Status(ctx)
	b.must(saveChain(ctx, b.store, stored.changes, stored.head))
	if _, err := eng.Pull(ctx); !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("a step on the moved group = %v, want ErrConfigChanged", err)
	}
}

// The takeover event names who took over, even when that device handed the role on in the same pull.
func TestStatusNamesTheDeviceThatTookOver(t *testing.T) {
	ctx := context.Background()
	w, a, b, _, rk := threeWithKey(t)
	a.box.hideAll = true
	b.must(b.eng.Take(ctx, rk))
	d := w.node("d")
	w.pair(b, d)
	b.must(b.eng.Handover(ctx, d.id()))
	a.box.reveal()
	a.sync()
	if st := a.status(); st.TakeoverPrimary != b.id() || primaryOfStatus(st) == b.id() {
		t.Errorf("takeover primary %q, head primary %q; want %q took over and handed on", st.TakeoverPrimary, primaryOfStatus(st), b.id())
	}
}

func primaryOfStatus(st Status) string {
	for _, d := range st.Devices {
		if d.Primary {
			return d.ID
		}
	}
	return ""
}

// A push in a watch step resumes its read of the mailbox like a pull, so uploads go through a backlog larger
// than the rate limit allows per step.
func TestAPushResumesItsReadAcrossRateLimits(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.sync()
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	b.connect("github", "mine", vault.Credential{AccessToken: "gho_mine"})
	ctx := context.Background()
	for range 10 {
		rateLimitAfter(b, 5, nil)
		if n, err := b.pinnedEngine().Push(ctx); err == nil {
			if n == 0 {
				t.Fatal("the push went through without uploading")
			}
			return
		}
	}
	t.Fatal("rate-limited pushes never got past the backlog to upload")
}

// Status reads the chain and this device's identity as one snapshot.
func TestStatusReadsTheChainAndTheIdentityTogether(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	ctx := context.Background()
	eng := New(Options{Store: b.store, Rotates: rotation, Now: w.clock.Now})
	eng.afterStatusChain = func() {
		dev, keys, err := vault.NewDeviceIdentity()
		b.must(err)
		b.must(b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.AdoptDevice(ctx, dev, keys) }))
	}
	st, err := eng.Status(ctx)
	b.must(err)
	if st.Role != RoleMember {
		t.Errorf("a status read across an identity switch says %s", st.Role)
	}
}

// What a rate-limited read kept is bounded by the hard byte cap even within one read, and a blob kept without
// its index entry (a crash between the two) is swept away.
func TestKeptBlobsAreBoundedAndSwept(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.sync()
	ctx := context.Background()
	b.must(b.store.SetSyncValue(ctx, keyFetched+strings.Repeat("ef", 32), "orphaned by a crash"))
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	saved := maxKeptHardBytes
	maxKeptHardBytes = 8 << 10
	t.Cleanup(func() { maxKeptHardBytes = saved })
	rateLimitAfter(b, 10, nil)
	_, _ = b.pinnedEngine().Pull(ctx)
	keys, err := b.store.SyncKeys(ctx, keyFetched)
	b.must(err)
	var kept int64
	for _, key := range keys {
		v, _, _ := b.store.SyncValue(ctx, key)
		kept += int64(len(v))
	}
	if kept > maxKeptHardBytes {
		t.Errorf("%d bytes kept in %d blobs, past the hard cap of %d", kept, len(keys), maxKeptHardBytes)
	}
	if slices.Contains(keys, keyFetched+strings.Repeat("ef", 32)) {
		t.Error("a kept blob without an index entry was not swept")
	}
}

// Uploads a store kept answering 503 to stay a timeout when the step runs out of time, as in S1d: only a
// real rate limit hands a wait back.
func TestAnUploadThatKeepsFailingRunsOutAsATimeout(t *testing.T) {
	w := newWorld(t)
	a := w.node("a")
	a.init()
	a.connect("github", "late", vault.Credential{AccessToken: "gho_late"})
	a.box.mu.Lock()
	a.box.onPut = func([]byte) error { return mailbox.ErrBusy }
	a.box.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
	defer cancel()
	_, err := a.eng.Push(ctx)
	if _, ok := mailbox.RetryAfter(err); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("push = %v, want a timeout", err)
	}
}

// resumedListing is a mailbox whose listings went on from a saved position: they miss a name that landed
// before that position, which only a listing from the beginning shows.
type resumedListing struct {
	mailbox.Mailbox
	missed string
}

func (r resumedListing) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	names, next, err := r.Mailbox.List(ctx, group, cursor)
	return slices.DeleteFunc(names, func(n string) bool { return n == r.missed }), next, err
}

func (r resumedListing) ListedFresh() bool { return false }

func (r resumedListing) ListFresh(ctx context.Context, group string) ([]string, error) {
	names, _, err := r.Mailbox.List(ctx, group, "")
	return names, err
}

// A watch step applies nothing on a resumed listing alone: it lists from the beginning first, so a
// membership change that landed before the saved position is judged before the ops it governs.
func TestAResumedListingNeverAuthorisesApplying(t *testing.T) {
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	for _, n := range []*node{a, b, c} {
		n.sync()
	}
	known := w.blobs()
	c.connect("github", "late", vault.Credential{AccessToken: "gho_late"})
	c.sync()
	for name := range w.blobs() {
		if _, ok := known[name]; !ok {
			a.box.hide(name)
		}
	}
	_, err := a.eng.Remove(context.Background(), c.id())
	a.must(err)
	removal := ""
	for name, data := range w.blobs() {
		if ch, err := parseChangeBlob(data); err == nil && ch.Kind == membership.Remove {
			removal = filepath.Base(name)
		}
	}
	ctx := context.Background()
	pin, err := PinNow(ctx, b.store)
	b.must(err)
	eng := New(Options{Store: b.store, Mailbox: resumedListing{Mailbox: b.box, missed: removal}, Rotates: rotation, Now: w.clock.Now, Pinned: &pin})
	if _, err := eng.Pull(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := b.account("github", "late"); ok {
		t.Error("an op was applied from a resumed listing that missed the removal before it")
	}
}

// A backlog larger than what may be kept still arrives under a recurring rate limit: what the current
// read needs is never dropped to make room.
func TestABacklogLargerThanTheKeepingCapStillArrives(t *testing.T) {
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.sync()
	seen := len(w.blobs())
	for i := range 12 {
		a.connect("github", fmt.Sprintf("acct%d", i), vault.Credential{AccessToken: fmt.Sprintf("gho_backlog_%d", i)})
	}
	a.sync()
	saved := maxKeptBlobs
	maxKeptBlobs = 4
	t.Cleanup(func() { maxKeptBlobs = saved })
	const burst = 5
	backlog := len(w.blobs()) - seen
	ctx := context.Background()
	for range backlog/burst + 3 {
		rateLimitAfter(b, burst, nil)
		if _, err := b.pinnedEngine().Pull(ctx); err == nil {
			if _, _, ok := b.account("github", "acct11"); !ok {
				t.Fatal("the read finished without the whole backlog")
			}
			return
		}
	}
	t.Fatalf("a backlog of %d blobs past a keeping cap of 4 never arrived", backlog)
}

// An upload the mailbox acknowledged counts, even when recording it afterwards fails.
func TestAnAcknowledgedUploadCountsWhenItsBookkeepingFails(t *testing.T) {
	w := newWorld(t)
	a := w.node("a")
	a.init()
	a.connect("github", "acked", vault.Credential{AccessToken: "gho_acked"})
	ctx := context.Background()
	eng := a.pinnedEngine()
	a.box.mu.Lock()
	a.box.onPut = func([]byte) error {
		cfg, _, _ := LoadConfig(ctx, a.store)
		cfg.Location = "https://elsewhere.example"
		return putJSON(ctx, a.store, keyConfig, cfg)
	}
	a.box.mu.Unlock()
	n, err := eng.Push(ctx)
	if n == 0 || !errors.Is(err, ErrConfigChanged) {
		t.Fatalf("push = %d, %v; want the acknowledged upload counted, then the failure", n, err)
	}
}

// A foreground upload rate limited past its deadline keeps S1d's timeout; only a watch step gets the wait.
func TestAForegroundUploadRateLimitedPastItsDeadlineTimesOut(t *testing.T) {
	w := newWorld(t)
	a := w.node("a")
	a.init()
	a.connect("github", "late", vault.Credential{AccessToken: "gho_late"})
	a.box.mu.Lock()
	a.box.onPut = func([]byte) error { return &mailbox.BusyError{RetryAfter: 2 * time.Minute} }
	a.box.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	_, err := a.eng.Push(ctx)
	if _, ok := mailbox.RetryAfter(err); ok || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a foreground push = %v, want a timeout", err)
	}
}
