package syncengine

import (
	"context"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// lateOpAndRemoval has b write an op a never sees, c apply it, then a remove b with a cutoff before it.
func lateOpAndRemoval(t *testing.T) (*world, *node, *node, *node) {
	t.Helper()
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	a.box.hideAll = true
	b.connect("github", "late", vault.Credential{AccessToken: githubToken})
	b.sync()
	c.sync()
	a.box.reveal()
	for _, op := range w.opBlobs(b.id()) {
		a.box.hide(blobName(op))
	}
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	return w, a, b, c
}

func TestANewHeadIsNeverStoredWithoutItsCutoffsEnforced(t *testing.T) {
	ctx := context.Background()
	_, _, b, c := lateOpAndRemoval(t)
	if _, _, found := c.account("github", "late"); !found {
		t.Fatal("c did not apply b's op")
	}
	crash := errors.New("the process died between storing the head and enforcing it")
	c.eng.afterHead = func() error { return crash }
	if _, err := c.eng.Pull(ctx); !errors.Is(err, crash) {
		t.Fatalf("pull: %v", err)
	}
	c.eng.afterHead = nil
	removed := slices.Contains(c.status().Removed, b.id())
	if _, _, found := c.account("github", "late"); found && removed {
		t.Error("the new head is stored while the credential it refuses is still usable")
	}
}

func TestEnforcementUsesTheHeadUnderTheWriterLock(t *testing.T) {
	ctx := context.Background()
	w, a, _, c := threeDevices(t)
	d := w.node("d")
	c.box.hideAll = true
	w.pair(a, d)
	d.connect("github", "dee", vault.Credential{AccessToken: githubToken})
	d.sync()
	c.box.reveal()
	for name, data := range w.blobs() {
		if ch, err := parseChangeBlob(data); err == nil && (ch.Kind == membership.Enroll || ch.Kind == membership.Confirm) && slices.ContainsFunc(ch.Members, func(m membership.Member) bool { return m.ID == d.id() }) {
			c.box.hide(name[len(name)-64:])
		}
	}
	other := c.twin()
	var once sync.Once
	c.eng.beforeEnforce = func() { once.Do(func() { other.sync() }) }
	if _, err := c.eng.Pull(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, found := c.account("github", "dee"); !found {
		t.Error("a stale snapshot dropped an op another process accepted under a newer head")
	}
}

func TestProofsKeepTheLowestSeqsWhateverOrderTheyArriveIn(t *testing.T) {
	ctx := context.Background()
	w, a, b, _ := threeDevices(t)
	b.connect("github", "bee", vault.Credential{AccessToken: githubToken})
	b.sync()
	ops := w.opBlobs(b.id())
	last := ops[len(ops)-1].Header.Header
	res, keys, _ := b.keys()
	head := res.Head()
	group := w.group(a)
	pair := func(i int64) {
		for _, wall := range []int64{1, 2} {
			w.put(group, b.forgeOp(last.Seq+i, strings64("a"), head, keys[head.Epoch], defaultBody(b.id(), wall, b.id())))
		}
	}
	for i := int64(12); i > 6; i-- {
		pair(i)
	}
	a.sync()
	for i := int64(6); i >= 1; i-- {
		pair(i)
	}
	a.sync()
	proofs, err := a.eng.proofs(ctx)
	a.must(err)
	var seqs []int64
	for _, p := range proofs {
		if p.Device == b.id() {
			seqs = append(seqs, p.Seq-last.Seq)
		}
	}
	slices.Sort(seqs)
	if !slices.Equal(seqs, []int64{1, 2, 3, 4}) {
		t.Errorf("kept proofs at %v, want the four lowest seqs", seqs)
	}
}

func TestATakeoverReplansWhenTheHeadMovesUnderIt(t *testing.T) {
	ctx := context.Background()
	_, _, _, c, rk := threeWithKey(t)
	other := c.twin()
	var once sync.Once
	c.eng.beforeTakeover = func() { once.Do(func() { other.must(other.eng.Take(ctx, rk)) }) }
	c.must(c.eng.Take(ctx, rk))
	res, _, _ := c.keys()
	if _, err := res.GroupKeys(membership.RecoveryID, rk.Exchange()); err != nil {
		t.Errorf("a takeover sealed another branch's key as its previous one: %v", err)
	}
	if st := c.status(); st.Role != RolePrimary || st.Takeovers != 1 {
		t.Errorf("role %s after %d takeovers, want one", st.Role, st.Takeovers)
	}
}

func TestAPushThatLearnsARemovalListsTheOldEpochOpItUploads(t *testing.T) {
	ctx := context.Background()
	_, a, b, c := threeDevices(t)
	acct := c.connect("github", "queued", vault.Credential{AccessToken: githubToken})
	c.box.failPuts = true
	_, _ = c.eng.Push(ctx) // sealed under epoch 1, not uploaded
	c.box.failPuts = false
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	if _, err := c.eng.Push(ctx); err != nil {
		t.Fatal(err)
	}
	if st := c.status(); !slices.ContainsFunc(st.Exposed, func(x Exposure) bool { return x.Record == acct.RecordID }) {
		t.Errorf("exposed = %+v, want the queued op sealed under the old epoch", st.Exposed)
	}
}

func TestAnExposureIsNeverErasedByALaterCutoff(t *testing.T) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKey(t)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	removal := w.changeNamed(membership.Remove)
	c.box.hide(removal)
	acct := c.connect("github", "race", vault.Credential{AccessToken: githubToken})
	c.sync()
	a.sync()
	exposed := func() bool {
		return slices.ContainsFunc(a.status().Exposed, func(x Exposure) bool { return x.Record == acct.RecordID })
	}
	if !exposed() {
		t.Fatal("the race op was not listed")
	}
	// b, which never saw its removal nor c's race op, takes over: c's cutoff falls below the race op.
	b.box.hide(removal)
	for _, op := range w.opBlobs(c.id()) {
		b.box.hide(blobName(op))
	}
	b.must(b.eng.take(ctx, mustConfig(t, b), rk))
	b.box.reveal()
	a.sync()
	if !exposed() {
		t.Error("a later cutoff erased an exposure already reported")
	}
}
