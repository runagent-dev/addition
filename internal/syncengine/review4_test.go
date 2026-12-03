package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"slices"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestAJoinRequestNeverStoresAnOlderHeadThanAConcurrentPull(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	b.sync() // b knows it was removed
	removalHead := b.status().Membership
	other := b.twin()
	a.must(a.eng.Handover(ctx, c.id())) // the chain moves on
	inv, err := c.eng.Invite(ctx)
	c.must(err)
	var once sync.Once
	b.eng.beforeHeadStore = func() {
		once.Do(func() {
			c.must(c.eng.Handover(ctx, a.id())) // a change the join never read
			other.sync()
		})
	}
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.folder))
	if got, want := b.status().Membership, c.status().Membership; got != want || got <= removalHead {
		t.Errorf("the join stored membership %d over the newer head %d a concurrent pull stored", got, want)
	}
}

func TestAProofAndTheDropItCausesCommitTogether(t *testing.T) {
	w, a, b, _ := threeDevices(t)
	b.connect("github", "honest", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	ops := w.opBlobs(b.id())
	last := ops[len(ops)-1].Header.Header
	res, keys, _ := b.keys()
	at, _ := res.At(last.MHash)
	w.put(w.group(a), b.forgeOp(last.Seq, last.Prev, at, keys[at.Epoch], defaultBody(b.id(), 7, b.id())))
	crash := errors.New("the process died between the proof and the rebuild")
	a.eng.afterProof = func() error { return crash }
	_, _ = a.eng.Pull(context.Background())
	a.eng.afterProof = nil
	proven := slices.Contains(a.status().Misbehaving, b.id())
	if _, _, found := a.account("github", "honest"); proven && found {
		t.Error("a proof is stored while the ops past its divergence still count")
	}
}

func TestEveryMisbehavingDeviceKeepsItsLowestProofUnderTheGlobalCap(t *testing.T) {
	saved := maxProofs
	maxProofs = 2
	defer func() { maxProofs = saved }()
	w, a, b, c := threeDevices(t)
	group := w.group(a)
	forgePair := func(n *node, seq int64) [][]byte {
		res, keys, _ := n.keys()
		head := res.Head()
		var out [][]byte
		for _, wall := range []int64{1, 2} {
			out = append(out, n.forgeOp(seq, "", head, keys[head.Epoch], defaultBody(n.id(), wall, n.id())))
		}
		return out
	}
	cPair := forgePair(c, 10)
	for _, blob := range cPair {
		w.put(group, blob)
	}
	a.sync()
	for _, seq := range []int64{1, 2} {
		for _, blob := range forgePair(b, seq) {
			w.put(group, blob)
		}
	}
	a.sync()
	a.must(a.store.ForgetSeenBlobs(context.Background())) // the earlier fork is offered again
	a.sync()
	st := a.status()
	if !slices.Contains(st.Misbehaving, c.id()) || !slices.Contains(st.Misbehaving, b.id()) {
		t.Errorf("misbehaving = %v, want both devices kept", st.Misbehaving)
	}
}

func TestExposureCountsAnOpRefusedByACutoffInTheSamePull(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.box.hide(w.changeNamed(membership.Remove))
	acct := c.connect("github", "race", vault.Credential{AccessToken: githubToken})
	c.sync()
	for _, op := range w.opBlobs(c.id()) {
		a.box.hide(blobName(op))
	}
	_, err = a.eng.Remove(ctx, c.id()) // c's cutoff falls before its race op
	a.must(err)
	a.box.reveal()
	a.sync()
	if _, _, found := a.account("github", "race"); found {
		t.Fatal("an op past its device's cutoff was applied")
	}
	if !slices.ContainsFunc(a.status().Exposed, func(x Exposure) bool { return x.Record == acct.RecordID }) {
		t.Error("an op sealed under an epoch b held is not listed because a cutoff refused it")
	}
}

func TestExposureIsRecordedWhenThePushFails(t *testing.T) {
	ctx := context.Background()
	_, a, b, c := threeDevices(t)
	acct := c.connect("github", "queued", vault.Credential{AccessToken: githubToken})
	c.box.failPuts = true
	_, _ = c.eng.Push(ctx)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	if _, err := c.eng.Push(ctx); err == nil {
		t.Fatal("the push did not fail")
	}
	if !slices.ContainsFunc(c.status().Exposed, func(x Exposure) bool { return x.Record == acct.RecordID }) {
		t.Error("an op sealed under the removed device's epoch is not listed because its upload failed")
	}
}

func TestOnlyOneOfTwoConcurrentInitsCreatesTheGroup(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a := w.node("a")
	other := a.twin()
	rk, _ := syncrypto.NewRecoveryKey(rand.Reader)
	var second error
	var once sync.Once
	a.eng.beforeInitStore = func() {
		once.Do(func() { _, second = other.eng.Init(ctx, w.folder, rk, func(string) error { return nil }) })
	}
	_, first := a.eng.Init(ctx, w.folder, rk, func(string) error { return nil })
	if second != nil || !errors.Is(first, ErrConfigured) {
		t.Errorf("first init: %v, second init: %v; want the later store to find the group already there", first, second)
	}
}

func TestARemoveRetriedAfterAFailedPublishReportsTheRemoval(t *testing.T) {
	ctx := context.Background()
	w, a, b, _ := threeDevices(t)
	a.box.failPuts = true
	if _, err := a.eng.Remove(ctx, b.id()); err == nil {
		t.Fatal("the publish did not fail")
	}
	a.box.failPuts = false
	removed, err := a.eng.Remove(ctx, b.id())
	if err != nil || removed.Device != b.id() || removed.Epoch != 2 {
		t.Fatalf("retried remove = %+v, %v", removed, err)
	}
	w.changeNamed(membership.Remove) // now in the mailbox
}
