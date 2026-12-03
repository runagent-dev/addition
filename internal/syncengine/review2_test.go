package syncengine

import (
	"context"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// connectionWith is a connection op body for record with an explicit connection id.
func connectionWith(origin string, wall int64, record, connection, alias string) vault.OpBody {
	fields := []byte(`{"provider":"github","alias":"` + alias + `","connection_id":"` + connection + `","identity":"x","subject":"s","scopes":[],"status":"active","credential":{"kind":"oauth2","token_type":"Bearer","access_token":"gho_forged"}}`)
	return vault.OpBody{Version: vault.OpVersion, HLC: vault.HLC{Wall: wall}, Origin: origin, Record: record, Kind: vault.OpConnection, Fields: fields}
}

// forks has b sign two different ops at its next seq and returns them.
func forks(t *testing.T, w *world, b *node, x, y vault.OpBody) ([]byte, []byte) {
	t.Helper()
	seq, prev := int64(1), ""
	if ops := w.opBlobs(b.id()); len(ops) > 0 {
		last := ops[len(ops)-1].Header.Header
		seq, prev = last.Seq+1, last.Hash()
	}
	res, keys, _ := b.keys()
	head := res.Head()
	return b.forgeOp(seq, prev, head, keys[head.Epoch], x), b.forgeOp(seq, prev, head, keys[head.Epoch], y)
}

func TestAForkACutoffLaterPinsIsAppliedOnAReaderThatTookNeither(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t) // b has written nothing: the forks are its first op
	now := w.clock.Now().UnixMilli()
	x, y := forks(t, w, b, connectionBody(b.id(), now, "00000000-0000-4000-8000-0000000000a1", "xfork"),
		connectionBody(b.id(), now, "00000000-0000-4000-8000-0000000000b2", "yfork"))
	a.box.hide(nameOf(y))
	w.put(w.group(a), x)
	w.put(w.group(a), y)
	a.sync()
	c.sync() // c sees both forks: proof, and takes neither
	if _, _, found := c.account("github", "xfork"); found {
		t.Fatal("c took a fork of an equivocating device")
	}
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.sync()
	if _, _, found := c.account("github", "xfork"); !found || a.state() != c.state() {
		t.Errorf("the pinned fork was not applied:\n%s\n---\n%s", c.state(), a.state())
	}
}

func TestAMergeRechecksTheCutoffUnderTheWriterLock(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	a.box.hideAll = true
	b.connect("github", "late", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.box.reveal()
	for _, op := range w.opBlobs(b.id()) {
		a.box.hide(blobName(op))
	}
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.box.hide(w.changeNamed(membership.Remove))
	other := c.twin()
	var once sync.Once
	c.eng.beforeMerge = func() { once.Do(func() { other.sync() }) }
	if _, err := c.eng.Pull(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, found := c.account("github", "late"); found {
		t.Error("an op past a cutoff another process enforced meanwhile was merged")
	}
}

func TestAPushSealsUnderTheEpochCurrentWhenItHoldsTheLock(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	c.connect("github", "queued", vault.Credential{AccessToken: githubToken})
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.box.hide(w.changeNamed(membership.Remove))
	other := c.twin()
	var once sync.Once
	c.eng.beforeSeal = func() {
		once.Do(func() {
			if _, err := other.eng.Pull(ctx); err != nil {
				t.Error(err)
			}
		})
	}
	if _, err := c.eng.Push(ctx); err != nil {
		t.Fatal(err)
	}
	ops := w.opBlobs(c.id())
	if epoch := ops[len(ops)-1].Header.Header.Epoch; epoch != 2 {
		t.Errorf("sealed under epoch %d though another process had moved to 2", epoch)
	}
}

func TestAPushEnforcesANewCutoffEvenWhenItsUploadFails(t *testing.T) {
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
	c.box.hide(w.changeNamed(membership.Create)) // c will try to publish it, and fail
	c.box.failPuts = true
	if _, err := c.eng.Push(ctx); err == nil {
		t.Fatal("the failed upload was not reported")
	}
	if _, _, found := c.account("github", "late"); found {
		t.Error("a failed upload left a known cutoff unenforced")
	}
}

func TestARejoinRepublishesAgainstTheCurrentCutoff(t *testing.T) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKey(t)
	b.connect("github", "k1", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	c.sync()
	c.box.hideAll = true // c goes offline knowing b up to k1
	b.connect("github", "k2", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	b.box.hide(w.changeNamed(membership.Remove))
	b.connect("github", "k3", vault.Credential{AccessToken: githubToken})
	b.sync() // uploaded past its cutoff, without knowing
	b.box.reveal()
	b.box.hidden = map[string]bool{}
	w.pair(a, b) // rejoins, republishing k3
	b.sync()
	c.must(c.eng.take(ctx, mustConfig(t, c), rk)) // a lower cutoff for b's old id
	c.box.reveal()
	c.sync()
	b.sync()
	w.pair(c, b)
	b.sync()
	c.sync()
	for _, alias := range []string{"k1", "k2", "k3"} {
		if _, _, found := c.account("github", alias); !found {
			t.Errorf("github:%s did not come back after the rejoin", alias)
		}
	}
}

func TestThePinnedOpIsBoundToItsRecordAfterTheLosingBranchIsDropped(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	b.connect("github", "bee", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	c.sync()
	const connection = "00000000-0000-4000-8000-0000000c0c0c"
	now := w.clock.Now().UnixMilli()
	x, y := forks(t, w, b, connectionWith(b.id(), now, "00000000-0000-4000-8000-0000000000a1", connection, "xalias"),
		connectionWith(b.id(), now, "00000000-0000-4000-8000-0000000000b2", connection, "yalias"))
	a.box.hide(nameOf(y))
	c.box.hide(nameOf(x))
	w.put(w.group(a), x)
	w.put(w.group(a), y)
	a.sync()
	c.sync()
	if _, _, found := c.account("github", "yalias"); !found {
		t.Fatal("c did not take the fork it was shown")
	}
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.box.reveal()
	c.sync()
	c.sync()
	if _, _, found := c.account("github", "xalias"); !found {
		t.Error("the pinned op was refused for a connection id only the dropped fork had bound")
	}
}

func TestProofsAreCappedAndKeptOnlyForConfirmedMembers(t *testing.T) {
	ctx := context.Background()
	w, a, b, _ := threeDevices(t)
	b.connect("github", "bee", vault.Credential{AccessToken: githubToken})
	b.sync()
	ops := w.opBlobs(b.id())
	last := ops[len(ops)-1].Header.Header
	res, keys, _ := b.keys()
	head := res.Head()
	group := w.group(a)
	for i := int64(1); i <= 12; i++ {
		for _, wall := range []int64{1, 2} {
			w.put(group, b.forgeOp(last.Seq+i, strings64("a"), head, keys[head.Epoch], defaultBody(b.id(), wall, b.id())))
		}
	}
	p := w.node("p")
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	p.must(p.eng.RequestJoin(ctx, inv.Code, w.folder))
	_, err = a.eng.Enroll(ctx, p.id())
	a.must(err)
	_, _, err = p.eng.MyPairing(ctx)
	p.must(err)
	pres, _, _ := p.keys()
	for i := int64(1); i <= 4; i++ {
		for _, wall := range []int64{1, 2} {
			w.put(group, p.forgeOp(i, prevFor(i), pres.Head(), keys[head.Epoch], defaultBody(p.id(), wall, p.id())))
		}
	}
	a.sync()
	proofs, err := a.eng.proofs(ctx)
	a.must(err)
	perDevice := map[string]int{}
	for _, pr := range proofs {
		perDevice[pr.Device]++
	}
	if perDevice[p.id()] != 0 {
		t.Errorf("a pending device's headers produced %d proofs", perDevice[p.id()])
	}
	if perDevice[b.id()] == 0 || perDevice[b.id()] > maxProofsPerDevice {
		t.Errorf("b has %d proofs, want between 1 and %d", perDevice[b.id()], maxProofsPerDevice)
	}
}

func TestAnInterruptedRecoveryResumesWhenRunAgain(t *testing.T) {
	ctx := context.Background()
	w, a, _, _, rk := threeWithKey(t)
	group := w.group(a)
	r := w.node("r")
	r.box.failPuts = true
	if err := r.eng.Recover(ctx, rk, group, w.folder); err == nil {
		t.Fatal("a recovery whose takeover could not be published succeeded")
	}
	r.box.failPuts = false
	r.must(r.eng.Recover(ctx, rk, group, w.folder))
	if st := r.status(); st.Role != RolePrimary || st.Takeovers != 1 {
		t.Errorf("after resuming: role %s, %d takeovers", st.Role, st.Takeovers)
	}
	if _, _, found := r.account("github", "base"); !found {
		t.Error("the resumed recovery lost the group's accounts")
	}
}
