package syncengine

import (
	"context"
	"errors"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// blobName is the mailbox name of an op blob.
func blobName(op OpBlob) string { return nameOf(encode(op)) }

func TestOpsOfAVoidedBranchAreRebuiltAwayWhenTheWinnerArrives(t *testing.T) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKey(t)
	c.box.hideAll = true
	b.must(b.eng.Take(ctx, rk)) // takeover 1: a and c removed on b's branch
	w.pair(b, a)                // a rejoins on b's branch, with a new id
	a.connect("github", "branch", vault.Credential{AccessToken: githubToken})
	a.sync()
	b.sync()
	if _, _, found := b.account("github", "branch"); !found {
		t.Fatal("b did not apply the op of a device on its branch")
	}
	c.must(c.eng.take(ctx, mustConfig(t, c), rk)) // c, offline, takes over twice: number 2 wins
	c.must(c.eng.take(ctx, mustConfig(t, c), rk))
	c.box.reveal()
	c.sync()
	b.sync()
	if b.status().Role != RoleRemoved {
		t.Fatal("the losing branch is still followed")
	}
	if _, _, found := b.account("github", "branch"); found {
		t.Error("an op sealed on a voided branch still counts")
	}
	fresh := w.node("fresh")
	w.pair(c, fresh)
	if _, _, found := fresh.account("github", "branch"); found {
		t.Error("a fresh device holds the voided op")
	}
}

// equivocate has b write one op seen by a and a twin at the same seq seen only by c; it returns the
// real op's blob and the twin's name.
func equivocate(t *testing.T, w *world, a, b, c *node) (OpBlob, string) {
	t.Helper()
	b.connect("github", "real", vault.Credential{AccessToken: githubToken})
	ops := w.opBlobs(b.id())
	before := len(ops)
	b.box.hideAll = true
	b.must(b.store.SetDefaultAccount(context.Background(), "github", "real"))
	b.box.reveal()
	b.sync()
	ops = w.opBlobs(b.id())
	real := ops[len(ops)-1]
	if len(ops) == before {
		t.Fatal("no new op")
	}
	h := real.Header.Header
	res, keys, _ := b.keys()
	at, _ := res.At(h.MHash)
	record := "00000000-0000-4000-8000-00000000f00d"
	twin := b.forgeOp(h.Seq, h.Prev, at, keys[at.Epoch], connectionBody(b.id(), h.Seq+w.clock.Now().UnixMilli(), record, "forged"))
	twinName := nameOf(twin)
	c.box.hide(blobName(real))
	a.box.hide(twinName)
	w.put(w.group(a), twin)
	return real, twinName
}

func TestACutoffWithItsTipWithheldKeepsADivergentPrefixUnapplied(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	real, _ := equivocate(t, w, a, b, c)
	c.sync()
	if _, _, found := c.account("github", "forged"); !found {
		t.Fatal("c did not apply the twin it was shown")
	}
	b.connect("github", "more", vault.Credential{AccessToken: githubToken}) // the real chain grows past the twin
	b.sync()
	for _, op := range w.opBlobs(b.id()) {
		if op.Header.Header.Seq > real.Header.Header.Seq {
			c.box.hide(blobName(op))
		}
	}
	a.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.sync() // the pinned tip is still withheld
	if _, _, found := c.account("github", "forged"); found {
		t.Error("a prefix off the pinned chain still counts while the tip is withheld")
	}
	c.box.reveal()
	c.sync()
	if a.state() != c.state() {
		t.Errorf("once the tip arrived c differs from a:\n%s\n---\n%s", c.state(), a.state())
	}
}

func TestThePinnedBranchReplacesTheBranchADeviceHeld(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	equivocate(t, w, a, b, c)
	c.sync()
	a.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.box.reveal()
	c.sync()
	c.sync()
	if a.state() != c.state() {
		t.Errorf("c kept its own branch over the pinned one:\n%s\n---\n%s", c.state(), a.state())
	}
}

func TestACutoffTipArrivingBeforeAnIntermediateOpWaitsForIt(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	c.box.hideAll = true
	b.connect("github", "one", vault.Credential{AccessToken: githubToken})
	b.connect("github", "two", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	ops := w.opBlobs(b.id())
	c.box.reveal()
	c.box.hide(blobName(ops[len(ops)-2]))
	c.sync()
	c.box.reveal()
	c.sync()
	if a.state() != c.state() {
		t.Errorf("ops below a hole were refused for good:\n%s\n---\n%s", c.state(), a.state())
	}
}

func TestTwoConflictingLowerHeadersAreCaughtAfterAHigherOne(t *testing.T) {
	w, _, b, c := threeDevices(t)
	c.box.hideAll = true
	for _, alias := range []string{"one", "two"} {
		b.connect("github", alias, vault.Credential{AccessToken: githubToken})
	}
	b.sync()
	ops := w.opBlobs(b.id())
	last := ops[len(ops)-1]
	first := ops[0].Header.Header
	res, keys, _ := b.keys()
	at, _ := res.At(first.MHash)
	twinA := b.forgeOp(first.Seq, first.Prev, at, keys[at.Epoch], defaultBody(b.id(), 1, b.id()))
	twinB := b.forgeOp(first.Seq, first.Prev, at, keys[at.Epoch], defaultBody(b.id(), 2, b.id()))
	group := w.group(b)
	c.box.reveal()
	for _, op := range ops {
		c.box.hide(blobName(op))
	}
	c.box.hidden[blobName(last)] = false
	c.box.hide(nameOf(twinA), nameOf(twinB))
	w.put(group, twinA)
	w.put(group, twinB)
	c.sync() // sees only the highest header
	c.box.reveal()
	for _, op := range ops {
		c.box.hide(blobName(op))
	}
	c.sync()
	found := false
	for _, m := range c.status().Misbehaving {
		found = found || m == b.id()
	}
	if !found {
		t.Error("two different headers at one lower seq went unnoticed")
	}
}

func TestConfirmAndAcceptBindToTheEnrollmentWhoseWordsWereShown(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.folder))
	shown, err := a.eng.Enroll(ctx, b.id())
	a.must(err)
	mine, _, err := b.eng.MyPairing(ctx)
	b.must(err)
	if shown.Enroll == "" || mine.Enroll != shown.Enroll {
		t.Fatal("the pairing does not name its enrollment")
	}
	if err := b.eng.Accept(ctx, strings64("e")); !errors.Is(err, ErrPairingChanged) {
		t.Errorf("accept of another enrollment: %v", err)
	}
	b.must(b.eng.Accept(ctx, mine.Enroll))
	if err := a.eng.Confirm(ctx, b.id(), strings64("e")); !errors.Is(err, ErrPairingChanged) {
		t.Errorf("confirm of another enrollment: %v", err)
	}
	a.must(a.eng.Confirm(ctx, b.id(), shown.Enroll))
}

func TestADeviceOnlyAVoidedBranchKnewRejoinsWithANewID(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	rk := a.init()
	w.pair(a, c)
	c.box.hideAll = true
	w.pair(a, b) // b exists only on a's branch
	b.connect("github", "bee", vault.Credential{AccessToken: githubToken})
	b.sync()
	old := b.id()
	c.must(c.eng.take(ctx, mustConfig(t, c), rk))
	c.box.reveal()
	c.sync()
	b.sync()
	w.pair(c, b)
	if b.id() == old {
		t.Error("a device the winning line never listed rejoined with an id its old ops already used")
	}
	c.sync()
	if _, _, found := c.account("github", "bee"); !found {
		t.Error("the rejoined device's write did not arrive")
	}
}

func TestAPushThatLearnsARemovalRebuildsBeforeTheNextRead(t *testing.T) {
	ctx := context.Background()
	_, a, b, c := threeDevices(t)
	b.connect("github", "late", vault.Credential{AccessToken: githubToken})
	b.sync()
	c.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	if _, err := c.eng.Push(ctx); err != nil {
		t.Fatal(err)
	}
	if _, _, found := c.account("github", "late"); found {
		t.Error("an account read after a push used an op a known cutoff refuses")
	}
}

var _ = membership.RecoveryID
