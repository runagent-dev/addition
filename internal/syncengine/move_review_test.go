package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

func newGroupDir(t *testing.T, dst *world) string {
	t.Helper()
	groups, _ := os.ReadDir(dst.folder)
	for _, g := range groups {
		if mailbox.ValidName(g.Name()) {
			return g.Name()
		}
	}
	t.Fatal("no group at the destination")
	return ""
}

func TestAbandonNeedsTheOldMailboxToAnswerBeforeItDeletesAnything(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	a.eng.afterMovedPublished = func() error { return errors.New("crashed after publishing") }
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("the crashed move succeeded")
	}
	a.eng.afterMovedPublished = nil
	group := newGroupDir(t, dst)
	a.box.failGets = true
	if err := a.eng.AbandonMove(ctx, box); err == nil {
		t.Fatal("abandoning went ahead without reading the old mailbox")
	}
	if _, err := os.Stat(filepath.Join(dst.folder, group)); err != nil {
		t.Fatalf("the destination the old group points to was deleted: %v", err)
	}
	a.box.failGets = false
	if _, err := a.eng.ResumeMove(ctx, box); err != nil {
		t.Fatalf("resuming = %v", err)
	}
}

func TestAnExpiredNetworkInviteIsStaleWithoutTheMailbox(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorldOn(t, backendServe)
	a, b := w.node("a"), w.node("b")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.location()))
	w.clock.advance(InviteLifetime + time.Minute)
	stale, err := b.eng.StaleJoin(ctx)
	if err != nil || !stale {
		t.Fatalf("an expired network join = %v, %v; want stale", stale, err)
	}
	b.must(b.eng.AbandonJoin(ctx))
	w.pair(a, b)
	if b.status().Role != RoleMember {
		t.Fatal("a fresh invite did not work after the expired one")
	}
}

func TestResumeAndAbandonOfOneMoveAreSerialised(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	a.box.failPuts = true
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("the interrupted move succeeded")
	}
	a.box.failPuts = false
	twin := a.twin()
	twinBox := &adversary{Mailbox: dst.newBox(), hidden: map[string]bool{}}
	var abandonErr error
	fired := false
	a.box.onPut = func([]byte) error {
		if !fired {
			fired = true
			abandonErr = twin.eng.AbandonMove(ctx, twinBox)
		}
		return nil
	}
	moved, err := a.eng.ResumeMove(ctx, box)
	a.box.onPut = nil
	a.must(err)
	if abandonErr == nil {
		t.Fatal("an abandon ran while the resume was publishing")
	}
	if _, err := os.Stat(filepath.Join(dst.folder, moved.Group)); err != nil {
		t.Fatalf("the moved-to group was deleted: %v", err)
	}
}

func TestARejoinAfterARotationThatFailedHalfwayCompletes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorldOn(t, backendServe)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	dst := w.destination(backendServe)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	b.sync()
	old := b.eng
	b.rebox(dst)
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.box.failPuts = true
	if err := b.eng.RequestJoin(ctx, inv.Code, dst.location()); err == nil {
		t.Fatal("the join whose request failed succeeded")
	}
	b.box.failPuts = false
	ready, err := old.ReadyToRejoin(ctx)
	if err != nil || !ready {
		t.Fatalf("after a rotation that failed halfway the device cannot rejoin: %v, %v", ready, err)
	}
	dst.pair(a, b)
	if st := b.status(); st.Role != RoleMember {
		t.Fatalf("b after retrying = %s", st.Role)
	}
}

// moveWithAStragglerIn is a, b and c; c connects early, a moves, then c, not seeing the move, writes late
// to the old mailbox and b, who sees both, rejoins.
func moveWithAStragglerIn(t *testing.T) (w, dst *world, a, b, c *node, bBefore, cBefore string) {
	ctx := context.Background()
	w = newWorld(t)
	a, b, c = w.node("a"), w.node("b"), w.node("c")
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	c.must(c.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-c", ClientSecret: clientSecretA}))
	c.connect("github", "early", vault.Credential{AccessToken: githubToken})
	c.sync()
	a.sync()
	b.sync()
	dst = w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	c.box.hide(w.changeNamed(membership.Move))
	c.connect("github", "late", vault.Credential{AccessToken: githubToken})
	c.sync()
	b.sync()
	bBefore, cBefore = b.id(), c.id()
	b.rebox(dst)
	dst.pair(a, b)
	b.sync()
	a.sync()
	return w, dst, a, b, c, bBefore, cBefore
}

func TestARejoinKeepsWhatTheNewGroupCarriesAndAlwaysRotates(t *testing.T) {
	t.Parallel()
	_, _, a, b, _, bBefore, _ := moveWithAStragglerIn(t)
	if b.id() == bBefore {
		t.Error("a device rejoined a moved group under its old id")
	}
	if _, _, found := b.account("github", "late"); found {
		t.Error("a write only the old mailbox took after the move still counts on a rejoined device")
	}
	if _, _, found := b.account("github", "early"); !found {
		t.Error("the seed lost an early write")
	}
	if a.state() != b.state() {
		t.Errorf("a and b differ after the rejoin:\n%s\n---\n%s", a.state(), b.state())
	}
	if st := b.status(); st.LeftBehind == 0 {
		t.Error("status does not say a write was left behind in the old group")
	}
}

func TestRemovalListsInTheNewGroupNameOnlyItsOwnOps(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	_, dst, a, _, _, _, cBefore := moveWithAStragglerIn(t)
	d := dst.node("d")
	dst.pair(a, d)
	_, err := a.eng.Remove(ctx, d.id())
	a.must(err)
	st := a.status()
	if len(st.Removals) != 1 {
		t.Fatalf("removals = %+v", st.Removals)
	}
	readable, err := a.eng.Readable(ctx, st.Removals[0])
	a.must(err)
	for key, refs := range readable.Clients {
		if slices.ContainsFunc(refs, func(r OpRef) bool { return r.Author == cBefore }) {
			t.Errorf("client %q is listed by an op of the old group: %v", key, refs)
		}
	}
}

func TestAMovedGroupTakesNoNewOps(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	old := w.group(a)
	dst := w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	b.sync()
	c.sync()
	before := c.state()
	res, keys, _ := b.keys()
	head := res.Head()
	if head.Moved == nil {
		t.Fatal("b did not see the move")
	}
	mine := w.opBlobs(b.id())
	seq, prev := int64(1), ""
	if len(mine) > 0 {
		last := mine[len(mine)-1].Header.Header
		seq, prev = last.Seq+1, last.Hash()
	}
	w.put(old, b.forgeOp(seq, prev, head, keys[head.Epoch], connectionBody(b.id(), w.clock.Now().UnixMilli(), b.id(), "after-move")))
	c.sync()
	if c.state() != before {
		t.Fatalf("an op signed after the move was applied:\n%s", c.state())
	}
}

func TestADevicePendingWhenTheGroupMovedIsToldToGetANewInvite(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.location()))
	_, err = a.eng.Enroll(ctx, b.id())
	a.must(err)
	dst := w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	stale, err := b.eng.StaleJoin(ctx)
	if err != nil || !stale {
		t.Fatalf("a pending join of a moved group = %v, %v; want stale", stale, err)
	}
}

func TestAMovePlanStaysUntilTheSeedIsUploaded(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.connect("github", "base", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	box := &adversary{Mailbox: dst.newBox(), hidden: map[string]bool{}}
	puts := 0
	box.onPut = func([]byte) error {
		if puts++; puts > 1 { // the create goes through, the seed does not
			return errors.New("connection reset")
		}
		return nil
	}
	rk, _ := syncrypto.NewRecoveryKey(rand.Reader)
	if _, err := a.eng.Move(ctx, box, dst.location(), rk, func(string) error { return nil }); err == nil {
		t.Fatal("a move whose seed upload failed succeeded")
	}
	if st := a.status(); st.MovePending == "" {
		t.Fatal("the move plan was dropped before the seed was uploaded")
	}
	box.onPut = nil
	moved, err := a.eng.ResumeMove(ctx, box)
	a.must(err)
	if len(dst.opBlobs(moved.Device)) == 0 {
		t.Fatal("resuming did not upload the seed")
	}
	if st := a.status(); st.MovePending != "" {
		t.Fatalf("the plan outlived the finished move: %+v", st)
	}
}
