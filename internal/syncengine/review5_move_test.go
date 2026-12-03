package syncengine

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestAPublishedMoveIsNeverDeletedEvenIfTheOldGroupWasTakenOverSince(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, abandon := range []bool{false, true} {
		w := newWorld(t)
		a, b := w.node("a"), w.node("b")
		rk := a.init()
		w.pair(a, b)
		dst := w.destination(backendFolder)
		a.eng.afterMovedPublished = func() error { return errors.New("crashed before recording it") }
		_, box, err := a.move(dst)
		if err == nil {
			t.Fatal("the crashed move succeeded")
		}
		a.eng.afterMovedPublished = nil
		group := newGroupDir(t, dst)
		b.sync()
		b.must(b.eng.Take(ctx, rk)) // the old group is taken over after its move
		a.sync()
		if abandon {
			err = a.eng.AbandonMove(ctx, box)
		} else {
			_, err = a.eng.ResumeMove(ctx, box)
		}
		if !errors.Is(err, ErrMoveOverruled) {
			t.Fatalf("abandon=%v: = %v", abandon, err)
		}
		if _, err := os.Stat(filepath.Join(dst.folder, group)); err != nil {
			t.Fatalf("abandon=%v: the group the old one points to was deleted: %v", abandon, err)
		}
		if st := a.status(); st.MovePending != "" {
			t.Fatalf("abandon=%v: the plan stayed", abandon)
		}
	}
}

func TestARejoiningDeviceKeepsTheOldGroupsRemovals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.connect("github", "base", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	_, err := a.eng.Remove(ctx, c.id())
	a.must(err)
	b.sync()
	dst := w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	b.sync()
	b.rebox(dst)
	dst.pair(a, b)
	past := b.status().PastRemovals
	if len(past) != 1 || !slices.Contains(past[0].Devices, c.id()) || len(past[0].Readable.Connections) == 0 {
		t.Fatalf("b's past removals = %+v", past)
	}
}

func TestADeviceOfflineThroughTwoMovesJoinsTheCurrentGroup(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	mid := w.destination(backendFolder)
	_, box, err := a.move(mid)
	a.must(err)
	a.box = box
	current := w.destination(backendFolder)
	_, box, err = a.move(current)
	a.must(err)
	a.box = box
	b.sync() // b reads only the first move
	b.rebox(current)
	current.pair(a, b)
	if st := b.status(); st.Role != RoleMember || st.Group != w.group(a) {
		t.Fatalf("b after joining the current group = %+v", st)
	}
}

func TestAPushThatFindsAMoveSendsNothingSealedBefore(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.connect("github", "sealed", vault.Credential{AccessToken: githubToken})
	b.box.failPuts = true
	if _, err := b.eng.Push(ctx); err == nil {
		t.Fatal("the failed upload succeeded")
	}
	b.box.failPuts = false
	before := len(w.opBlobs(b.id()))
	dst := w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	b.box.hide(w.changeNamed(membership.Move))
	twin := b.twin()
	b.eng.beforeSeal = func() { twin.sync() }
	if _, err := b.eng.Push(ctx); err != nil {
		t.Fatal(err)
	}
	if got := len(w.opBlobs(b.id())); got != before {
		t.Fatalf("a push that found the move sent %d ops to the old mailbox", got-before)
	}
}
