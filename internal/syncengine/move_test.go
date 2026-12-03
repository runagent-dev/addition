package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// destination is a second, empty mailbox on the same clock: where a group moves.
func (w *world) destination(backend string) *world {
	w.t.Helper()
	d := &world{t: w.t, folder: w.t.TempDir(), clock: w.clock}
	if backend == backendServe {
		d.serve = startMailboxNet(w.t, d.folder, w.clock.Now)
	}
	return d
}

// rebox points n at another world's mailbox, as a command run with that mailbox would.
func (n *node) rebox(w *world) {
	n.box = &adversary{Mailbox: w.newBox(), hidden: map[string]bool{}}
	n.eng = New(Options{Store: n.store, Mailbox: n.box, Rotates: rotation, Now: n.w.clock.Now, Random: rand.Reader})
}

func (n *node) move(to *world) (Moved, *adversary, error) {
	n.w.t.Helper()
	rk, err := syncrypto.NewRecoveryKey(rand.Reader)
	n.must(err)
	box := &adversary{Mailbox: to.newBox(), hidden: map[string]bool{}}
	shown := ""
	moved, err := n.eng.Move(context.Background(), box, to.location(), rk, func(group string) error { shown = group; return nil })
	if err == nil && shown != moved.Group {
		n.w.t.Fatalf("the new recovery kit showed group %q, the move made %q", shown, moved.Group)
	}
	return moved, box, err
}

func TestSyncMoveWithAnOfflineWriterThatRejoins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.connect("github", "base", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	old := w.group(a)

	b.box.hideAll = true // offline: b writes and cannot reach the mailbox
	b.connect("clickup", "main", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})

	dst := w.destination(backendServe)
	moved, box, err := a.move(dst)
	a.must(err)
	a.box = box
	if moved.Group == old || w.group(a) != moved.Group {
		t.Fatalf("a's group after the move = %s (moved %s, old %s)", w.group(a), moved.Group, old)
	}
	if st := a.status(); st.Role != RolePrimary || len(st.Devices) != 1 {
		t.Fatalf("a after the move = %+v", st)
	}
	if _, _, found := a.account("github", "base"); !found {
		t.Fatal("the move lost a's accounts")
	}

	b.box.reveal()
	before := len(w.opBlobs(b.id()))
	b.sync()
	st := b.status()
	if st.Role != RoleMoved || st.Moved == nil || st.Moved.Group != moved.Group || st.Moved.Mailbox != dst.location() {
		t.Fatalf("b after reading the move = %+v (moved %+v)", st, st.Moved)
	}
	if got := len(w.opBlobs(b.id())); got != before {
		t.Fatalf("b wrote %d ops to the old mailbox after the move", got-before)
	}
	if _, _, found := b.account("clickup", "main"); !found {
		t.Fatal("b lost its own offline write")
	}

	b.rebox(dst)
	dst.pair(a, b)
	b.sync()
	a.sync()
	if _, cred, found := a.account("clickup", "main"); !found || cred.AccessToken != clickupToken {
		t.Fatal("the offline writer's change did not reach the new group")
	}
	if a.state() != b.state() {
		t.Fatalf("after rejoining a and b differ:\n%s\n---\n%s", a.state(), b.state())
	}
	if st := b.status(); st.Role != RoleMember || st.Group != moved.Group || len(st.Misbehaving) != 0 {
		t.Fatalf("b after rejoining = %+v", st)
	}
}

func TestAMoveInterruptedBeforeTheMovedChangeResumes(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	old := w.group(a)
	dst := w.destination(backendFolder)

	a.box.failPuts = true // the old mailbox refuses the moved change
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("a move whose moved change failed reported success")
	}
	a.box.failPuts = false
	if w.group(a) != old || a.status().Role != RolePrimary {
		t.Fatal("an unfinished move changed the live group")
	}
	if _, err := a.eng.Invite(ctx); !errors.Is(err, ErrMoveInProgress) {
		t.Fatalf("membership changed during an unfinished move: %v", err)
	}
	if _, _, err := a.move(dst); !errors.Is(err, ErrMoveInProgress) {
		t.Fatalf("a second move during an unfinished one = %v", err)
	}
	b.connect("github", "during", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	if _, _, found := a.account("github", "during"); !found {
		t.Fatal("the old group stopped being live before the moved change")
	}

	moved, err := a.eng.ResumeMove(ctx, box)
	a.must(err)
	a.box = box
	if w.group(a) != moved.Group {
		t.Fatal("resuming did not finish the move")
	}
	if _, _, found := a.account("github", "during"); !found {
		t.Fatal("the new group lacks a write made while the move waited")
	}
	b.sync()
	if st := b.status(); st.Role != RoleMoved {
		t.Fatalf("b after the resumed move = %s", st.Role)
	}
	if err := a.eng.AbandonMove(ctx, box); !errors.Is(err, ErrNoMove) {
		t.Fatalf("abandoning a finished move = %v", err)
	}
}

func TestAMoveInterruptedBeforeTheMovedChangeAbandons(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	old := w.group(a)
	dst := w.destination(backendFolder)

	a.box.failPuts = true
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("the interrupted move succeeded")
	}
	a.box.failPuts = false
	groups, _ := os.ReadDir(dst.folder)
	if len(groups) != 1 {
		t.Fatalf("the unpublished new group is not at the destination: %v", groups)
	}
	newGroup := groups[0].Name()
	a.must(a.eng.AbandonMove(ctx, box))
	if _, err := os.Stat(filepath.Join(dst.folder, newGroup)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("abandoning left the new group behind: %v", err)
	}
	if w.group(a) != old {
		t.Fatal("abandoning changed the group")
	}
	if _, err := a.eng.Invite(ctx); err != nil {
		t.Fatalf("membership is still blocked after abandoning: %v", err)
	}
	b.sync()
	if st := b.status(); st.Role != RoleMember {
		t.Fatalf("b after the abandoned move = %s", st.Role)
	}
	if _, _, err := a.move(dst); err != nil {
		t.Fatalf("a new move after abandoning = %v", err)
	}
}

func TestAMoveCannotBeAbandonedOnceTheMovedChangeIsOut(t *testing.T) {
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
	if err := a.eng.AbandonMove(ctx, box); !errors.Is(err, ErrMovePublished) {
		t.Fatalf("abandoning a published move = %v", err)
	}
	moved, err := a.eng.ResumeMove(ctx, box)
	a.must(err)
	if w.group(a) != moved.Group {
		t.Fatal("resuming after the moved change did not switch the group")
	}
	b.sync()
	if b.status().Role != RoleMoved {
		t.Fatal("b did not see the move")
	}
}
