package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestAPullThatMissesAListedBlobSaysSoAndAMoveWaitsForAWholeOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	b.connect("github", "missed", vault.Credential{AccessToken: githubToken})
	b.sync()
	mine := w.opBlobs(b.id())
	a.box.failGet = map[string]bool{nameOf(encode(mine[len(mine)-1])): true}
	if _, err := a.eng.Pull(ctx); !errors.Is(err, ErrIncomplete) {
		t.Fatalf("a pull that could not fetch a listed blob = %v", err)
	}
	if _, _, err := a.move(w.destination(backendFolder)); err == nil {
		t.Fatal("a move went ahead on an incomplete pull of the old group")
	}
	if st := a.status(); st.MovePending != "" || st.Group != w.group(b) {
		t.Fatalf("the refused move left %+v", st)
	}
	a.box.failGet = nil
	a.sync()
	if _, _, found := a.account("github", "missed"); !found {
		t.Fatal("the blob did not arrive once the mailbox handed it over")
	}
}

// finishPairing runs enroll, accept and confirm after the joiner's request is in.
func finishPairing(t *testing.T, primary, joiner *node) {
	t.Helper()
	ctx := context.Background()
	enrolled, err := primary.eng.Enroll(ctx, joiner.id())
	primary.must(err)
	mine, _, err := joiner.eng.MyPairing(ctx)
	joiner.must(err)
	joiner.must(joiner.eng.Accept(ctx, mine.Enroll))
	primary.must(primary.eng.Confirm(ctx, joiner.id(), enrolled.Enroll))
	joiner.sync()
	primary.sync()
}

func TestARejoinWhoseAnswerWasLostResendsTheSameRequest(t *testing.T) {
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
	b.rebox(dst)
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.box.lostAcks = 1
	if err := b.eng.RequestJoin(ctx, inv.Code, dst.location()); err == nil {
		t.Fatal("a join whose answer was lost succeeded")
	}
	b.must(b.eng.RequestJoin(ctx, inv.Code, dst.location()))
	finishPairing(t, a, b)
	if st := b.status(); st.Role != RoleMember {
		t.Fatalf("b after the retried join = %s", st.Role)
	}
}

func TestAMoveATakeoverWentAheadOfIsClearedOnResume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	rk := a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	a.box.failPuts = true
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("the interrupted move succeeded")
	}
	a.box.failPuts = false
	b.must(b.eng.Take(ctx, rk))
	if _, err := a.eng.ResumeMove(ctx, box); !errors.Is(err, ErrMoveSuperseded) {
		t.Fatalf("resuming a move a takeover went ahead of = %v", err)
	}
	if st := a.status(); st.MovePending != "" {
		t.Fatalf("the superseded plan stayed: %+v", st)
	}
	if err := a.eng.AbandonMove(ctx, box); !errors.Is(err, ErrNoMove) {
		t.Fatalf("after the superseded move = %v", err)
	}
}

func TestResumingASeedSkipsWhatWasAcknowledgedAndWaitsOutARateLimit(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	for _, alias := range []string{"one", "two", "three", "four"} {
		a.connect("github", alias, vault.Credential{AccessToken: githubToken})
	}
	a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	box := &adversary{Mailbox: dst.newBox(), hidden: map[string]bool{}}
	puts := 0
	box.onPut = func([]byte) error {
		if puts++; puts > 4 { // the create and three seed ops go through
			return errors.New("connection reset")
		}
		return nil
	}
	rk, _ := syncrypto.NewRecoveryKey(rand.Reader)
	if _, err := a.eng.Move(ctx, box, dst.location(), rk, func(string) error { return nil }); err == nil {
		t.Fatal("the seed upload that failed succeeded")
	}
	box.gets = 0
	busy := 1
	box.onPut = func([]byte) error {
		if busy > 0 {
			busy--
			return mailbox.ErrBusy
		}
		return nil
	}
	if _, err := a.eng.ResumeMove(ctx, box); err != nil {
		t.Fatalf("resuming past a rate limit = %v", err)
	}
	if box.gets > 2 {
		t.Fatalf("resuming fetched %d blobs back: it re-reads what the mailbox already acknowledged", box.gets)
	}
}

func TestAPushThatFindsAMoveUnderTheLockSealsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	old := w.group(a)
	dst := w.destination(backendFolder)
	_, box, err := a.move(dst)
	a.must(err)
	a.box = box
	b.box.hide(w.changeNamed(membership.Move))
	twin := b.twin()
	b.eng.beforeSeal = func() { twin.sync() }
	b.connect("github", "racing", vault.Credential{AccessToken: githubToken})
	if _, err := b.eng.Push(ctx); err != nil {
		t.Fatal(err)
	}
	movedHash := ""
	for _, data := range w.blobs() {
		if c, err := parseChangeBlob(data); err == nil && c.Kind == membership.Move {
			movedHash = c.Hash()
		}
	}
	for _, op := range w.opBlobs(b.id()) {
		if op.Header.Header.Group == old && op.Header.Header.MHash == movedHash {
			t.Fatal("an op was sealed on the move change")
		}
	}
}

func TestLeftBehindForgetsWhatItsWriterRepublished(t *testing.T) {
	t.Parallel()
	_, dst, a, b, c, _, _ := moveWithAStragglerIn(t)
	if b.status().LeftBehind == 0 {
		t.Fatal("nothing was left behind to begin with")
	}
	c.box.reveal()
	c.sync() // c learns of the move
	c.rebox(dst)
	dst.pair(a, c)
	c.sync()
	b.sync()
	if n := b.status().LeftBehind; n != 0 {
		t.Fatalf("left_behind = %d after its writer re-published it", n)
	}
	if _, _, found := b.account("github", "late"); !found {
		t.Fatal("the re-published write did not arrive")
	}
}

func TestAMoveRightAfterATakeoverKeepsWhatTheEvictedDevicesCouldRead(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.must(a.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: clientSecretA}))
	a.connect("gmail", "work", gmailCred())
	rk := a.init()
	w.pair(a, b)
	w.pair(a, c)
	b.sync()
	b.must(b.eng.Take(ctx, rk))
	dst := w.destination(backendFolder)
	_, box, err := b.move(dst)
	b.must(err)
	b.box = box
	b.sync()
	st := b.status()
	if len(st.Removals) != 0 || len(st.PastRemovals) != 1 {
		t.Fatalf("removals %+v, past removals %+v", st.Removals, st.PastRemovals)
	}
	past := st.PastRemovals[0]
	if !slices.Contains(past.Devices, a.id()) || !slices.Contains(past.Devices, c.id()) || len(past.Readable.Connections) == 0 {
		t.Fatalf("the takeover's removal was not kept: %+v", past)
	}
	if fps := past.Readable.ClientSecrets["google\x00client-a"]; !slices.Contains(fps, ClientFingerprint("client-a", clientSecretA)) {
		t.Fatalf("the exposed client secret's fingerprint was not kept: %v", past.Readable.ClientSecrets)
	}
}

func TestAbandonNeedsTheOldMailboxToShowTheGroup(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorldOn(t, backendServe)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	dst := w.destination(backendFolder)
	a.box.failPuts = true
	_, box, err := a.move(dst)
	if err == nil {
		t.Fatal("the interrupted move succeeded")
	}
	group := newGroupDir(t, dst)
	empty := startMailboxNet(t, t.TempDir(), w.clock.Now) // answers 404 for the old group
	a.box = &adversary{Mailbox: empty.client(t), hidden: map[string]bool{}}
	a.eng = New(Options{Store: a.store, Mailbox: a.box, Rotates: rotation, Now: w.clock.Now, Random: rand.Reader})
	if err := a.eng.AbandonMove(ctx, box); err == nil {
		t.Fatal("abandoning went ahead on a mailbox that does not show the old group")
	}
	if _, err := os.Stat(filepath.Join(dst.folder, group)); err != nil {
		t.Fatalf("the new group was deleted: %v", err)
	}
}

func TestASeedATakeoverCutOffIsReportedNotTakenForDone(t *testing.T) {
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
		if puts++; puts > 1 {
			return errors.New("connection reset")
		}
		return nil
	}
	rk, _ := syncrypto.NewRecoveryKey(rand.Reader)
	moved, err := a.eng.Move(ctx, box, dst.location(), rk, func(string) error { return nil })
	if err == nil {
		t.Fatal("the seed upload that failed succeeded")
	}
	newGroup := newGroupDir(t, dst)
	r := dst.node("r")
	r.must(r.eng.Recover(ctx, rk, newGroup, dst.location()))
	_ = moved
	box.onPut = nil
	if _, err := a.eng.ResumeMove(ctx, box); !errors.Is(err, ErrMoveTakenOver) {
		t.Fatalf("resuming a seed a takeover cut off = %v", err)
	}
	if st := a.status(); st.MovePending != "" {
		t.Fatalf("the plan stayed: %+v", st)
	}
	if _, err := os.Stat(filepath.Join(dst.folder, newGroup)); err != nil {
		t.Fatalf("the group the old one points to, live under its new primary, was deleted: %v", err)
	}
}
