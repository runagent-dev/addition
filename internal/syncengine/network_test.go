package syncengine

import (
	"context"
	"errors"
	"io"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// mailboxNet is `addition mailbox serve` on httptest, storing its blobs in dir.
type mailboxNet struct {
	srv   *mailboxserve.Server
	http  *httptest.Server
	setup string
	now   func() time.Time
}

func startMailboxNet(t *testing.T, dir string, now func() time.Time) *mailboxNet {
	t.Helper()
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Now: now, Log: io.Discard,
		Limits: mailboxserve.Limits{PerSecond: 1e6, Burst: 1 << 30}})
	if err != nil {
		t.Fatal(err)
	}
	m := &mailboxNet{srv: srv, http: httptest.NewServer(srv), now: now}
	t.Cleanup(func() { m.http.Close(); _ = srv.Close() })
	if m.setup, err = srv.NewSetupCode(); err != nil {
		t.Fatal(err)
	}
	return m
}

func (m *mailboxNet) url() string { return m.http.URL }

// client is one device's connection; it carries the setup code, which only creating a group uses.
func (m *mailboxNet) client(t *testing.T) mailbox.Mailbox {
	t.Helper()
	r, err := mailbox.OpenRemote(m.http.URL, mailbox.RemoteOptions{Client: m.http.Client(), Setup: m.setup, Now: m.now})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestARemovedDeviceReadsTheChainFromMailboxServe(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorldOn(t, backendServe)
	_, a, b, c := threeDevicesIn(w)
	b.connect("github", "before", vault.Credential{AccessToken: githubToken})
	b.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	b.sync()
	if st := b.status(); st.Role != RoleRemoved {
		t.Fatalf("b, reading the chain from mailbox serve, is %s", st.Role)
	}
	b.connect("github", "after", vault.Credential{AccessToken: githubToken})
	if pushed, err := b.eng.Push(ctx); err != nil || pushed != 0 {
		t.Fatalf("a removed device pushed %d, %v", pushed, err)
	}
	res, keys, _ := b.keys()
	mine := w.opBlobs(b.id())
	last := mine[len(mine)-1].Header.Header
	forged := b.forgeOp(last.Seq+1, last.Hash(), res.Head(), keys[1], defaultBody(b.id(), w.clock.Now().UnixMilli(), b.id()))
	if _, err := b.box.Put(ctx, w.group(a), forged); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("mailbox serve took a write from a removed device: %v", err)
	}
	c.sync()
	if _, _, found := c.account("github", "after"); found {
		t.Fatal("a removed device's write arrived")
	}
}

func TestJoiningOverMailboxServeNeedsTheInviteAndTheCodeCarriesTheLocation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorldOn(t, backendServe)
	a, b := w.node("a"), w.node("b")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	if loc, err := InviteLocation(inv.Code); err != nil || loc != w.location() {
		t.Fatalf("the invite code's location = %q, %v; want %q", loc, err, w.location())
	}
	folder := newWorld(t)
	fa := folder.node("fa")
	fa.init()
	finv, err := fa.eng.Invite(ctx)
	fa.must(err)
	if loc, err := InviteLocation(finv.Code); err != nil || loc != "" {
		t.Fatalf("a folder invite carries a location: %q, %v", loc, err)
	}
	// Without the code's secret the new device reads nothing; with it, it joins.
	if names, _, err := b.box.List(ctx, w.group(a), ""); err == nil && len(names) > 0 {
		t.Fatalf("a stranger listed the group: %v", names)
	}
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.location()))
	enrolled, err := a.eng.Enroll(ctx, b.id())
	a.must(err)
	mine, ok, err := b.eng.MyPairing(ctx)
	b.must(err)
	if !ok || mine.Enroll != enrolled.Enroll {
		t.Fatalf("b's pairing = %+v %v", mine, ok)
	}
	b.must(b.eng.Accept(ctx, mine.Enroll))
	a.must(a.eng.Confirm(ctx, b.id(), enrolled.Enroll))
	b.sync()
	if st := b.status(); st.Role != RoleMember {
		t.Fatalf("b = %s", st.Role)
	}
}

func TestAMoveChangeIsSignedByThePrimaryAndEndsTheLine(t *testing.T) {
	t.Parallel()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	res, _, aid := a.keys()
	head := res.Head()
	target := membership.Moved{Group: strings64("e"), Mailbox: "https://new.example"}
	byB := head.NewMove(target)
	_, _, bid := b.keys()
	byB.Sign(bid.device.ID, bid.keys.Ed25519)
	if r, _ := membership.Resolve(head.Group, append(res.Valid(), byB), ""); r.Head().Moved != nil {
		t.Fatal("a member that is not the primary moved the group")
	}
	moved := head.NewMove(target)
	moved.Sign(aid.device.ID, aid.keys.Ed25519)
	r, err := membership.Resolve(head.Group, append(res.Valid(), moved), "")
	if err != nil || r.Head().Moved == nil || r.Head().Moved.Group != target.Group {
		t.Fatalf("the primary's move = %+v, %v", r.Head().Moved, err)
	}
	after := r.Head().NewHandover(b.id())
	after.Sign(aid.device.ID, aid.keys.Ed25519)
	if r2, _ := membership.Resolve(head.Group, append(r.Valid(), after), ""); r2.Head().Head != moved.Hash() {
		t.Fatal("a change after the move was accepted")
	}
}
