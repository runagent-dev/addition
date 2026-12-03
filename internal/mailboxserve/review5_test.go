package mailboxserve_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncengine"
)

func TestARemovedFormerPrimaryCannotFillTheChangeBudgetAndTakeoversKeepTheirReserve(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{ChangeBytes: 60000, TakeoverReserve: 12000})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	historic := c.head()
	handover := c.add(c.head().NewHandover(b.id))
	remove, _, err := c.head().NewRemove(rand.Reader, membership.Position{Device: c.primary.id}, nil, c.gk)
	if err != nil {
		t.Fatal(err)
	}
	remove.Sign(b.id, b.sign)
	c.changes = append(c.changes, remove)
	h.publish(p, c.group(), changeBlob(handover), changeBlob(remove))
	former := h.client(as(c.primary), "")
	sibling := historic.NewEnroll(newDevice(t).member(), "")
	sibling.Sign(c.primary.id, c.primary.sign)
	if _, err := former.Put(ctx, c.group(), changeBlob(sibling)); err == nil {
		t.Fatal("a removed former primary stored a change on a parent long past")
	}
	bBox := h.client(as(b), "")
	full := false
	for range 100 {
		d := newDevice(t)
		enroll := c.head().NewEnroll(d.member(), "")
		enroll.Sign(b.id, b.sign)
		if _, err := bBox.Put(ctx, c.group(), changeBlob(enroll)); err != nil {
			if !errors.Is(err, mailbox.ErrFull) {
				t.Fatal(err)
			}
			full = true
			break
		}
		c.changes = append(c.changes, enroll)
	}
	if !full {
		t.Fatal("the change budget never filled")
	}
	if left := 60000 - mailboxserve.ChangeBytesUsed(h.srv, c.group()); left < 12000 {
		t.Fatalf("other changes left only %d bytes of the takeovers' 12000", left)
	}
	res, err := membership.Resolve(c.group(), c.changes, "")
	if err != nil {
		t.Fatal(err)
	}
	takeover, _, err := res.Head().NewTakeover(rand.Reader, b.member(), 1, nil, nil, c.gkAfter(res))
	if err != nil {
		t.Fatal(err)
	}
	takeover.Sign(membership.RecoveryID, c.rk.Signer())
	if _, err := h.client(mailbox.Credentials{Recovery: c.rk.Signer()}, "").Put(ctx, c.group(), changeBlob(takeover)); err != nil {
		t.Fatalf("a recovery takeover once the other changes filled their budget = %v", err)
	}
}

// gkAfter is the current epoch's key as the recovery key opens it.
func (c *chain) gkAfter(res membership.Resolution) [32]byte {
	keys, _ := res.GroupKeys(membership.RecoveryID, c.rk.Exchange())
	return keys[res.Head().Epoch]
}

func TestTheRateLimiterRemembersBoundedlyAndCountsAnIPv6NetworkAsOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Now: clk.Now, Log: io.Discard, ClientIPHeader: "X-Forwarded-For",
		Limits: mailboxserve.Limits{Clients: 10, Burst: 1, PerSecond: 0.0001}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	ts := httptest.NewServer(srv)
	t.Cleanup(ts.Close)
	c := newChain(t)
	list := func(ip string) error {
		client := &http.Client{Transport: forwarding{base: ts.Client().Transport, ip: ip}}
		r, _ := mailbox.OpenRemote(ts.URL, mailbox.RemoteOptions{Client: client, Now: clk.Now})
		r.UseCredentials(func(context.Context) (mailbox.Credentials, error) { return as(c.primary), nil })
		_, _, err := r.List(ctx, c.group(), "")
		return err
	}
	for i := range 50 {
		_ = list(fmt.Sprintf("192.0.2.%d", i))
	}
	if n := mailboxserve.Buckets(srv); n > 10 {
		t.Fatalf("the rate limiter remembers %d addresses past its cap of 10", n)
	}
	_ = list("2001:db8:1:2::1")
	if err := list("2001:db8:1:2::ffff"); !errors.Is(err, mailbox.ErrBusy) {
		t.Fatalf("a second address of one IPv6 /64 got its own bucket: %v", err)
	}
}

func TestAReaderCannotTellAHiddenBlobFromAnAbsentOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	ops := h.publish(p, c.group(), c.op(c.primary, 1))
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	reader := h.client(as(b), "")
	_, hidden := reader.Get(ctx, c.group(), ops[0])
	_, absent := reader.Get(ctx, c.group(), strings.Repeat("0", 64))
	if !errors.Is(hidden, mailbox.ErrNotFound) || !errors.Is(absent, mailbox.ErrNotFound) {
		t.Fatalf("hidden = %v, absent = %v; want both not found", hidden, absent)
	}
}

func TestAnAcceptanceMustNameAnEnrollOfItsDevice(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	pending := newDevice(t)
	h.publish(p, c.group(), changeBlob(c.enroll(pending)))
	for name, enroll := range map[string]string{"no hash": "x", "a hash of nothing": strings.Repeat("c", 64)} {
		a := membership.Accept{Group: c.group(), Device: pending.id, Enroll: enroll}
		a.Sign(pending.sign)
		if _, err := h.client(as(pending), "").Put(ctx, c.group(), syncengine.AcceptBlob(a)); err == nil {
			t.Errorf("an acceptance naming %s was stored", name)
		}
	}
	if _, err := h.client(as(pending), "").Put(ctx, c.group(), syncengine.AcceptBlob(c.accept(pending))); err != nil {
		t.Fatalf("the real acceptance = %v", err)
	}
}
