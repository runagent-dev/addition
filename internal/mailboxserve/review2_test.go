package mailboxserve_test

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

func TestARemovedFormerPrimaryCannotForkItsWayBackIn(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	beforeHandover := c.head()
	handover := c.add(c.head().NewHandover(b.id))
	remove, _, err := c.head().NewRemove(rand.Reader, membership.Position{Device: c.primary.id}, nil, c.gk)
	if err != nil {
		t.Fatal(err)
	}
	remove.Sign(b.id, b.sign)
	c.changes = append(c.changes, remove)
	h.publish(p, c.group(), changeBlob(handover), changeBlob(remove))
	bBox := h.client(as(b), "")
	ops := h.publish(bBox, c.group(), c.op(b, 1))

	sibling := beforeHandover.NewEnroll(newDevice(t).member(), "")
	sibling.Sign(c.primary.id, c.primary.sign)
	former := h.client(as(c.primary), "")
	_, _ = former.Put(ctx, c.group(), changeBlob(sibling))
	check := func(when string) {
		names, _, err := h.client(as(c.primary), "").List(ctx, c.group(), "")
		if err != nil || slices.Contains(names, ops[0]) {
			t.Fatalf("%s: the removed former primary lists %v, %v", when, names, err)
		}
	}
	check("after its fork")
	h.http.Close()
	h.start(mailboxserve.Limits{})
	h.clock.advance(mailboxserve.ReplayMargin + time.Second)
	check("after a restart")
}

func TestASecondServerOnOneDirectoryRefusesToStart(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	first, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Log: io.Discard}); !errors.Is(err, mailboxserve.ErrDirInUse) {
		t.Fatalf("a second server on the same directory = %v", err)
	}
	_ = first.Close()
	again, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Log: io.Discard})
	if err != nil {
		t.Fatalf("after the first closed = %v", err)
	}
	_ = again.Close()
}

func TestABogusCredentialOnAColdGroupReadsNoBlob(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	for i := range 20 {
		h.publish(p, c.group(), c.op(c.primary, i+1))
	}
	h.http.Close()
	h.start(mailboxserve.Limits{})
	h.clock.advance(mailboxserve.ReplayMargin + time.Second)
	stranger := newDevice(t)
	stranger.id = c.primary.id
	if _, _, err := h.client(as(stranger), "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a forged signature = %v", err)
	}
	if n := mailboxserve.Reads(h.srv); n != 0 {
		t.Fatalf("judging a forged signature on a cold group read %d blobs", n)
	}
}

func TestARestrictedListingPagesOverChangesOnly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	for i := range 30 {
		h.publish(p, c.group(), c.op(c.primary, i+1))
	}
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	before := mailboxserve.Listed(h.srv)
	names, _, err := h.client(as(b), "").List(ctx, c.group(), "")
	if err != nil || len(names) != 4 {
		t.Fatalf("the removed device lists %v, %v", names, err)
	}
	if work := mailboxserve.Listed(h.srv) - before; work > len(names) {
		t.Fatalf("a restricted listing of %d changes went through %d names", len(names), work)
	}
	if _, _, err := h.client(as(b), "").List(ctx, c.group(), "999"); err == nil {
		t.Fatal("a cursor past the end was taken")
	}
}

func TestAnInviteIsLiveOnlyOnceItIsOnDisk(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	token := mailbox.InviteToken([]byte("0123456789abcdef"))
	mailboxserve.SetFailpoint(h.srv, func(step string) error {
		if step == "invites" {
			return errors.New("disk full")
		}
		return nil
	})
	if err := p.RegisterInvite(ctx, c.group(), mailbox.TokenHash(token), h.clock.Now().Add(15*time.Minute)); err == nil {
		t.Fatal("an invite that was not saved was registered")
	}
	mailboxserve.SetFailpoint(h.srv, nil)
	joiner := h.client(mailbox.Credentials{Invite: token}, "")
	if _, _, err := joiner.List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("an invite whose save failed works: %v", err)
	}
	if err := p.RegisterInvite(ctx, c.group(), mailbox.TokenHash(token), h.clock.Now().Add(15*time.Minute)); err != nil {
		t.Fatalf("registering again = %v", err)
	}
	if _, _, err := joiner.List(ctx, c.group(), ""); err != nil {
		t.Fatalf("the invite once saved = %v", err)
	}
}

func TestAGroupRenamedIntoPlaceSpendsTheSetupCodeEvenIfASyncFailsAfter(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	code := h.setupCode()
	failed := false
	mailboxserve.SetFailpoint(h.srv, func(step string) error {
		if step == "parent-sync" && !failed {
			failed = true
			return errors.New("fsync failed")
		}
		return nil
	})
	_, _ = h.client(as(c.primary), code).Put(ctx, c.group(), changeBlob(c.changes[0]))
	if !failed {
		t.Fatal("the failpoint never ran")
	}
	if _, err := os.Stat(filepath.Join(h.dir, c.group())); err != nil {
		t.Fatalf("the renamed group = %v", err)
	}
	other := newChain(t)
	if _, err := h.client(as(other.primary), code).Put(ctx, other.group(), changeBlob(other.changes[0])); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("the setup code created a second group after the first was renamed into place: %v", err)
	}
	if _, _, err := h.client(as(c.primary), "").List(ctx, c.group(), ""); err != nil {
		t.Fatalf("the group's primary = %v", err)
	}
}

// plaintextOp is an op of d whose signatures hold but whose body was never sealed.
func (c *chain) plaintextOp(d device) []byte {
	head := c.head()
	body := "hello, in the clear"
	sum := sha256.Sum256([]byte(body))
	h := syncengine.CoreHeader{V: 1, Group: c.group(), Device: d.id, Seq: 1, Epoch: head.Epoch, MSeq: head.Seq, MHash: head.Head, BodyHash: hex.EncodeToString(sum[:])}
	header, _ := json.Marshal(h)
	signed, _ := json.Marshal(struct {
		Header syncengine.CoreHeader `json:"header"`
		Gossip []any                 `json:"gossip"`
	}{h, []any{}})
	out, _ := json.Marshal(map[string]any{
		"t":      "op",
		"header": map[string]any{"header": h, "sig": syncrypto.Sign(d.sign, "addition-sync-header/v1", header)},
		"gossip": []any{},
		"sig":    syncrypto.Sign(d.sign, "addition-sync-op/v1", signed),
		"body":   body,
	})
	return out
}

func TestAnOpBodyMustBeSealed(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	if _, err := p.Put(ctx, c.group(), c.plaintextOp(c.primary)); err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("a plaintext op body = %v", err)
	}
}
