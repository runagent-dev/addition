package membership_test

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

type device struct {
	membership.Device
	exchange *ecdh.PrivateKey
	signer   ed25519.PrivateKey
}

func newDevice(t *testing.T, n int) device {
	t.Helper()
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := fmt.Sprintf("00000000-0000-4000-8000-%012d", n)
	return device{Device: membership.Device{ID: id, PublicKeys: membership.PublicKeys{Exchange: x.PublicKey().Bytes(), Signing: pub}}, exchange: x, signer: priv}
}

// group is a chain under construction, with the keys every party holds.
type group struct {
	t        *testing.T
	id       string
	recovery syncrypto.RecoveryKey
	devices  map[string]device
	changes  []membership.Change
	keys     map[int64]syncrypto.GroupKey
}

func newGroup(t *testing.T, primary device) *group {
	t.Helper()
	rk, err := syncrypto.NewRecoveryKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	create, gk, err := membership.NewCreate(rand.Reader, primary.Device, primary.signer, rk, "folder")
	if err != nil {
		t.Fatal(err)
	}
	return &group{t: t, id: create.Hash(), recovery: rk, devices: map[string]device{primary.ID: primary},
		changes: []membership.Change{create}, keys: map[int64]syncrypto.GroupKey{1: gk}}
}

func (g *group) resolve(trusted string, changes ...membership.Change) membership.Resolution {
	g.t.Helper()
	if changes == nil {
		changes = g.changes
	}
	r, err := membership.Resolve(g.id, changes, trusted)
	if err != nil {
		g.t.Fatalf("Resolve: %v", err)
	}
	return r
}

func (g *group) head() membership.State { return g.resolve("").Head() }

// publish signs c as by and adds it to the chain.
func (g *group) publish(c membership.Change, by device) membership.Change {
	c.Sign(by.ID, by.signer)
	g.changes = append(g.changes, c)
	return c
}

func (g *group) accept(d device, enroll membership.Change) membership.Accept {
	a := membership.Accept{Group: g.id, Device: d.ID, Enroll: enroll.Hash()}
	a.Sign(d.signer)
	return a
}

// add enrolls and confirms d, signed by the current primary.
func (g *group) add(d device) {
	g.t.Helper()
	st := g.head()
	primary := g.devices[st.Primary]
	enroll := g.publish(st.NewEnroll(d.Device, ""), primary)
	confirm, err := g.head().NewConfirm(rand.Reader, g.accept(d, enroll), g.keys[st.Epoch])
	if err != nil {
		g.t.Fatal(err)
	}
	g.publish(confirm, primary)
	g.devices[d.ID] = d
}

func (g *group) remove(d device, seq int64, hash string) membership.Change {
	g.t.Helper()
	st := g.head()
	c, gk, err := st.NewRemove(rand.Reader, membership.Position{Device: d.ID, Seq: seq, Hash: hash}, nil, g.keys[st.Epoch])
	if err != nil {
		g.t.Fatal(err)
	}
	g.keys[c.Epoch] = gk
	return g.publish(c, g.devices[st.Primary])
}

func (g *group) takeover(on membership.State, by device, number int64) membership.Change {
	g.t.Helper()
	c, gk, err := on.NewTakeover(rand.Reader, by.Device, number, nil, nil, g.keys[on.Epoch])
	if err != nil {
		g.t.Fatal(err)
	}
	c.Sign(membership.RecoveryID, g.recovery.Signer())
	g.keys[c.Epoch] = gk
	g.changes = append(g.changes, c)
	return c
}

func memberIDs(st membership.State) string {
	var ids []string
	for _, m := range st.Members {
		ids = append(ids, m.ID[len(m.ID)-2:]+":"+m.Status)
	}
	return strings.Join(ids, ",")
}

func TestCreateMakesTheGroupIdAndSealsEpochOneToTheDeviceAndRecovery(t *testing.T) {
	a := newDevice(t, 1)
	g := newGroup(t, a)
	r := g.resolve("")
	st := r.Head()
	if st.Group != g.id || st.Primary != a.ID || st.Epoch != 1 || memberIDs(st) != "01:confirmed" {
		t.Fatalf("head = %+v", st)
	}
	keys, err := r.GroupKeys(a.ID, a.exchange)
	if err != nil || keys[1] != g.keys[1] {
		t.Errorf("device keys = %v, %v", len(keys), err)
	}
	keys, err = r.GroupKeys(membership.RecoveryID, g.recovery.Exchange())
	if err != nil || keys[1] != g.keys[1] {
		t.Errorf("recovery keys = %v, %v", len(keys), err)
	}
	data := g.changes[0].Marshal()
	parsed, err := membership.Parse(data)
	if err != nil || parsed.Hash() != g.id {
		t.Errorf("Parse = %v", err)
	}
	if _, err := membership.Parse(append([]byte(" "), data...)); err == nil {
		t.Error("a change encoded differently parsed")
	}
}

func TestAFabricatedChainAroundTheRealRecoveryKeyIsRefused(t *testing.T) {
	a, mallory := newDevice(t, 1), newDevice(t, 9)
	g := newGroup(t, a)
	fake := g.changes[0]
	fake.Members[0].PublicKeys = mallory.PublicKeys
	fake.Sign(a.ID, mallory.signer)
	if _, err := membership.Resolve(g.id, []membership.Change{fake}, ""); !errors.Is(err, membership.ErrNoGroup) {
		t.Errorf("fabricated create under the real group id: %v", err)
	}
	if _, err := membership.Resolve(fake.Hash(), []membership.Change{fake}, ""); !errors.Is(err, membership.ErrNoGroup) {
		t.Errorf("a create without the recovery key's signature was accepted: %v", err)
	}
}

func TestEnrollConfirmAndNoEnvelopeBeforeBothSidesConfirm(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	enroll := g.publish(g.head().NewEnroll(b.Device, ""), a)
	r := g.resolve("")
	if memberIDs(r.Head()) != "01:confirmed,02:pending" {
		t.Fatalf("members = %s", memberIDs(r.Head()))
	}
	if keys, _ := r.GroupKeys(b.ID, b.exchange); len(keys) != 0 {
		t.Error("a pending device can open a group key")
	}
	// A removal of someone else while b is pending starts an epoch b gets no envelope for.
	c := newDevice(t, 3)
	g.publish(g.head().NewEnroll(c.Device, ""), a)
	g.remove(c, 0, "")
	if keys, _ := g.resolve("").GroupKeys(b.ID, b.exchange); len(keys) != 0 {
		t.Error("a pending device got an envelope across a new epoch")
	}
	forged := membership.Accept{Group: g.id, Device: b.ID, Enroll: enroll.Hash()}
	forged.Sign(a.signer) // not b's signature
	bad, err := g.head().NewConfirm(rand.Reader, forged, g.keys[2])
	if err != nil {
		t.Fatal(err)
	}
	g.publish(bad, a)
	if g.head().Confirmed(b.ID) {
		t.Fatal("a confirm without the device's own acceptance was accepted")
	}
	g.changes = g.changes[:len(g.changes)-1]
	confirm, err := g.head().NewConfirm(rand.Reader, g.accept(b, enroll), g.keys[2])
	if err != nil {
		t.Fatal(err)
	}
	g.publish(confirm, a)
	r = g.resolve("")
	if !r.Head().Confirmed(b.ID) {
		t.Fatal("b not confirmed")
	}
	keys, err := r.GroupKeys(b.ID, b.exchange)
	if err != nil || keys[2] != g.keys[2] || keys[1] != g.keys[1] {
		t.Errorf("b reads epochs 2 and 1 through the key chain: %d keys, %v", len(keys), err)
	}
}

func TestOnlyTheParentsPrimarySigns(t *testing.T) {
	a, b, c := newDevice(t, 1), newDevice(t, 2), newDevice(t, 3)
	g := newGroup(t, a)
	g.add(b)
	enrollC := g.head().NewEnroll(c.Device, "")
	before := g.head().Head
	for name, signer := range map[string]device{"a member": b, "a stranger": c} {
		x := enrollC
		g.publish(x, signer)
		if got := g.head().Head; got != before {
			t.Errorf("a change signed by %s was accepted", name)
		}
		g.changes = g.changes[:len(g.changes)-1]
	}
	pending := newDevice(t, 4)
	g.publish(g.head().NewEnroll(pending.Device, ""), a)
	head := g.head().Head
	g.publish(g.head().NewHandover(b.ID), pending)
	if g.head().Head != head {
		t.Error("a pending member's signature was accepted")
	}
	g.changes = g.changes[:len(g.changes)-1]
	tampered := g.publish(g.head().NewHandover(b.ID), a)
	tampered.Primary = a.ID
	g.changes[len(g.changes)-1] = tampered
	if g.head().Head != head {
		t.Error("a change altered after signing was accepted")
	}
}

func TestARemovedDeviceSignsNothingValid(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	g.add(b)
	g.publish(g.head().NewHandover(b.ID), a)
	g.remove(a, 0, "")
	head := g.head()
	if head.Primary != b.ID || memberIDs(head) != "02:confirmed" {
		t.Fatalf("head = %s primary %s", memberIDs(head), head.Primary)
	}
	if keys, _ := g.resolve("").GroupKeys(a.ID, a.exchange); keys[head.Epoch] != (syncrypto.GroupKey{}) {
		t.Error("the removed device got the new epoch's key")
	}
	g.publish(head.NewHandover(b.ID), a)
	if g.head().Head != head.Head {
		t.Error("a removed device's change was accepted")
	}
	if cut, ok := g.head().Removal(a.ID); !ok || cut.Seq != 0 {
		t.Errorf("cutoff = %+v %v", cut, ok)
	}
}

func TestHandoverThenTheOldPrimaryIsVoidWithoutHalting(t *testing.T) {
	a, b, c := newDevice(t, 1), newDevice(t, 2), newDevice(t, 3)
	g := newGroup(t, a)
	g.add(b)
	g.publish(g.head().NewHandover(b.ID), a)
	h := g.head()
	g.publish(h.NewEnroll(c.Device, ""), a) // the former primary, on top of its own handover
	if st := g.head(); st.Head != h.Head {
		t.Fatal("the former primary's change after its handover was accepted")
	}
	next := g.publish(h.NewEnroll(c.Device, ""), b)
	r := g.resolve("")
	if r.Halt != nil || r.Head().Head != next.Hash() {
		t.Errorf("halt = %v, head moved = %v", r.Halt != nil, r.Head().Head == next.Hash())
	}
}

func TestTwoChangesByOnePrimaryOnOneParentHaltMembership(t *testing.T) {
	for _, withHandover := range []bool{false, true} {
		t.Run(fmt.Sprint("handover=", withHandover), func(t *testing.T) {
			a, b, c := newDevice(t, 1), newDevice(t, 2), newDevice(t, 3)
			g := newGroup(t, a)
			g.add(b)
			p := g.head()
			first := g.publish(p.NewEnroll(c.Device, ""), a)
			second := p.NewEnroll(newDevice(t, 4).Device, "")
			if withHandover {
				second = p.NewHandover(b.ID)
			}
			g.publish(second, a)
			r := g.resolve(p.Head)
			if r.Halt == nil || r.Head().Head != p.Head {
				t.Fatalf("halt = %v head = %s", r.Halt, r.Head().Head)
			}
			// A device already past the fork stays on its branch and takes nothing more.
			r = g.resolve(first.Hash())
			if r.Halt == nil || r.Head().Head != first.Hash() {
				t.Errorf("a device on one branch moved: halt %v", r.Halt != nil)
			}
			// A takeover from a trusted device ends the halt.
			tk := g.takeover(r.Head(), b, 1)
			r = g.resolve(first.Hash())
			if r.Halt != nil || r.Head().Head != tk.Hash() {
				t.Errorf("after a takeover: halt %v", r.Halt != nil)
			}
		})
	}
}

func TestATakeoverRacingTheOldPrimaryWinsAndRemovesEveryOtherDevice(t *testing.T) {
	a, b, c := newDevice(t, 1), newDevice(t, 2), newDevice(t, 3)
	g := newGroup(t, a)
	g.add(b)
	g.add(c)
	at := g.head()
	later := g.publish(at.NewHandover(c.ID), a)
	tk := g.takeover(at, b, 1)
	r := g.resolve(later.Hash()) // even a device that followed the old primary
	st := r.Head()
	if st.Head != tk.Hash() || st.Primary != b.ID || memberIDs(st) != "02:confirmed" || st.Epoch != 2 {
		t.Fatalf("head = %s primary %s epoch %d", memberIDs(st), st.Primary, st.Epoch)
	}
	for _, d := range []device{a, c} {
		if _, ok := st.Removal(d.ID); !ok {
			t.Errorf("%s is not removed", d.ID)
		}
		if keys, _ := r.GroupKeys(d.ID, d.exchange); keys[2] != (syncrypto.GroupKey{}) {
			t.Error("a removed device got the takeover's epoch")
		}
	}
	keys, err := r.GroupKeys(b.ID, b.exchange)
	if err != nil || keys[2] != g.keys[2] || keys[1] != g.keys[1] {
		t.Errorf("the taking device's keys: %d, %v", len(keys), err)
	}
	g.publish(st.NewHandover(b.ID), a) // the old primary keeps signing
	if g.resolve(tk.Hash()).Head().Head != tk.Hash() {
		t.Error("the old primary's change after the takeover was accepted")
	}
}

func TestTwoTakeoversHigherNumberThenLowerHashWins(t *testing.T) {
	a, b, c := newDevice(t, 1), newDevice(t, 2), newDevice(t, 3)
	g := newGroup(t, a)
	g.add(b)
	g.add(c)
	h1 := g.head()
	g.publish(h1.NewHandover(c.ID), a)
	h2 := g.head()
	t1 := g.takeover(h1, b, 1)
	t2 := g.takeover(h2, c, 1)
	want := min(t1.Hash(), t2.Hash())
	if got := g.head().Head; got != want {
		t.Errorf("equal numbers: head = %s, want the lower hash", got)
	}
	t3 := g.takeover(h2, c, 2)
	for _, trusted := range []string{"", t1.Hash(), t2.Hash()} {
		if got := g.resolve(trusted).Head().Head; got != t3.Hash() {
			t.Errorf("trusted %q: the higher number lost", trusted)
		}
	}
	after := g.resolve("").Head()
	if again := g.takeover(after, c, 2); g.resolve("").Head().Head == again.Hash() {
		t.Error("a takeover that does not raise the number was accepted")
	}
}

func TestATakeoverByARemovedDeviceIdIsRefused(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	g.add(b)
	g.remove(b, 0, "")
	st := g.head()
	tk := g.takeover(st, b, 1)
	if g.head().Head == tk.Hash() {
		t.Error("a removed device id took over")
	}
}

func TestTheHeadNeverMovesBack(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	g.add(b)
	trusted := g.head().Head
	stale := g.changes[:2] // a mailbox showing an older chain, alongside what this device keeps
	r := g.resolve(trusted, append(append([]membership.Change{}, stale...), g.changes...)...)
	if r.Head().Head != trusted {
		t.Error("the head moved back")
	}
	if _, err := membership.Resolve(g.id, stale, trusted); !errors.Is(err, membership.ErrUnknownHead) {
		t.Errorf("a trusted head missing from the changes: %v", err)
	}
}

func TestAnEnvelopeThatDoesNotMatchItsCommitmentIsRefused(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	st := g.head()
	enroll := g.publish(st.NewEnroll(b.Device, ""), a)
	other, _ := syncrypto.NewGroupKey(rand.Reader)
	confirm, err := g.head().NewConfirm(rand.Reader, g.accept(b, enroll), other)
	if err != nil {
		t.Fatal(err)
	}
	g.publish(confirm, a)
	r := g.resolve("")
	if !r.Head().Confirmed(b.ID) {
		t.Fatal("the change itself is well formed")
	}
	keys, err := r.GroupKeys(b.ID, b.exchange)
	if !errors.Is(err, membership.ErrBadEnvelope) || len(keys) != 0 {
		t.Errorf("keys = %d, err = %v", len(keys), err)
	}
}

func TestAnEpochWhoseRecoveryEnvelopeIsMalformedIsRefused(t *testing.T) {
	a, b := newDevice(t, 1), newDevice(t, 2)
	g := newGroup(t, a)
	g.add(b)
	st := g.head()
	for name, spoil := range map[string]func(c *membership.Change){
		"truncated recovery envelope": func(c *membership.Change) {
			for i, env := range c.Keys.Envelopes {
				if env.To == membership.RecoveryID {
					c.Keys.Envelopes[i].Sealed = env.Sealed[:len(env.Sealed)-1]
				}
			}
		},
		"padded member envelope": func(c *membership.Change) { c.Keys.Envelopes[0].Sealed = append(c.Keys.Envelopes[0].Sealed, 0) },
		"short previous key":     func(c *membership.Change) { c.Keys.Previous = c.Keys.Previous[:len(c.Keys.Previous)-4] },
	} {
		c, _, err := st.NewRemove(rand.Reader, membership.Position{Device: b.ID}, nil, g.keys[st.Epoch])
		if err != nil {
			t.Fatal(err)
		}
		spoil(&c)
		c.Sign(a.ID, a.signer)
		r := g.resolve("", append(append([]membership.Change{}, g.changes...), c)...)
		if r.Head().Head == c.Hash() {
			t.Errorf("%s: the epoch change was accepted", name)
		}
	}
}
