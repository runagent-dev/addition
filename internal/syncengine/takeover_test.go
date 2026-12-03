package syncengine

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// threeWithKey is threeDevices plus the recovery key.
func threeWithKey(t *testing.T) (*world, *node, *node, *node, syncrypto.RecoveryKey) {
	return threeWithKeyIn(newWorld(t))
}

func threeWithKeyIn(w *world) (*world, *node, *node, *node, syncrypto.RecoveryKey) {
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.connect("github", "base", vault.Credential{AccessToken: githubToken})
	rk := a.init()
	w.pair(a, b)
	w.pair(a, c)
	for _, n := range []*node{a, b, c} {
		n.sync()
	}
	return w, a, b, c, rk
}

func TestATakeoverRacingTheOldPrimaryWinsAndRemovesEveryOtherDevice(t *testing.T) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKey(t)
	b.box.hideAll = true // b is offline: it does not see a's next change
	a.must(a.eng.Handover(ctx, c.id()))
	b.box.reveal()
	b.box.hidden = map[string]bool{}
	for name, data := range w.blobs() {
		if ch, err := parseChangeBlob(data); err == nil && ch.Kind == membership.Handover {
			b.box.hide(name[len(name)-64:])
		}
	}
	b.must(b.eng.Take(ctx, rk))
	b.box.reveal()
	for _, n := range []*node{a, b, c} {
		n.sync()
	}
	for _, n := range []*node{a, c} {
		if st := n.status(); st.Role != RoleRemoved {
			t.Errorf("%s is %s after the takeover", n.name, st.Role)
		}
	}
	st := b.status()
	if st.Role != RolePrimary || len(st.Devices) != 1 || st.Takeovers != 1 || st.Epoch != 2 {
		t.Errorf("b status = %+v", st)
	}
	if !slices.Contains(st.Removed, a.id()) || !slices.Contains(st.Removed, c.id()) {
		t.Errorf("removed = %v", st.Removed)
	}
	if _, err := c.eng.Invite(ctx); !errors.Is(err, ErrNotPrimary) {
		t.Errorf("the handed-over primary still acts: %v", err)
	}
	// The old primary keeps writing: nothing it signs after its cutoff counts.
	a.connect("github", "after", vault.Credential{AccessToken: githubToken})
	if _, err := a.eng.Sync(ctx); err != nil {
		t.Fatal(err)
	}
	ops := w.opBlobs(a.id())
	last := ops[len(ops)-1].Header.Header
	res, keys, _ := a.keys()
	old, _ := res.At(last.MHash)
	w.put(w.group(a), a.forgeOp(last.Seq+1, last.Hash(), old, keys[old.Epoch], defaultBody(a.id(), w.clock.Now().UnixMilli(), a.id())))
	b.sync()
	if _, _, found := b.account("github", "after"); found {
		t.Error("a removed device's op after the takeover's cutoff was applied")
	}
}

func TestTwoTakeoversAtDifferentHeadsHigherNumberThenLowerHashWins(t *testing.T) {
	ctx := context.Background()
	_, a, b, c, rk := threeWithKey(t)
	b.box.hideAll, c.box.hideAll = true, true
	b.must(b.eng.take(ctx, mustConfig(t, b), rk))
	c.must(c.eng.take(ctx, mustConfig(t, c), rk))
	b.box.reveal()
	c.box.reveal()
	b.sync()
	c.sync()
	a.sync()
	winner, loser := b, c
	if c.status().Role == RolePrimary {
		winner, loser = c, b
	}
	if winner.status().Role != RolePrimary || loser.status().Role != RoleRemoved || a.status().Role != RoleRemoved {
		t.Fatalf("roles: b %s, c %s, a %s", b.status().Role, c.status().Role, a.status().Role)
	}
	bHead, cHead := b.status(), c.status()
	if bHead.Membership != cHead.Membership {
		t.Error("the two takeovers did not settle on one line")
	}
	// The loser takes over again, with the next number: now it wins.
	loser.must(loser.eng.Take(ctx, rk))
	winner.sync()
	if st := loser.status(); st.Role != RolePrimary || st.Takeovers != 2 {
		t.Errorf("the higher number lost: %+v", st)
	}
	if st := winner.status(); st.Role != RoleRemoved {
		t.Errorf("the earlier winner is %s", st.Role)
	}
}

func mustConfig(t *testing.T, n *node) Config {
	t.Helper()
	cfg, err := n.eng.config(context.Background())
	n.must(err)
	return cfg
}

func TestAReInvitedDeviceRepublishesItsChangesWithoutEquivocation(t *testing.T) {
	forEachBackend(t, reInvitedDeviceRepublishes)
}

func reInvitedDeviceRepublishes(t *testing.T, w *world) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKeyIn(w)
	a.box.hideAll = true
	a.connect("github", "lonely", vault.Credential{AccessToken: githubToken})
	a.sync() // uploaded, but past any cutoff b will record
	before := a.id()
	b.box.hidden = map[string]bool{}
	for _, op := range w.opBlobs(a.id()) {
		b.box.hide(nameOf(encode(op)))
	}
	b.must(b.eng.Take(ctx, rk))
	b.box.reveal()
	a.box.reveal()
	b.sync()
	if _, _, found := b.account("github", "lonely"); found {
		t.Fatal("an op past the takeover's cutoff was applied")
	}
	a.sync()
	if a.status().Role != RoleRemoved {
		t.Fatal("a does not know it was removed")
	}
	if _, _, found := a.account("github", "lonely"); !found {
		t.Fatal("a lost its own write")
	}
	w.pair(b, a)
	if a.id() == before {
		t.Error("a rejoined with its old device id")
	}
	a.sync()
	b.sync()
	if _, _, found := b.account("github", "lonely"); !found {
		t.Error("the rejoined device's write did not come back")
	}
	if st := b.status(); len(st.Misbehaving) != 0 {
		t.Errorf("rejoining looked like equivocation: %v", st.Misbehaving)
	}
	for _, d := range b.status().Devices {
		if d.ID == a.id() && d.Replaces != before {
			t.Errorf("the confirm does not record the old id: %+v", d)
		}
	}
	w.pair(b, c)
	if a.state() != b.state() || b.state() != c.state() {
		t.Errorf("after rejoining the devices differ:\n%s\n---\n%s\n---\n%s", a.state(), b.state(), c.state())
	}
}

func TestEqualHLCTimesBeforeAndAfterARejoinKeepTheSameWinner(t *testing.T) {
	ctx := context.Background()
	w, a, b, _, rk := threeWithKey(t)
	a.box.hideAll, b.box.hideAll = true, true
	a.connect("github", "same", vault.Credential{AccessToken: githubToken + "-a"})
	b.connect("github", "same", vault.Credential{AccessToken: githubToken + "-b"})
	a.box.reveal()
	b.box.reveal()
	a.sync()
	b.sync()
	a.sync()
	want := b.state()
	b.must(b.eng.Take(ctx, rk))
	a.sync()
	w.pair(b, a)
	a.sync()
	b.sync()
	if got := b.state(); got != want {
		t.Errorf("the winner changed after the rejoin:\n%s\n---\n%s", got, want)
	}
}

func TestTwoChangesByOnePrimaryOnOneParentHaltMembershipButDataKeepsSyncing(t *testing.T) {
	ctx := context.Background()
	w, a, b, c, rk := threeWithKey(t)
	res, _, aid := a.keys()
	head := res.Head()
	one := head.NewHandover(b.id())
	one.Sign(aid.device.ID, aid.keys.Ed25519)
	two := head.NewHandover(c.id())
	two.Sign(aid.device.ID, aid.keys.Ed25519)
	for _, ch := range []membership.Change{one, two} {
		w.put(w.group(a), encode(changeBlob{T: blobChange, Change: ch.Marshal()}))
	}
	b.sync()
	st := b.status()
	if !st.Halted || st.Membership != head.Seq {
		t.Fatalf("b status = %+v, want halted at the fork", st)
	}
	a.connect("github", "during", vault.Credential{AccessToken: githubToken})
	a.sync()
	b.sync()
	if _, _, found := b.account("github", "during"); !found {
		t.Error("data stopped syncing during the halt")
	}
	if _, err := a.eng.Invite(ctx); !errors.Is(err, ErrHalted) {
		t.Errorf("the primary changed membership while halted: %v", err)
	}
	b.must(b.eng.Take(ctx, rk))
	if st := b.status(); st.Halted || st.Role != RolePrimary {
		t.Errorf("the takeover did not end the halt: %+v", st)
	}
}

func TestRecoveryWithEveryDeviceGone(t *testing.T) {
	forEachBackend(t, recoveryWithEveryDeviceGone)
}

func recoveryWithEveryDeviceGone(t *testing.T, w *world) {
	ctx := context.Background()
	w, a, b, _, rk := threeWithKeyIn(w)
	a.connect("clickup", "main", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	a.connect("slack", "team", vault.Credential{AccessToken: slackAccess, RefreshToken: slackRefresh})
	a.sync()
	group := w.group(a)
	r := w.node("r")
	if err := r.eng.Recover(ctx, rk, strings64("0"), w.location()); !errors.Is(err, ErrNoChain) {
		t.Errorf("recovery under the wrong group: %v", err)
	}
	other, _ := syncrypto.NewRecoveryKey(randReader())
	if err := r.eng.Recover(ctx, other, group, w.location()); !errors.Is(err, ErrWrongRecoveryKey) {
		t.Errorf("recovery with another key: %v", err)
	}
	r.must(r.eng.Recover(ctx, rk, group, w.location()))
	st := r.status()
	if st.Role != RolePrimary || len(st.Devices) != 1 || !slices.Contains(st.Removed, a.id()) || st.NewestSeen == nil {
		t.Errorf("r status = %+v", st)
	}
	if _, cred, found := r.account("clickup", "main"); !found || cred.AccessToken != clickupToken {
		t.Error("the API token did not come back")
	}
	if _, cred, found := r.account("slack", "team"); !found || cred.RefreshToken != "" {
		t.Error("a rotating account must be connected again, not restored")
	}
	b.sync()
	if b.status().Role != RoleRemoved {
		t.Error("an old device is still a member after recovery")
	}
}

func TestRecoveryShownAStaleChainSealsNothingToAnyoneElse(t *testing.T) {
	ctx := context.Background()
	w, a, b, _, rk := threeWithKey(t)
	group := w.group(a)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	r := w.node("r")
	for name, data := range w.blobs() {
		if ch, err := parseChangeBlob(data); err == nil && ch.Kind == membership.Remove {
			r.box.hide(name[len(name)-64:])
		}
	}
	r.must(r.eng.Recover(ctx, rk, group, w.folder))
	res, _, _ := r.keys()
	for _, c := range res.Line {
		if c.Kind == membership.Takeover {
			for _, env := range c.Keys.Envelopes {
				if env.To != r.id() && env.To != membership.RecoveryID {
					t.Errorf("the takeover sealed its key to %s", env.To)
				}
			}
		}
	}
	r.box.reveal()
	b.sync()
	if _, keys, _ := b.keys(); len(keys) > 1 {
		t.Error("the removed device opened an epoch after the stale recovery")
	}
}

func strings64(c string) string {
	out := ""
	for range 64 {
		out += c
	}
	return out
}
