package syncengine

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

func defaultBody(origin string, wall int64, record string) vault.OpBody {
	fields := []byte(`{"provider":"github","account":"` + record + `"}`)
	return vault.OpBody{Version: vault.OpVersion, HLC: vault.HLC{Wall: wall}, Origin: origin, Record: "github", Kind: vault.OpDefault, Fields: fields}
}

func connectionBody(origin string, wall int64, record, alias string) vault.OpBody {
	fields := []byte(`{"provider":"github","alias":"` + alias + `","connection_id":"` + record[:35] + `f","identity":"x","subject":"s","scopes":[],"status":"active","credential":{"kind":"oauth2","token_type":"Bearer","access_token":"gho_forged"}}`)
	return vault.OpBody{Version: vault.OpVersion, HLC: vault.HLC{Wall: wall}, Origin: origin, Record: record, Kind: vault.OpConnection, Fields: fields}
}

// threeDevices is a group of a (primary), b and c, all synced.
func threeDevices(t *testing.T) (*world, *node, *node, *node) { return threeDevicesIn(newWorld(t)) }

func threeDevicesIn(w *world) (*world, *node, *node, *node) {
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.connect("github", "base", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	w.pair(a, c)
	for _, n := range []*node{a, b, c} {
		n.sync()
	}
	return w, a, b, c
}

func TestARemovedDeviceIsCutOffAndItsLateOpsAreRebuiltAway(t *testing.T) {
	forEachBackend(t, removedDeviceIsCutOff)
}

func removedDeviceIsCutOff(t *testing.T, w *world) {
	ctx := context.Background()
	w, a, b, c := threeDevicesIn(w)
	b.connect("github", "early", vault.Credential{AccessToken: githubToken})
	b.sync()
	c.sync() // c applies b's op; a has not seen it
	if _, _, found := c.account("github", "early"); !found {
		t.Fatal("c did not get b's op")
	}
	removed, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	if removed.Epoch != 2 {
		t.Errorf("removal epoch = %d", removed.Epoch)
	}
	c.sync()
	if _, _, found := c.account("github", "early"); found {
		t.Error("an op past the cutoff, applied before the cutoff arrived, was not rebuilt away")
	}
	if a.state() != c.state() {
		t.Errorf("a and c differ after the removal:\n%s\n---\n%s", a.state(), c.state())
	}
	// b, removed, keeps signing under the old epoch.
	res, keys, _ := b.keys()
	headers := w.opBlobs(b.id())
	last := headers[len(headers)-1].Header.Header
	forged := b.forgeOp(last.Seq+1, last.Hash(), res.Head(), keys[res.Head().Epoch], defaultBody(b.id(), w.clock.Now().UnixMilli(), b.id()))
	w.put(w.group(a), forged)
	a.sync()
	c.sync()
	if a.state() != c.state() || slices.Contains(c.status().Devices, DeviceStatus{ID: b.id()}) {
		t.Error("a removed device's later op was applied")
	}
	b.sync()
	if st := b.status(); st.Role != RoleRemoved {
		t.Errorf("b's role = %s", st.Role)
	}
	if _, keys, _ := b.keys(); len(keys) != 1 {
		t.Errorf("b opened %d epochs, want only the one before its removal", len(keys))
	}
	if st := a.status(); !slices.Contains(st.Removed, b.id()) {
		t.Errorf("a's status does not list b as removed: %v", st.Removed)
	}
}

func TestANewDeviceReadsPreRemovalRecordsThroughTheKeyChain(t *testing.T) {
	ctx := context.Background()
	w, a, b, _ := threeDevices(t)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	d := w.node("d")
	w.pair(a, d)
	if _, _, found := d.account("github", "base"); !found {
		t.Error("d cannot read a record sealed before the removal")
	}
	if a.state() != d.state() {
		t.Errorf("a and d differ:\n%s\n---\n%s", a.state(), d.state())
	}
}

func TestAnOpQueuedOfflineAcrossARemovalIsSealedUnderTheNewEpoch(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	c.connect("github", "offline", vault.Credential{AccessToken: githubToken})
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.sync()
	ops := w.opBlobs(c.id())
	if last := ops[len(ops)-1].Header.Header; last.Epoch != 2 {
		t.Errorf("the queued op was sealed under epoch %d", last.Epoch)
	}
	if st := c.status(); len(st.Exposed) != 0 {
		t.Errorf("exposed = %+v, want nothing: the op never met the removed device's epoch", st.Exposed)
	}
}

func TestAnHonestOpSealedUnderTheOldEpochJustAfterARemovalIsAppliedAndListedAsExposed(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	var change string
	for name, data := range w.blobs() {
		if blobKind(data) == blobChange {
			if ch, _ := parseChangeBlob(data); ch.Kind == membership.Remove {
				change = name[len(name)-64:]
			}
		}
	}
	c.box.hide(change) // c has not seen the removal when it seals
	acct := c.connect("github", "race", vault.Credential{AccessToken: githubToken})
	c.sync()
	if ops := w.opBlobs(c.id()); ops[len(ops)-1].Header.Header.Epoch != 1 {
		t.Fatal("the race op was not sealed under the old epoch")
	}
	a.sync()
	if _, _, found := a.account("github", "race"); !found {
		t.Fatal("an honest op from a remaining device was refused")
	}
	if st := a.status(); !slices.ContainsFunc(st.Exposed, func(x Exposure) bool { return x.Record == acct.RecordID && slices.Contains(x.Removed, b.id()) }) {
		t.Errorf("a's exposed list = %+v, want c's race record", st.Exposed)
	}
	c.box.reveal()
	c.sync()
	if st := c.status(); !slices.ContainsFunc(st.Exposed, func(x Exposure) bool { return x.Record == acct.RecordID }) {
		t.Errorf("c's exposed list = %+v", st.Exposed)
	}
	if st := a.status(); slices.ContainsFunc(st.Exposed, func(x Exposure) bool { x0, _, _ := a.account("github", "base"); return x.Record == x0.RecordID }) {
		t.Error("a record the primary held at the removal is listed as newly exposed")
	}
}

func parseChangeBlob(data []byte) (membership.Change, error) {
	var b changeBlob
	if err := decodeStrict(data, &b); err != nil {
		return membership.Change{}, err
	}
	return membership.Parse(b.Change)
}

func TestEquivocationStopsTheDeviceAndAForgedGossipIsIgnored(t *testing.T) {
	w, a, b, c := threeDevices(t)
	c.connect("github", "cee", vault.Credential{AccessToken: githubToken})
	c.sync()
	b.connect("github", "honest", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	c.sync()
	// b signs a second, different op at a seq it already used.
	ops := w.opBlobs(b.id())
	last := ops[len(ops)-1].Header.Header
	res, keys, _ := b.keys()
	twin := b.forgeOp(last.Seq, last.Prev, res.Head(), keys[res.Head().Epoch], defaultBody(b.id(), w.clock.Now().UnixMilli()+5, b.id()))
	w.put(w.group(a), twin)
	a.sync()
	if st := a.status(); !slices.Contains(st.Misbehaving, b.id()) {
		t.Fatalf("a did not catch the equivocation: %+v", st.Misbehaving)
	}
	if _, _, found := a.account("github", "honest"); found {
		t.Error("b's ops past the divergence still count")
	}
	if _, _, found := a.account("github", "base"); !found {
		t.Error("the rest of the state was lost")
	}
	// A gossiped header whose body hash was changed after signing proves nothing.
	cOps := w.opBlobs(c.id())
	forged := cOps[0]
	forged.Gossip = []SignedHeader{ops[0].Header}
	forged.Gossip[0].Header.BodyHash = "00" + forged.Gossip[0].Header.BodyHash[2:]
	_, _, cid := c.keys()
	forged.Sig = signOp(forged, cid)
	d := w.node("d")
	w.pair(a, d)
	w.put(w.group(a), encode(forged))
	d.sync()
	for _, m := range d.status().Misbehaving {
		if m == c.id() {
			t.Error("a forged gossip header framed c")
		}
	}
}

func TestAConflictingHeaderBelowACutoffChangesNothing(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	b.connect("github", "kept", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	c.sync()
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	c.sync()
	before := c.state()
	ops := w.opBlobs(b.id())
	first := ops[0].Header.Header
	res, keys, _ := b.keys()
	at, _ := res.At(first.MHash)
	twin := b.forgeOp(first.Seq, first.Prev, at, keys[at.Epoch], defaultBody(b.id(), 1, b.id()))
	w.put(w.group(a), twin)
	c.sync()
	if c.state() != before {
		t.Error("a conflicting header below the cutoff changed the state")
	}
	if _, _, found := c.account("github", "kept"); !found {
		t.Error("an op on the pinned chain was dropped")
	}
}

func TestTheAcceptAndAPrimaryChangeAtTheSameTimeDoNotFork(t *testing.T) {
	ctx := context.Background()
	w, a, b, _ := threeDevices(t)
	d := w.node("d")
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	d.must(d.eng.RequestJoin(ctx, inv.Code, w.folder))
	_, err = a.eng.Enroll(ctx, d.id())
	a.must(err)
	_, _, err = d.eng.MyPairing(ctx)
	d.must(err)
	d.must(d.accept())
	_, err = a.eng.Remove(ctx, b.id()) // meanwhile, before the confirm
	a.must(err)
	a.must(a.confirm(d.id()))
	d.sync()
	if st := d.status(); st.Halted || st.Role != RoleMember || st.Epoch != 2 {
		t.Errorf("d status = %+v", st)
	}
	if _, _, found := d.account("github", "base"); !found {
		t.Error("d cannot read")
	}
}

func TestAnEnvelopeThatDoesNotMatchItsCommitmentGivesNoKey(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.connect("github", "me", vault.Credential{AccessToken: githubToken})
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.folder))
	_, err = a.eng.Enroll(ctx, b.id())
	a.must(err)
	_, _, err = b.eng.MyPairing(ctx)
	b.must(err)
	b.must(b.accept())
	// A primary that seals a key of its own to b instead of the group's.
	cfg, err := a.eng.config(ctx)
	a.must(err)
	res, _, aid := a.keys()
	accept, found, err := a.eng.findAccept(ctx, cfg, res, b.id())
	if err != nil || !found {
		t.Fatal("no accept")
	}
	var wrong [32]byte
	wrong[0] = 1
	confirm, err := res.Head().NewConfirm(randReader(), accept, wrong)
	a.must(err)
	confirm.Sign(aid.device.ID, aid.keys.Ed25519)
	w.put(cfg.Group, encode(changeBlob{T: blobChange, Change: confirm.Marshal()}))
	r, err := b.eng.Sync(ctx)
	if !errors.Is(err, ErrNotMember) {
		t.Errorf("sync with a key that does not match: %v", err)
	}
	if _, _, found := b.account("github", "me"); found || r.Pulled != 0 {
		t.Error("b used a group key that does not match its commitment")
	}
}
