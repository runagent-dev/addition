package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

func TestAForkAtANegativeSeqProvesNothing(t *testing.T) {
	w, a, b, _ := threeDevices(t)
	res, keys, _ := b.keys()
	head := res.Head()
	for _, wall := range []int64{1, 2} {
		w.put(w.group(a), b.forgeOp(-1, "", head, keys[head.Epoch], defaultBody(b.id(), wall, b.id())))
	}
	a.sync()
	b.connect("github", "after", vault.Credential{AccessToken: githubToken})
	b.sync()
	a.sync()
	if slices.Contains(a.status().Misbehaving, b.id()) {
		t.Error("headers at a negative seq were taken as proof")
	}
	if _, _, found := a.account("github", "after"); !found {
		t.Error("an honest op was refused after a malformed fork")
	}
}

func TestAnExposureIsRecordedBeforeTheOpItNamesIsDropped(t *testing.T) {
	ctx := context.Background()
	w, a, b, c := threeDevices(t)
	d := w.node("d")
	w.pair(a, d)
	d.sync()
	d.box.hideAll = true
	_, err := a.eng.Remove(ctx, b.id())
	a.must(err)
	removeB := w.changeNamed(membership.Remove)
	c.box.hide(removeB)
	acct := c.connect("github", "race", vault.Credential{AccessToken: githubToken})
	c.sync()
	// d takes c's race op before it knows b was removed.
	d.box.reveal()
	d.box.hide(removeB)
	d.sync()
	if _, _, found := d.account("github", "race"); !found {
		t.Fatal("d did not take the race op")
	}
	for _, op := range w.opBlobs(c.id()) {
		a.box.hide(blobName(op))
	}
	_, err = a.eng.Remove(ctx, c.id()) // c's cutoff falls before the race op
	a.must(err)
	d.box.reveal()
	for _, op := range w.opBlobs(c.id()) {
		d.box.hide(blobName(op)) // the mailbox withholds the blob it delivered before
	}
	d.sync()
	if _, _, found := d.account("github", "race"); found {
		t.Fatal("the cutoff did not drop the race op")
	}
	exposed := d.status().Exposed
	i := slices.IndexFunc(exposed, func(x Exposure) bool { return x.Record == acct.RecordID })
	if i < 0 {
		t.Fatalf("the dropped race op is not listed: %+v", exposed)
	}
	if x := exposed[i]; x.Provider != "github" || x.Alias != "race" {
		t.Errorf("the exposure does not say what to rotate: %+v", x)
	}
}

func TestRecoveryRacingAnInitFailsCleanly(t *testing.T) {
	ctx := context.Background()
	w, a, _, _, rk := threeWithKey(t)
	group := w.group(a)
	r := w.node("r")
	other := r.twin()
	var initErr error
	var once sync.Once
	r.eng.afterClaim = func() {
		once.Do(func() {
			k, _ := syncrypto.NewRecoveryKey(rand.Reader)
			_, initErr = other.eng.Init(ctx, w.folder, k, func(string) error { return nil })
		})
	}
	r.must(r.eng.Recover(ctx, rk, group, w.folder))
	if !errors.Is(initErr, ErrConfigured) {
		t.Errorf("an init racing the recovery: %v", initErr)
	}
	if st := r.status(); st.Group != group || st.Role != RolePrimary {
		t.Errorf("after the race: %+v", st)
	}
}

func TestALosingInitShowsNothingAndPublishesNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a := w.node("a")
	other := a.twin()
	shown := 0
	show := func(string) error { shown++; return nil }
	var second error
	var once sync.Once
	a.eng.afterClaim = func() {
		once.Do(func() {
			k, _ := syncrypto.NewRecoveryKey(rand.Reader)
			_, second = other.eng.Init(ctx, w.folder, k, show)
		})
	}
	k, _ := syncrypto.NewRecoveryKey(rand.Reader)
	if _, err := a.eng.Init(ctx, w.folder, k, show); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(second, ErrConfigured) || shown != 1 {
		t.Errorf("losing init: %v, recovery kits shown: %d", second, shown)
	}
	groups, _ := os.ReadDir(w.folder)
	if len(groups) != 1 {
		t.Errorf("%d groups in the mailbox, want only the winner's", len(groups))
	}
	_ = filepath.Join
}
