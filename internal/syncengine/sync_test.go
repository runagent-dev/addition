package syncengine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	gmailRefresh   = "1//gmail-refresh-SYNC-0001"
	gmailAccess    = "ya29.gmail-access-SYNC-0001"
	clickupToken   = "pk_77_CLICKUP-SYNC-TOKEN-0001"
	slackRefresh   = "xoxe-1-slack-ROTATING-0001"
	slackAccess    = "xoxp-slack-access-SYNC-0001"
	githubToken    = "gho_github-static-SYNC-0001"
	clientSecretA  = "GOCSPX-client-secret-SYNC-A"
	clientSecretB  = "GOCSPX-client-secret-SYNC-B"
	workIdentity   = "work@a.example"
	secretIdentity = "someone-private@example.org"
)

func gmailCred() vault.Credential {
	return vault.Credential{AccessToken: gmailAccess, RefreshToken: gmailRefresh, RefreshPortable: true, IssuerClientID: "client-a",
		ExpiresAt: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)}
}

func TestTwoDevicesShareEverythingThroughAMailboxAndConvergeAfterOfflineEdits(t *testing.T) {
	forEachBackend(t, twoDevicesConverge)
}

func twoDevicesConverge(t *testing.T, w *world) {
	ctx := context.Background()
	a, b := w.node("a"), w.node("b")
	a.must(a.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: clientSecretA}))
	a.connect("gmail", "work", gmailCred())
	a.must(a.store.SetDefaultAccount(ctx, "gmail", "work"))
	a.init()
	w.pair(a, b)

	_, cred, found := b.account("gmail", "work")
	if !found || cred.RefreshToken != gmailRefresh || cred.AccessToken != "" {
		t.Fatalf("b's gmail:work = %+v, %v; want the refresh token and its own access token to come", cred, found)
	}
	if a.state() != b.state() {
		t.Fatalf("a and b differ:\n%s\n---\n%s", a.state(), b.state())
	}
	// Offline edits on both, then both sync.
	b.connect("clickup", "main", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	w.clock.advance(time.Minute)
	a.connect("github", "me", vault.Credential{AccessToken: githubToken})
	a.must(a.store.RemoveAccount(ctx, "gmail", "work"))
	b.sync()
	a.sync()
	b.sync()
	if a.state() != b.state() {
		t.Fatalf("after offline edits a and b differ:\n%s\n---\n%s", a.state(), b.state())
	}
	if _, cred, found := a.account("clickup", "main"); !found || cred.AccessToken != clickupToken {
		t.Errorf("a's clickup:main = %+v %v", cred, found)
	}
	if _, _, found := b.account("gmail", "work"); found {
		t.Error("the removal did not reach b")
	}
	if st := b.status(); st.Role != RoleMember || st.Unpushed != 0 || len(st.Devices) != 2 {
		t.Errorf("b status = %+v", st)
	}
	if st := a.status(); st.Role != RolePrimary || st.Epoch != 1 {
		t.Errorf("a status = %+v", st)
	}
}

func TestNothingInTheMailboxNamesAnAccountOrHoldsASecret(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b, c := w.node("a"), w.node("b"), w.node("c")
	a.must(a.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: clientSecretA}))
	acct := a.connect("gmail", "work", gmailCred())
	acct.Identity = secretIdentity
	_, err := a.store.UpdateAccount(ctx, acct)
	a.must(err)
	a.connect("slack", "team", vault.Credential{AccessToken: slackAccess, RefreshToken: slackRefresh})
	a.connect("clickup", "main", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	rk := a.init()
	w.pair(a, b)
	w.pair(a, c)
	b.sync()
	_, err = a.eng.Remove(ctx, b.id())
	a.must(err)
	c.sync()
	needles := []string{gmailRefresh, gmailAccess, clickupToken, slackRefresh, slackAccess, clientSecretA, secretIdentity,
		"gmail", "slack", "clickup", "google", "work", "team", "main", rk.Text(), strings.ReplaceAll(rk.Text(), "-", "")}
	blobs := w.blobs()
	if len(blobs) < 8 {
		t.Fatalf("only %d blobs in the mailbox", len(blobs))
	}
	for name, data := range blobs {
		for _, needle := range needles {
			if strings.Contains(name, needle) || bytes.Contains(data, []byte(needle)) {
				t.Errorf("mailbox blob %s holds %q", name, needle)
			}
		}
	}
	// The slack refresh token rotates: no op carries it, even sealed.
	res, keys, _ := c.keys()
	for _, data := range blobs {
		var b OpBlob
		if blobKind(data) != blobOp || decodeStrict(data, &b) != nil {
			continue
		}
		st, ok := res.At(b.Header.Header.MHash)
		gk, haveKey := keys[st.Epoch]
		if !ok || !haveKey {
			t.Fatalf("c cannot open an op sealed under epoch %d", b.Header.Header.Epoch)
		}
		body, err := b.openBody(gk)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte(slackRefresh)) || bytes.Contains(body, []byte(slackAccess)) {
			t.Error("a rotating refresh token, or the access token it refreshes, is in a sealed op")
		}
	}
	_, cred, _ := c.account("slack", "team")
	if cred.RefreshToken != "" || cred.RefreshHome != a.id() {
		t.Errorf("c's slack credential = %+v, want no token and a as its home", cred)
	}
}

func TestOpsStayTheSameSizeAsTheGroupWrites(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	acct := a.connect("github", "me", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	statuses := []string{vault.AccountNeedsReauth, vault.AccountActive}
	for i := range 30 {
		acct.Status = statuses[i%2]
		_, err := a.store.UpdateAccount(ctx, acct)
		a.must(err)
		a.sync()
		b.connect("github", "b"+string(rune('a'+i%26))+string(rune('a'+i/26)), vault.Credential{AccessToken: githubToken})
		b.sync()
	}
	ops := w.opBlobs(a.id())
	sizes := map[int]bool{}
	for _, op := range ops[len(ops)-20:] {
		sizes[len(encode(op))/32] = true
	}
	if len(sizes) > 2 {
		t.Errorf("a's op blobs keep changing size: %v", sizes)
	}
	for _, op := range ops {
		if len(op.Gossip) > 1 {
			t.Errorf("an op gossips %d headers in a group of two", len(op.Gossip))
		}
	}
}

func TestARetriedUploadAfterALostAcknowledgementSendsTheSameBytes(t *testing.T) {
	forEachBackend(t, retriedUploadSendsTheSameBytes)
}

func retriedUploadSendsTheSameBytes(t *testing.T, w *world) {
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	before := len(w.opBlobs(a.id()))
	a.connect("github", "me", vault.Credential{AccessToken: githubToken})
	queued := a.status().Unpushed
	a.box.lostAcks = 1
	if _, err := a.eng.Sync(context.Background()); err == nil {
		t.Fatal("a lost acknowledgement looked like success")
	}
	if st := a.status(); st.Unpushed != queued {
		t.Errorf("unpushed = %d, want all %d ops still queued", st.Unpushed, queued)
	}
	a.sync()
	if got := len(w.opBlobs(a.id())); got != before+queued {
		t.Errorf("%d new op blobs, want %d: a retry must resend the same bytes", got-before, queued)
	}
	b.sync()
	if st := b.status(); len(st.Misbehaving) != 0 {
		t.Errorf("a retry looked like equivocation: %v", st.Misbehaving)
	}
	if _, _, found := b.account("github", "me"); !found {
		t.Error("the retried op did not arrive")
	}
}

func TestAMailboxThatDropsReordersOrReplaysBlobsChangesNothing(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	group := w.group(a)
	a.connect("github", "one", vault.Credential{AccessToken: githubToken})
	a.sync()
	first := w.opBlobs(a.id())
	a.connect("github", "two", vault.Credential{AccessToken: githubToken})
	a.connect("github", "three", vault.Credential{AccessToken: githubToken})
	a.sync()
	all := w.opBlobs(a.id())
	dropped := nameOf(encode(all[len(first)]))
	b.box.hide(dropped)
	b.box.reverse = true
	r := b.sync()
	if _, _, found := b.account("github", "one"); !found {
		t.Fatal("the op before the hole did not arrive")
	}
	if _, _, found := b.account("github", "three"); found || r.Waiting == 0 {
		t.Errorf("an op past a hole was applied (waiting %d)", r.Waiting)
	}
	b.box.reveal()
	r = b.sync()
	for _, alias := range []string{"two", "three"} {
		if _, _, found := b.account("github", alias); !found {
			t.Errorf("github:%s missing once the hole was filled: %+v", alias, r)
		}
	}
	before := b.state()
	for _, op := range all {
		w.put(group, encode(op)) // replayed: the same names, the same bytes
	}
	a.must(b.store.ForgetSeenBlobs(ctx))
	b.sync()
	if b.state() != before {
		t.Error("replayed blobs changed the state")
	}
	if st := b.status(); len(st.Misbehaving) != 0 {
		t.Error("a replay looked like equivocation")
	}
}

func TestAForgedOrStaleChainChangeIsIgnored(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	group := w.group(a)
	head := b.status().Membership
	res, _, _ := b.keys()
	// b, a member but not the primary, signs a handover to itself.
	_, _, bid := b.keys()
	forged := res.Head().NewHandover(b.id())
	forged.Sign(b.id(), bid.keys.Ed25519)
	w.put(group, encode(changeBlob{T: blobChange, Change: forged.Marshal()}))
	// An old change again, and junk.
	w.put(group, encode(changeBlob{T: blobChange, Change: res.Line[0].Marshal()}))
	w.put(group, []byte(`{"t":"change","change":{"v":1}}`))
	a.sync()
	b.sync()
	for _, n := range []*node{a, b} {
		if st := n.status(); st.Membership != head || st.Devices[0].ID != a.id() || !st.Devices[0].Primary {
			t.Errorf("%s moved: %+v", n.name, st)
		}
	}
	if _, err := b.eng.Invite(ctx); !errors.Is(err, ErrNotPrimary) {
		t.Errorf("a member invited: %v", err)
	}
}

func TestAPendingMembersSignatureIsRefusedExceptItsAccept(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, p := w.node("a"), w.node("p")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	p.must(p.eng.RequestJoin(ctx, inv.Code, w.folder))
	_, err = a.eng.Enroll(ctx, p.id())
	a.must(err)
	_, _, err = p.eng.MyPairing(ctx)
	p.must(err)
	res, _, pid := p.keys()
	c := res.Head().NewHandover(a.id())
	c.Sign(p.id(), pid.keys.Ed25519)
	w.put(w.group(a), encode(changeBlob{T: blobChange, Change: c.Marshal()}))
	a.sync()
	if st := a.status(); st.Membership != res.Head().Seq {
		t.Errorf("a pending device's change was accepted")
	}
	p.must(p.accept())
	if pairing, err := a.eng.PendingPairing(ctx, p.id()); err != nil || !pairing.Accepted {
		t.Errorf("the accept was not found: %+v %v", pairing, err)
	}
}

func TestNoEnvelopeBeforeBothSidesConfirm(t *testing.T) {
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
	if err := a.confirm(b.id()); !errors.Is(err, ErrNotAccepted) {
		t.Fatalf("confirm before the device accepted: %v", err)
	}
	b.must(b.accept())
	r := b.sync()
	if r.Pulled != 0 || r.Waiting == 0 {
		t.Errorf("a pending device read ops: %+v", r)
	}
	for _, c := range b.status().Devices {
		if c.ID == b.id() && c.Status != membership.Pending {
			t.Errorf("b is %s", c.Status)
		}
	}
	res, keys, _ := b.keys()
	if len(keys) != 0 {
		t.Error("b holds a group key before the primary confirmed")
	}
	for _, c := range res.Line {
		for _, env := range append(c.Envelopes, envelopesOf(c)...) {
			if env.To == b.id() {
				t.Error("an envelope was sealed to b before both sides confirmed")
			}
		}
	}
	a.must(a.confirm(b.id()))
	b.sync()
	if _, _, found := b.account("github", "me"); !found {
		t.Error("b cannot read after it was confirmed")
	}
}

func envelopesOf(c membership.Change) []membership.Envelope {
	if c.Keys == nil {
		return nil
	}
	return c.Keys.Envelopes
}

func TestASwappedJoinRequestAndAReplayedInviteAreRefused(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b, mallory := w.node("a"), w.node("b"), w.node("mallory")
	a.init()
	group := w.group(a)
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.folder))
	// The mailbox swaps the device's keys for its own.
	var swapped joinBlob
	for _, data := range w.blobs() {
		if blobKind(data) == blobJoin {
			_ = json.Unmarshal(data, &swapped)
		}
	}
	_, _, mid := mallory.keys2()
	swapped.Request.Keys = mid.member().PublicKeys
	w.put(group, encode(swapped))
	pending, err := a.eng.JoinRequests(ctx)
	a.must(err)
	if len(pending) != 1 || pending[0].Device != b.id() {
		t.Fatalf("pending = %+v, want only b's genuine request", pending)
	}
	_, err = a.eng.Enroll(ctx, b.id())
	a.must(err)
	// The same code used again by another device.
	mallory.must(mallory.eng.RequestJoin(ctx, inv.Code, w.folder))
	pending, _ = a.eng.JoinRequests(ctx)
	for _, p := range pending {
		if p.Device == mallory.id() {
			t.Error("an invite was accepted twice")
		}
	}
	if _, err := a.eng.Enroll(ctx, mallory.id()); !errors.Is(err, ErrNotPending) {
		t.Errorf("enrolling with a used invite: %v", err)
	}
	// An expired invite.
	inv2, _ := a.eng.Invite(ctx)
	w.clock.advance(InviteLifetime + time.Second)
	c := w.node("c")
	c.must(c.eng.RequestJoin(ctx, inv2.Code, w.folder))
	if _, err := a.eng.Enroll(ctx, c.id()); !errors.Is(err, ErrNotPending) {
		t.Errorf("an expired invite: %v", err)
	}
}

// keys2 is n's identity before it is in any group.
func (n *node) keys2() (struct{}, struct{}, identity) {
	id, err := n.eng.identity(context.Background())
	n.must(err)
	return struct{}{}, struct{}{}, id
}

func TestTwoOfflineClientAddsAndAliasCreationsEndInOneConflictEach(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	w.pair(a, b)
	a.must(a.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: clientSecretA}))
	a.connect("gmail", "work", gmailCred())
	w.clock.advance(time.Minute)
	b.must(b.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-b", ClientSecret: clientSecretB}))
	b.connect("gmail", "work", gmailCred())
	a.sync()
	b.sync()
	a.sync()
	for _, n := range []*node{a, b} {
		conflicts, _ := n.store.Conflicts(ctx)
		if len(conflicts) != 2 {
			t.Errorf("%s conflicts = %+v, want one alias and one client conflict", n.name, conflicts)
		}
	}
	if a.state() != b.state() {
		t.Fatalf("a and b differ:\n%s\n---\n%s", a.state(), b.state())
	}
	claims, err := b.store.ConflictClaims(ctx)
	b.must(err)
	var loser string
	for _, c := range claims {
		if c.Kind == vault.ConflictAlias && !c.Holder {
			loser = c.RecordID
		}
	}
	w.clock.advance(time.Minute)
	b.must(b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.PickAlias(ctx, "gmail", "work", loser) }))
	b.sync()
	a.sync()
	for _, n := range []*node{a, b} {
		acct, _, _ := n.account("gmail", "work")
		if acct.RecordID != loser {
			t.Errorf("%s holds %s after the pick, want %s", n.name, acct.RecordID, loser)
		}
	}
}

func TestAStatusOpJudgingAnOldCredentialIsIgnored(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	acct := a.connect("github", "me", vault.Credential{AccessToken: githubToken})
	a.init()
	w.pair(a, b)
	// b reconnects; a, not yet aware, judges the old connection dead.
	bAcct, _, _ := b.account("github", "me")
	w.clock.advance(time.Minute)
	b.must(b.store.PutCredential(ctx, bAcct.ID, vault.Credential{AccessToken: githubToken + "-new"}))
	w.clock.advance(time.Minute)
	acct.Status = vault.AccountNeedsReauth
	_, err := a.store.UpdateAccount(ctx, acct)
	a.must(err)
	a.sync()
	b.sync()
	a.sync()
	for _, n := range []*node{a, b} {
		got, cred, _ := n.account("github", "me")
		if got.Status != vault.AccountActive || cred.AccessToken != githubToken+"-new" {
			t.Errorf("%s: status %s token new=%v", n.name, got.Status, cred.AccessToken == githubToken+"-new")
		}
	}
}

func TestARotatingAccountStaysHomeUntilSyncHomeMovesIt(t *testing.T) {
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.connect("slack", "team", vault.Credential{AccessToken: slackAccess, RefreshToken: slackRefresh})
	a.init()
	w.pair(a, b)
	_, cred, found := b.account("slack", "team")
	if !found || cred.RefreshHome != a.id() || cred.RefreshToken != "" {
		t.Fatalf("b's slack = %+v", cred)
	}
	// `sync home` on b: a fresh consent there stores b's own refresh token.
	acct, _, _ := b.account("slack", "team")
	w.clock.advance(time.Minute)
	b.must(b.store.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: slackAccess + "-b", RefreshToken: slackRefresh + "-b"}))
	b.sync()
	a.sync()
	if _, cred, _ := a.account("slack", "team"); cred.RefreshToken != "" || cred.RefreshHome != b.id() {
		t.Errorf("the old home kept its token: %+v", cred)
	}
	if _, cred, _ := b.account("slack", "team"); cred.RefreshToken != slackRefresh+"-b" || cred.RefreshHome != "" {
		t.Errorf("the new home's credential = %+v", cred)
	}
}
