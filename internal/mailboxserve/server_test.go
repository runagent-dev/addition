package mailboxserve_test

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// device is a sync device's id and keys, made here without a vault.
type device struct {
	id   string
	sign ed25519.PrivateKey
	x    *ecdh.PrivateKey
}

func newDevice(t *testing.T) device {
	t.Helper()
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, sign, _ := ed25519.GenerateKey(rand.Reader)
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	raw[6], raw[8] = raw[6]&0x0f|0x40, raw[8]&0x3f|0x80
	h := hex.EncodeToString(raw)
	return device{id: h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], sign: sign, x: x}
}

func (d device) member() membership.Device {
	return membership.Device{ID: d.id, PublicKeys: membership.PublicKeys{Exchange: d.x.PublicKey().Bytes(), Signing: d.sign.Public().(ed25519.PublicKey)}}
}

// chain is a group's membership built change by change, as its primary would.
type chain struct {
	t       *testing.T
	primary device
	rk      syncrypto.RecoveryKey
	gk      syncrypto.GroupKey
	changes []membership.Change
}

func newChain(t *testing.T) *chain {
	t.Helper()
	rk, _ := syncrypto.NewRecoveryKey(rand.Reader)
	p := newDevice(t)
	create, gk, err := membership.NewCreate(rand.Reader, p.member(), p.sign, rk, "https://mailbox.example")
	if err != nil {
		t.Fatal(err)
	}
	return &chain{t: t, primary: p, rk: rk, gk: gk, changes: []membership.Change{create}}
}

func (c *chain) group() string { return c.changes[0].Hash() }

func (c *chain) head() membership.State {
	res, err := membership.Resolve(c.group(), c.changes, "")
	if err != nil {
		c.t.Fatal(err)
	}
	return res.Head()
}

func (c *chain) add(ch membership.Change) membership.Change {
	ch.Sign(c.primary.id, c.primary.sign)
	c.changes = append(c.changes, ch)
	return ch
}

func (c *chain) enroll(d device) membership.Change { return c.add(c.head().NewEnroll(d.member(), "")) }

func (c *chain) accept(d device) membership.Accept {
	a := membership.Accept{Group: c.group(), Device: d.id, Enroll: c.head().EnrolledBy(d.id)}
	a.Sign(d.sign)
	return a
}

func (c *chain) confirm(d device) membership.Change {
	ch, err := c.head().NewConfirm(rand.Reader, c.accept(d), c.gk)
	if err != nil {
		c.t.Fatal(err)
	}
	return c.add(ch)
}

func (c *chain) remove(d device) membership.Change {
	ch, gk, err := c.head().NewRemove(rand.Reader, membership.Position{Device: d.id}, nil, c.gk)
	if err != nil {
		c.t.Fatal(err)
	}
	c.gk = gk
	return c.add(ch)
}

func changeBlob(c membership.Change) []byte { return syncengine.ChangeBlob(c) }

// op is a signed op of d at seq n, sealed under the chain's current key, carrying body.
func (c *chain) op(d device, n int, body ...byte) []byte {
	c.t.Helper()
	head := c.head()
	prev := ""
	if n > 1 {
		prev = strings.Repeat("a", 64)
	}
	if body == nil {
		body = fmt.Appendf(nil, "op %d", n)
	}
	h := syncengine.CoreHeader{V: 1, Group: c.group(), Device: d.id, Seq: int64(n), Prev: prev, Epoch: head.Epoch, MSeq: head.Seq, MHash: head.Head}
	blob, err := syncengine.NewOpBlob(rand.Reader, h, body, c.gk, d.sign)
	if err != nil {
		c.t.Fatal(err)
	}
	return blob
}

// join is d's signed join request on the invite named.
func (c *chain) join(d device, invite string) []byte {
	req := syncengine.JoinRequest{Group: c.group(), Invite: invite, Device: d.id, Keys: d.member().PublicKeys}
	reqJSON, _ := json.Marshal(req)
	mac := bytes.Repeat([]byte{7}, 32)
	sig := syncrypto.Sign(d.sign, "addition-sync-join/v1", append(reqJSON, mac...))
	out, _ := json.Marshal(map[string]any{"t": "join", "request": req, "mac": mac, "sig": sig})
	return out
}

// harness is one mailbox serve behind httptest, its clock and its log.
type harness struct {
	t     *testing.T
	dir   string
	clock *clock
	log   *bytes.Buffer
	srv   *mailboxserve.Server
	http  *httptest.Server
}

func newHarness(t *testing.T, limits mailboxserve.Limits) *harness {
	t.Helper()
	h := &harness{t: t, dir: t.TempDir(), clock: &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}, log: &bytes.Buffer{}}
	h.start(limits)
	return h
}

func (h *harness) start(limits mailboxserve.Limits) {
	if h.srv != nil {
		_ = h.srv.Close()
	}
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: h.dir, Now: h.clock.Now, Log: &lockedWriter{w: h.log}, Limits: limits})
	if err != nil {
		h.t.Fatal(err)
	}
	h.srv = srv
	h.http = httptest.NewServer(srv)
	h.t.Cleanup(h.http.Close)
	h.t.Cleanup(func() { _ = srv.Close() })
}

type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (h *harness) setupCode() string {
	h.t.Helper()
	code, err := h.srv.NewSetupCode()
	if err != nil {
		h.t.Fatal(err)
	}
	return code
}

// client is a network mailbox client speaking with creds.
func (h *harness) client(creds mailbox.Credentials, setup string) *mailbox.Remote {
	h.t.Helper()
	r, err := mailbox.OpenRemote(h.http.URL, mailbox.RemoteOptions{Client: h.http.Client(), Setup: setup, Now: h.clock.Now})
	if err != nil {
		h.t.Fatal(err)
	}
	r.UseCredentials(func(context.Context) (mailbox.Credentials, error) { return creds, nil })
	return r
}

func as(d device) mailbox.Credentials { return mailbox.Credentials{Device: d.id, DeviceKey: d.sign} }

// created binds a fresh server to c's group and returns the primary's client.
func (h *harness) created(c *chain) *mailbox.Remote {
	h.t.Helper()
	p := h.client(as(c.primary), h.setupCode())
	if _, err := p.Put(context.Background(), c.group(), changeBlob(c.changes[0])); err != nil {
		h.t.Fatalf("creating the group: %v", err)
	}
	return p
}

func (h *harness) publish(box *mailbox.Remote, group string, blobs ...[]byte) []string {
	h.t.Helper()
	var names []string
	for _, b := range blobs {
		name, err := box.Put(context.Background(), group, b)
		if err != nil {
			h.t.Fatalf("put: %v", err)
		}
		names = append(names, name)
	}
	return names
}

func TestASetupCodeBindsTheServerToTheGroupItCreates(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	create := changeBlob(c.changes[0])
	if _, err := h.client(as(c.primary), "").Put(ctx, c.group(), create); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("creating a group without the setup code = %v", err)
	}
	code := h.setupCode()
	if _, err := h.client(as(c.primary), "WRONG-CODE-0000").Put(ctx, c.group(), create); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a wrong setup code = %v", err)
	}
	other := newChain(t)
	if _, err := h.client(as(c.primary), code).Put(ctx, other.group(), create); err == nil {
		t.Fatal("a create stored under another group's id")
	}
	p := h.client(as(c.primary), code)
	if _, err := p.Put(ctx, c.group(), create); err != nil {
		t.Fatalf("creating the group = %v", err)
	}
	if _, err := h.client(as(other.primary), code).Put(ctx, other.group(), changeBlob(other.changes[0])); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a used setup code created a second group: %v", err)
	}
	ops := h.publish(p, c.group(), c.op(c.primary, 1), c.op(c.primary, 2))
	names, _, err := p.List(ctx, c.group(), "")
	if err != nil || len(names) != 3 || !slices.Contains(names, ops[1]) {
		t.Fatalf("the primary lists %v, %v", names, err)
	}
	stale := h.setupCode()
	h.clock.advance(mailboxserve.SetupLifetime + time.Minute)
	if _, err := h.client(as(other.primary), stale).Put(ctx, other.group(), changeBlob(other.changes[0])); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("an expired setup code = %v", err)
	}
	if _, _, err := h.client(as(other.primary), "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a stranger listing the group = %v", err)
	}
}

// raw sends one hand-made request, signed by d unless sig is given.
type rawRequest struct {
	method, path, query string
	body                []byte
	date                time.Time
	nonce               string
	device              string
	sign                ed25519.PrivateKey
	signedBody          []byte
}

func (h *harness) send(r rawRequest) int {
	h.t.Helper()
	target := h.http.URL + r.path
	if r.query != "" {
		target += "?" + r.query
	}
	req, _ := http.NewRequest(r.method, target, bytes.NewReader(r.body))
	if r.sign != nil {
		signed := r.body
		if r.signedBody != nil {
			signed = r.signedBody
		}
		m := mailbox.Request{V: 1, Method: r.method, Path: r.path, Query: r.query, Date: r.date.UnixMilli(), Nonce: r.nonce,
			Body: mailbox.BodyHash(signed), Signer: r.device}
		req.Header.Set(mailbox.HeaderDate, strconv.FormatInt(m.Date, 10))
		req.Header.Set(mailbox.HeaderNonce, r.nonce)
		req.Header.Set(mailbox.HeaderBodyHash, m.Body)
		req.Header.Set(mailbox.HeaderDevice, r.device+" "+base64.StdEncoding.EncodeToString(mailbox.SignRequest(r.sign, m)))
	}
	resp, err := h.http.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestUnsignedForgedAndReplayedRequestsAreRefused(t *testing.T) {
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	h.created(c)
	stranger := newDevice(t)
	path := "/v1/groups/" + c.group() + "/blobs"
	now := h.clock.Now()
	swapped := c.op(c.primary, 9)
	ok := rawRequest{method: http.MethodGet, path: path, date: now, nonce: strings.Repeat("01", 16), device: c.primary.id, sign: c.primary.sign}
	if code := h.send(ok); code != http.StatusOK {
		t.Fatalf("a signed list = %d", code)
	}
	if code := h.send(ok); code != http.StatusUnauthorized {
		t.Fatalf("the same request replayed = %d", code)
	}
	cases := map[string]rawRequest{
		"unsigned":    {method: http.MethodGet, path: path},
		"forged":      {method: http.MethodGet, path: path, date: now, nonce: strings.Repeat("02", 16), device: c.primary.id, sign: stranger.sign},
		"stale":       {method: http.MethodGet, path: path, date: now.Add(-6 * time.Minute), nonce: strings.Repeat("03", 16), device: c.primary.id, sign: c.primary.sign},
		"future":      {method: http.MethodGet, path: path, date: now.Add(6 * time.Minute), nonce: strings.Repeat("04", 16), device: c.primary.id, sign: c.primary.sign},
		"short nonce": {method: http.MethodGet, path: path, date: now, nonce: "05", device: c.primary.id, sign: c.primary.sign},
		"swapped body": {method: http.MethodPut, path: path + "/" + mailbox.Name(swapped), body: swapped, signedBody: c.op(c.primary, 8),
			date: now, nonce: strings.Repeat("06", 16), device: c.primary.id, sign: c.primary.sign},
		"other query": {method: http.MethodGet, path: path, query: "after=1", date: now, nonce: strings.Repeat("07", 16), device: c.primary.id, sign: c.primary.sign},
	}
	for name, r := range cases {
		if name == "other query" {
			r.query = "after=2" // signed for after=1 below
		}
		code := h.sendSignedFor(r, name == "other query")
		if code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, code)
		}
	}
	if names := h.storedNames(c.group()); slices.Contains(names, mailbox.Name(swapped)) {
		t.Fatal("the swapped body was stored")
	}
}

// sendSignedFor signs r for after=1 when otherQuery is set, then sends it with its own query.
func (h *harness) sendSignedFor(r rawRequest, otherQuery bool) int {
	h.t.Helper()
	if !otherQuery {
		return h.send(r)
	}
	target := h.http.URL + r.path + "?" + r.query
	req, _ := http.NewRequest(r.method, target, nil)
	m := mailbox.Request{V: 1, Method: r.method, Path: r.path, Query: "after=1", Date: r.date.UnixMilli(), Nonce: r.nonce, Body: mailbox.BodyHash(nil), Signer: r.device}
	req.Header.Set(mailbox.HeaderDate, strconv.FormatInt(m.Date, 10))
	req.Header.Set(mailbox.HeaderNonce, r.nonce)
	req.Header.Set(mailbox.HeaderBodyHash, m.Body)
	req.Header.Set(mailbox.HeaderDevice, r.device+" "+base64.StdEncoding.EncodeToString(mailbox.SignRequest(r.sign, m)))
	resp, err := h.http.Client().Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func (h *harness) storedNames(group string) []string {
	h.t.Helper()
	folder, err := mailbox.OpenFolder(h.dir)
	if err != nil {
		h.t.Fatal(err)
	}
	names, _, err := folder.List(context.Background(), group, "")
	if err != nil {
		h.t.Fatal(err)
	}
	return names
}

func TestInviteTokensAllowOneJoinAndOneAcceptAndExpire(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	ops := h.publish(p, c.group(), c.op(c.primary, 1))
	member := newDevice(t)
	h.publish(p, c.group(), changeBlob(c.enroll(member)))
	h.publish(p, c.group(), changeBlob(c.confirm(member)))

	secret := []byte("0123456789abcdef")
	token := mailbox.InviteToken(secret)
	if err := h.client(as(member), "").RegisterInvite(ctx, c.group(), mailbox.TokenHash(token), h.clock.Now().Add(15*time.Minute)); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a member that is not the primary registered an invite: %v", err)
	}
	if err := p.RegisterInvite(ctx, c.group(), mailbox.TokenHash(token), h.clock.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	joiner := newDevice(t)
	withToken := mailbox.Credentials{Device: joiner.id, DeviceKey: joiner.sign, Invite: token}
	j := h.client(withToken, "")
	names, _, err := j.List(ctx, c.group(), "")
	if err != nil || len(names) != 3 || slices.Contains(names, ops[0]) {
		t.Fatalf("an invite lists %v, %v; want the three changes only", names, err)
	}
	if _, err := j.Get(ctx, c.group(), ops[0]); err == nil {
		t.Fatal("an invite read an op")
	}
	if _, err := j.Put(ctx, c.group(), c.op(c.primary, 2)); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("an invite wrote an op: %v", err)
	}
	join := c.join(joiner, inviteOne)
	if _, err := j.Put(ctx, c.group(), join); err != nil {
		t.Fatalf("the join request = %v", err)
	}
	if _, err := j.Put(ctx, c.group(), join); err != nil {
		t.Fatalf("the same join request again (a lost acknowledgement) = %v", err)
	}
	if _, err := j.Put(ctx, c.group(), c.join(newDevice(t), inviteOne)); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a second join request on one invite = %v", err)
	}
	h.publish(p, c.group(), changeBlob(c.enroll(joiner)))
	accept := syncengine.AcceptBlob(c.accept(joiner))
	if _, err := j.Put(ctx, c.group(), accept); err != nil {
		t.Fatalf("the acceptance = %v", err)
	}
	second := newDevice(t)
	h.publish(p, c.group(), changeBlob(c.enroll(second)))
	if _, err := j.Put(ctx, c.group(), syncengine.AcceptBlob(c.accept(second))); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a second acceptance on one invite = %v", err)
	}

	late := mailbox.InviteToken([]byte("fedcba9876543210"))
	if err := p.RegisterInvite(ctx, c.group(), mailbox.TokenHash(late), h.clock.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	h.clock.advance(16 * time.Minute)
	if _, _, err := h.client(mailbox.Credentials{Invite: late}, "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("an expired invite = %v", err)
	}
}

func TestAPendingDeviceAcceptsWithItsOwnKeyAndReadsOnlyTheChain(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	ops := h.publish(p, c.group(), c.op(c.primary, 1))
	pending := newDevice(t)
	h.publish(p, c.group(), changeBlob(c.enroll(pending)))
	box := h.client(as(pending), "")
	if names, _, err := box.List(ctx, c.group(), ""); err != nil || len(names) != 2 || slices.Contains(names, ops[0]) {
		t.Fatalf("a pending device lists %v, %v", names, err)
	}
	if _, err := box.Put(ctx, c.group(), syncengine.AcceptBlob(c.accept(pending))); err != nil {
		t.Fatalf("its own acceptance = %v", err)
	}
	other := newDevice(t)
	forged := membership.Accept{Group: c.group(), Device: other.id, Enroll: c.head().EnrolledBy(pending.id)}
	forged.Sign(other.sign)
	if _, err := box.Put(ctx, c.group(), syncengine.AcceptBlob(forged)); err == nil {
		t.Fatal("an acceptance for another device was stored")
	}
	if _, err := box.Put(ctx, c.group(), c.op(c.primary, 2)); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("a pending device wrote an op: %v", err)
	}
}

func TestARemovedDeviceReadsTheChainButCannotWrite(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), changeBlob(c.enroll(b)), changeBlob(c.confirm(b)))
	box := h.client(as(b), "")
	ops := h.publish(box, c.group(), c.op(b, 1))
	bLate := c.op(b, 2)
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	names, _, err := box.List(ctx, c.group(), "")
	if err != nil || len(names) != 4 || slices.Contains(names, ops[0]) {
		t.Fatalf("the removed device lists %v, %v; want the chain only", names, err)
	}
	for _, n := range names {
		if _, err := box.Get(ctx, c.group(), n); err != nil {
			t.Fatalf("the removed device cannot read a change: %v", err)
		}
	}
	if _, err := box.Get(ctx, c.group(), ops[0]); err == nil {
		t.Fatal("the removed device read an op")
	}
	if _, err := box.Put(ctx, c.group(), bLate); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("the removed device wrote: %v", err)
	}
	if _, err := box.Put(ctx, c.group(), h.blob(c.group(), ops[0])); err != nil {
		t.Fatalf("re-sending a blob already stored = %v", err)
	}
	junk := membership.Change{V: 1, Group: c.group(), Kind: membership.Handover, Seq: 99}
	if _, err := box.Put(ctx, c.group(), changeBlob(junk)); err == nil {
		t.Fatal("an invalid membership change was stored")
	}
}

func TestTheRecoveryKeyReadsAndWritesEverything(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	ops := h.publish(p, c.group(), c.op(c.primary, 1))
	rec := h.client(mailbox.Credentials{Recovery: c.rk.Signer()}, "")
	names, _, err := rec.List(ctx, c.group(), "")
	if err != nil || !slices.Contains(names, ops[0]) {
		t.Fatalf("the recovery key lists %v, %v", names, err)
	}
	if _, err := rec.Put(ctx, c.group(), c.op(c.primary, 2)); err != nil {
		t.Fatalf("the recovery key writes: %v", err)
	}
	wrong, _ := syncrypto.NewRecoveryKey(rand.Reader)
	if _, _, err := h.client(mailbox.Credentials{Recovery: wrong.Signer()}, "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("another recovery key = %v", err)
	}
}

func TestSizeCapsAndRateLimits(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{GroupBytes: 6000, Burst: 40, PerSecond: 1})
	c := newChain(t)
	p := h.created(c)
	if _, err := p.Put(ctx, c.group(), make([]byte, mailbox.MaxBlob+1)); !errors.Is(err, mailbox.ErrTooLarge) {
		t.Fatalf("an oversized blob = %v", err)
	}
	if _, err := p.Put(ctx, c.group(), c.op(c.primary, 1, bytes.Repeat([]byte("x"), 2000)...)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Put(ctx, c.group(), c.op(c.primary, 2, bytes.Repeat([]byte("y"), 2000)...)); !errors.Is(err, mailbox.ErrFull) {
		t.Fatalf("a group past its byte cap = %v", err)
	}
	var busy error
	for range 60 {
		if _, _, err := p.List(ctx, c.group(), ""); err != nil {
			busy = err
			break
		}
	}
	if !errors.Is(busy, mailbox.ErrBusy) {
		t.Fatalf("past the burst = %v", busy)
	}
	if wait, ok := mailbox.RetryAfter(busy); !ok || wait < time.Second {
		t.Errorf("the rate limit asks the client to wait %v, %v", wait, ok)
	}
	h.clock.advance(time.Minute)
	if _, _, err := p.List(ctx, c.group(), ""); err != nil {
		t.Fatalf("after the bucket refilled = %v", err)
	}
}

func TestNothingABlobHoldsReachesTheLog(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	marker := "SEALED-BODY-MARKER-0001"
	h.publish(p, c.group(), c.op(c.primary, 1, []byte(marker)...))
	names, _, _ := p.List(ctx, c.group(), "")
	for _, n := range names {
		_, _ = p.Get(ctx, c.group(), n)
	}
	log := h.log.String()
	if log == "" {
		t.Fatal("the server logged nothing")
	}
	for _, bad := range []string{marker, `"t":"op"`, mailbox.HeaderDevice, base64.StdEncoding.EncodeToString(c.primary.sign.Public().(ed25519.PublicKey))} {
		if strings.Contains(log, bad) {
			t.Fatalf("the log holds %q:\n%s", bad, log)
		}
	}
}

// dropping is a transport that loses the response of the first n requests after the server handled them.
type dropping struct {
	base http.RoundTripper
	mu   sync.Mutex
	n    int
}

func (d *dropping) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := d.base.RoundTrip(r)
	d.mu.Lock()
	defer d.mu.Unlock()
	if err == nil && d.n > 0 {
		d.n--
		_ = resp.Body.Close()
		return nil, errors.New("connection reset by peer")
	}
	return resp, err
}

func TestALostAcknowledgementIsRetriedWithoutASecondBlob(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	h.created(c)
	lossy := &http.Client{Transport: &dropping{base: h.http.Client().Transport, n: 1}}
	r, err := mailbox.OpenRemote(h.http.URL, mailbox.RemoteOptions{Client: lossy, Now: h.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	r.UseCredentials(func(context.Context) (mailbox.Credentials, error) { return as(c.primary), nil })
	one := c.op(c.primary, 1)
	name, err := r.Put(ctx, c.group(), one)
	if err != nil || name != mailbox.Name(one) {
		t.Fatalf("a put whose first answer was lost = %s, %v", name, err)
	}
	names, _, _ := r.List(ctx, c.group(), "")
	if len(names) != 2 {
		t.Fatalf("names = %v; want the create and one op", names)
	}
}

func TestStorageAndOrderSurviveARestartAndTheCursorPages(t *testing.T) {
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	first := h.publish(p, c.group(), c.op(c.primary, 1), c.op(c.primary, 2))
	all, cursor, err := p.List(ctx, c.group(), "")
	if err != nil || len(all) != 3 || all[1] != first[0] || cursor == "" {
		t.Fatalf("List = %v %q %v", all, cursor, err)
	}
	h.http.Close()
	h.start(mailboxserve.Limits{})
	h.clock.advance(mailboxserve.ReplayMargin + time.Second) // a restart refuses dates the last run may have taken
	p = h.client(as(c.primary), "")
	later := h.publish(p, c.group(), c.op(c.primary, 3))
	after, _, err := p.List(ctx, c.group(), cursor)
	if err != nil || !slices.Equal(after, later) {
		t.Fatalf("List after the cursor across a restart = %v, %v; want %v", after, err, later)
	}
	again, _, _ := p.List(ctx, c.group(), "")
	if !slices.Equal(again[:3], all) {
		t.Fatalf("the order changed across a restart: %v vs %v", again, all)
	}
}

func TestARequestDatedBeforeARestartIsRefused(t *testing.T) {
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	h.created(c)
	before := h.clock.Now()
	h.clock.advance(time.Second)
	h.http.Close()
	h.start(mailboxserve.Limits{})
	r := rawRequest{method: http.MethodGet, path: "/v1/groups/" + c.group() + "/blobs", date: before, nonce: strings.Repeat("0a", 16), device: c.primary.id, sign: c.primary.sign}
	if code := h.send(r); code != http.StatusUnauthorized {
		t.Fatalf("a request dated before the restart = %d", code)
	}
}

func TestTheRemoteClientWorksOverTLS(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	clk := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Now: clk.Now, Log: io.Discard})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(srv)
	defer ts.Close()
	code, _ := srv.NewSetupCode()
	c := newChain(t)
	r, err := mailbox.OpenRemote(ts.URL+"/", mailbox.RemoteOptions{Client: ts.Client(), Setup: code, Now: clk.Now})
	if err != nil {
		t.Fatal(err)
	}
	r.UseCredentials(func(context.Context) (mailbox.Credentials, error) { return as(c.primary), nil })
	if _, err := r.Put(ctx, c.group(), changeBlob(c.changes[0])); err != nil {
		t.Fatal(err)
	}
	if names, _, err := r.List(ctx, c.group(), ""); err != nil || len(names) != 1 {
		t.Fatalf("over TLS: %v %v", names, err)
	}
}

func TestListenRulesMirrorTheUI(t *testing.T) {
	for _, tc := range []struct {
		name string
		o    mailboxserve.ListenOptions
		ok   bool
	}{
		{"loopback", mailboxserve.ListenOptions{Host: "127.0.0.1"}, true},
		{"loopback v6", mailboxserve.ListenOptions{Host: "::1"}, true},
		{"every interface", mailboxserve.ListenOptions{Host: "0.0.0.0", TLSCert: "c", TLSKey: "k"}, false},
		{"a name", mailboxserve.ListenOptions{Host: "box.example"}, false},
		{"tailnet ip, plain", mailboxserve.ListenOptions{Host: "100.64.0.5", AllowHosts: []string{"box.tailnet.ts.net"}}, false},
		{"tailnet ip, tls", mailboxserve.ListenOptions{Host: "100.64.0.5", AllowHosts: []string{"box.tailnet.ts.net"}, TLSCert: "c", TLSKey: "k"}, true},
		{"tls without names", mailboxserve.ListenOptions{Host: "100.64.0.5", TLSCert: "c", TLSKey: "k"}, false},
		{"plain http allowed", mailboxserve.ListenOptions{Host: "100.64.0.5", AllowHosts: []string{"box.tailnet.ts.net"}, PlainHTTP: true}, true},
		{"cert without key", mailboxserve.ListenOptions{Host: "127.0.0.1", TLSCert: "c"}, false},
		{"bad port", mailboxserve.ListenOptions{Host: "127.0.0.1", Port: 70000}, false},
	} {
		o := tc.o
		if err := o.Normalize(); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

func TestAHostOutsideTheAllowListIsRefused(t *testing.T) {
	dir := t.TempDir()
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Log: io.Discard, AllowHosts: []string{"box.tailnet.ts.net"}})
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	defer ts.Close()
	for host, want := range map[string]int{"evil.example": http.StatusMisdirectedRequest, "box.tailnet.ts.net": http.StatusUnauthorized} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/groups/"+strings.Repeat("a", 64)+"/blobs", nil)
		req.Host = host
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("Host %s = %d, want %d", host, resp.StatusCode, want)
		}
	}
}

// blob reads a stored blob straight from disk.
func (h *harness) blob(group, name string) []byte {
	h.t.Helper()
	folder, _ := mailbox.OpenFolder(h.dir)
	data, err := folder.Get(context.Background(), group, name)
	if err != nil {
		h.t.Fatal(err)
	}
	return data
}

// inviteOne is an invite id as a join request carries it.
var inviteOne = strings.Repeat("ab", 16)
