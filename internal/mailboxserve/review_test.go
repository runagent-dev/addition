package mailboxserve_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncengine"
)

// branch resolves changes and returns the head they lead to.
func branch(t *testing.T, group string, changes ...membership.Change) membership.State {
	t.Helper()
	res, err := membership.Resolve(group, changes, "")
	if err != nil {
		t.Fatal(err)
	}
	return res.Head()
}

func TestARequestIsVerifiedWithTheKeyTheWinningLineLists(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	create := c.changes[0]
	root := branch(t, c.group(), create)
	takeover := func(number int64) membership.Change {
		ch, _, err := root.NewTakeover(rand.Reader, c.primary.member(), number, nil, nil, c.gk)
		if err != nil {
			t.Fatal(err)
		}
		ch.Sign(membership.RecoveryID, c.rk.Signer())
		return ch
	}
	sign := func(ch membership.Change) membership.Change { ch.Sign(c.primary.id, c.primary.sign); return ch }
	loser, winner := takeover(1), takeover(2)
	onlyLoser, x := newDevice(t), newDevice(t)
	xOther := newDevice(t)
	xOther.id = x.id // one id, another key, on the losing branch only
	enrollY := sign(branch(t, c.group(), create, loser).NewEnroll(onlyLoser.member(), ""))
	enrollXOther := sign(branch(t, c.group(), create, loser, enrollY).NewEnroll(xOther.member(), ""))
	enrollX := sign(branch(t, c.group(), create, winner).NewEnroll(x.member(), ""))
	h.publish(p, c.group(), changeBlob(loser), changeBlob(enrollY), changeBlob(enrollXOther), changeBlob(winner), changeBlob(enrollX))

	if _, _, err := h.client(as(onlyLoser), "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Errorf("a device only a losing branch lists was let in: %v", err)
	}
	if _, _, err := h.client(as(xOther), "").List(ctx, c.group(), ""); !errors.Is(err, mailbox.ErrDenied) {
		t.Errorf("a key only a losing branch lists was let in: %v", err)
	}
	if _, _, err := h.client(as(x), "").List(ctx, c.group(), ""); err != nil {
		t.Errorf("the winning line's key was refused: %v", err)
	}
}

func TestARewrappedChangeOrOpIsStoredOnceAndReadersHaveAQuota(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{ReaderBlobs: 1})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	joined := c.joined(b)
	h.publish(p, c.group(), joined...)
	confirm := joined[1]
	op := c.op(c.primary, 1)
	h.publish(p, c.group(), op)
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	before := len(h.storedNames(c.group()))

	rewrapped := append([]byte(`{"t":"change", `), confirm[len(`{"t":"change",`):]...)
	removed := h.client(as(b), "")
	if _, err := removed.Put(ctx, c.group(), rewrapped); err != nil {
		t.Fatalf("a rewrapped change = %v", err)
	}
	opAgain := append([]byte(`{ `), op[1:]...)
	if _, err := p.Put(ctx, c.group(), opAgain); err != nil {
		t.Fatalf("a rewrapped op = %v", err)
	}
	if after := len(h.storedNames(c.group())); after != before {
		t.Fatalf("rewrapped copies were stored: %d blobs, had %d", after, before)
	}
	// Two valid changes the primary has not uploaded: a removed device may publish one, then its quota is spent.
	e1, e2 := newDevice(t), newDevice(t)
	one := changeBlob(c.enroll(e1))
	two := changeBlob(c.enroll(e2))
	if _, err := removed.Put(ctx, c.group(), one); err != nil {
		t.Fatalf("a removed device publishing a valid change = %v", err)
	}
	if _, err := removed.Put(ctx, c.group(), two); err == nil {
		t.Fatal("a removed device stored past its quota")
	}
	if _, err := p.Put(ctx, c.group(), two); err != nil {
		t.Fatalf("the primary is bound by a reader's quota: %v", err)
	}
}

// slowPut opens a PUT whose body never finishes until the returned func runs.
func (h *harness) slowPut(c *chain, length int64) func() {
	h.t.Helper()
	pr, pw := io.Pipe()
	req := h.slowRequest(c, pr, length, true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		if resp, err := h.http.Client().Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	_, _ = pw.Write([]byte("x"))
	h.waitInFlight(1)
	return func() {
		_ = pw.CloseWithError(errors.New("gave up"))
		<-done
		h.waitInFlight(0)
	}
}

var slowNonce atomic.Int64

// slowRequest is a PUT whose body comes from body, signed by c's primary over a declared hash when signed.
func (h *harness) slowRequest(c *chain, body io.Reader, length int64, signed bool) *http.Request {
	path := "/v1/groups/" + c.group() + "/blobs/" + strings.Repeat("c", 64)
	req, _ := http.NewRequest(http.MethodPut, h.http.URL+path, body)
	req.ContentLength = length
	nonce := fmt.Sprintf("%032x", slowNonce.Add(1))
	m := mailbox.Request{V: 1, Method: http.MethodPut, Path: path, Date: h.clock.Now().UnixMilli(), Nonce: nonce,
		Body: mailbox.BodyHash(bytes.Repeat([]byte("x"), int(length))), Signer: c.primary.id}
	req.Header.Set(mailbox.HeaderDate, strconv.FormatInt(m.Date, 10))
	req.Header.Set(mailbox.HeaderNonce, nonce)
	req.Header.Set(mailbox.HeaderBodyHash, m.Body)
	sig := mailbox.SignRequest(c.primary.sign, m)
	if !signed {
		sig = mailbox.SignRequest(newDevice(h.t).sign, m)
	}
	req.Header.Set(mailbox.HeaderDevice, c.primary.id+" "+base64.StdEncoding.EncodeToString(sig))
	return req
}

func TestAnUnauthenticatedRequestHoldsNoPlaceForItsBody(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{PerIPConcurrent: 1})
	c := newChain(t)
	p := h.created(c)
	pr, pw := io.Pipe()
	defer pw.Close()
	answered := make(chan int, 1)
	go func() {
		resp, err := h.http.Client().Do(h.slowRequest(c, pr, 3000, false))
		if err != nil {
			answered <- 0
			return
		}
		_ = resp.Body.Close()
		answered <- resp.StatusCode
	}()
	_, _ = pw.Write([]byte("x"))
	select {
	case code := <-answered:
		if code != http.StatusUnauthorized {
			t.Fatalf("a forged slow request = %d", code)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the server read a forged request's body before judging it")
	}
	if _, _, err := p.List(ctx, c.group(), ""); err != nil {
		t.Fatalf("a signed request beside the forged one = %v", err)
	}
}

func TestTheClientAddressComesFromAProxyHeaderOnlyWhenConfigured(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, header := range []string{"", "X-Forwarded-For"} {
		dir := t.TempDir()
		clk := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
		srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Now: clk.Now, Log: io.Discard, ClientIPHeader: header,
			Limits: mailboxserve.Limits{Burst: 3, PerSecond: 0.001}})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		code, _ := srv.NewSetupCode()
		c := newChain(t)
		busy := 0
		for i := range 6 {
			client := &http.Client{Transport: forwarding{base: ts.Client().Transport, ip: fmt.Sprintf("192.0.2.%d", i)}}
			r, _ := mailbox.OpenRemote(ts.URL, mailbox.RemoteOptions{Client: client, Setup: code, Now: clk.Now})
			r.UseCredentials(func(context.Context) (mailbox.Credentials, error) { return as(c.primary), nil })
			if _, _, err := r.List(ctx, c.group(), ""); errors.Is(err, mailbox.ErrBusy) {
				busy++
			}
		}
		ts.Close()
		_ = srv.Close()
		if header == "" && busy == 0 {
			t.Error("a forwarded header was trusted without being configured")
		}
		if header != "" && busy != 0 {
			t.Errorf("with the header configured, %d distinct clients were limited as one", busy)
		}
	}
}

type forwarding struct {
	base http.RoundTripper
	ip   string
}

func (f forwarding) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Forwarded-For", f.ip)
	return f.base.RoundTrip(r)
}

// waitInFlight waits until n requests hold a place for their body.
func (h *harness) waitInFlight(n int) {
	h.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for mailboxserve.InFlight(h.srv) != n {
		if time.Now().After(deadline) {
			h.t.Fatalf("%d requests in flight, want %d", mailboxserve.InFlight(h.srv), n)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestBodiesInFlightAreCappedPerClientAndInAll(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for name, limits := range map[string]mailboxserve.Limits{
		"per client": {PerIPConcurrent: 1},
		"in all":     {PerIPConcurrent: 16, InFlightBytes: 4096},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, limits)
			c := newChain(t)
			p := h.created(c)
			release := h.slowPut(c, 3000)
			_, err := p.Put(ctx, c.group(), c.op(c.primary, 1, bytes.Repeat([]byte("z"), 2000)...))
			release()
			if !errors.Is(err, mailbox.ErrBusy) {
				t.Fatalf("a request past the cap = %v", err)
			}
			if _, err := p.Put(ctx, c.group(), c.op(c.primary, 1, bytes.Repeat([]byte("z"), 2000)...)); err != nil {
				t.Fatalf("after the slow request ended = %v", err)
			}
		})
	}
}

func TestARequestReplayedAfterARestartIsRefused(t *testing.T) {
	t.Parallel()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	h.created(c)
	r := rawRequest{method: http.MethodGet, path: "/v1/groups/" + c.group() + "/blobs", date: h.clock.Now(), nonce: strings.Repeat("0b", 16),
		device: c.primary.id, sign: c.primary.sign}
	if code := h.send(r); code != http.StatusOK {
		t.Fatalf("the first request = %d", code)
	}
	h.http.Close()
	h.start(mailboxserve.Limits{})
	if code := h.send(r); code != http.StatusUnauthorized {
		t.Fatalf("the same request after a restart = %d", code)
	}
	h.clock.advance(mailboxserve.ReplayMargin + time.Second)
	r.date, r.nonce = h.clock.Now(), strings.Repeat("0c", 16)
	if code := h.send(r); code != http.StatusOK {
		t.Fatalf("a fresh request after the restart = %d", code)
	}
}

func TestBlobsAreCheckedAsFarAsTheServerCan(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	stranger := newDevice(t)
	impostor := b
	impostor.sign = stranger.sign // b's id, another key
	badAccept := membership.Accept{Group: c.group(), Device: b.id, Enroll: strings.Repeat("d", 64)}
	badAccept.Sign(stranger.sign)
	for name, blob := range map[string][]byte{
		"plaintext":               []byte("hello"),
		"an op of nothing":        []byte(`{"t":"op","n":1}`),
		"a stranger's op":         c.op(stranger, 1),
		"an op under a wrong key": c.op(impostor, 1),
		"a forged acceptance":     syncengine.AcceptBlob(badAccept),
		"a join of nothing":       []byte(`{"t":"join","request":{}}`),
	} {
		if _, err := p.Put(ctx, c.group(), blob); err == nil {
			t.Errorf("%s was stored", name)
		}
	}
	if _, err := p.Put(ctx, c.group(), c.op(b, 1)); err != nil {
		t.Fatalf("a member's own op = %v", err)
	}
	c.add(c.head().NewMove(membership.Moved{Group: strings.Repeat("e", 64), Mailbox: "https://new.example"}))
	h.publish(p, c.group(), changeBlob(c.changes[len(c.changes)-1]))
	if _, err := p.Put(ctx, c.group(), c.op(b, 2)); err == nil {
		t.Fatal("an op sealed after the group moved was stored")
	}
}

func TestARestrictedListingCountsOnlyWhatItShows(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	h.publish(p, c.group(), c.op(c.primary, 1), c.op(c.primary, 2), changeBlob(c.remove(b)))
	names, cursor, err := h.client(as(b), "").List(ctx, c.group(), "")
	if err != nil || cursor != strconv.Itoa(len(names)) {
		t.Fatalf("a removed device's listing = %v, cursor %q, %v; the cursor counts hidden blobs", names, cursor, err)
	}
	h.publish(p, c.group(), c.op(c.primary, 3))
	more, next, err := h.client(as(b), "").List(ctx, c.group(), cursor)
	if err != nil || len(more) != 0 || next != cursor {
		t.Fatalf("after another op the removed device sees %v, cursor %q, %v", more, next, err)
	}
	slices.Sort(names)
	if !slices.Equal(names, h.changeNames(c.group())) {
		t.Fatalf("listed %v", names)
	}
}

// changeNames are the stored membership changes, in the order the server keeps.
func (h *harness) changeNames(group string) []string {
	var out []string
	for _, n := range h.storedNames(group) {
		if bytes.Contains(h.blob(group, n), []byte(`"t":"change"`)) {
			out = append(out, n)
		}
	}
	return out
}

// joined enrolls and confirms d: the two changes as the mailbox stores them.
func (c *chain) joined(d device) [][]byte {
	return [][]byte{changeBlob(c.enroll(d)), changeBlob(c.confirm(d))}
}

func TestAnInviteIsSpentBeforeItsSubmissionIsStored(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	token := mailbox.InviteToken([]byte("0123456789abcdef"))
	if err := p.RegisterInvite(ctx, c.group(), mailbox.TokenHash(token), h.clock.Now().Add(15*time.Minute)); err != nil {
		t.Fatal(err)
	}
	joiner := newDevice(t)
	j := h.client(mailbox.Credentials{Device: joiner.id, DeviceKey: joiner.sign, Invite: token}, "")
	join := c.join(joiner, "invite-one")
	mailboxserve.SetFailpoint(h.srv, func(step string) error {
		if step == "blob" {
			return errors.New("disk full")
		}
		return nil
	})
	if _, err := j.Put(ctx, c.group(), join); err == nil {
		t.Fatal("a join whose blob failed to store succeeded")
	}
	mailboxserve.SetFailpoint(h.srv, nil)
	if _, err := j.Put(ctx, c.group(), c.join(newDevice(t), "invite-one")); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("another join on the invite spent by the failed one = %v", err)
	}
	if _, err := j.Put(ctx, c.group(), join); err != nil {
		t.Fatalf("retrying the same join = %v", err)
	}
}

func TestAFailedCreateLeavesNothingAndKeepsTheSetupCode(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	code := h.setupCode()
	mailboxserve.SetFailpoint(h.srv, func(step string) error {
		if step == "index" {
			return errors.New("crash")
		}
		return nil
	})
	if _, err := h.client(as(c.primary), code).Put(ctx, c.group(), changeBlob(c.changes[0])); err == nil {
		t.Fatal("a create that failed halfway succeeded")
	}
	mailboxserve.SetFailpoint(h.srv, nil)
	if entries, _ := os.ReadDir(h.dir); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.Name() == c.group() }) {
		t.Fatal("a half-created group was left on disk")
	}
	if _, err := h.client(as(c.primary), code).Put(ctx, c.group(), changeBlob(c.changes[0])); err != nil {
		t.Fatalf("the setup code after a failed create = %v", err)
	}
	other := newChain(t)
	if _, err := h.client(as(other.primary), code).Put(ctx, other.group(), changeBlob(other.changes[0])); !errors.Is(err, mailbox.ErrDenied) {
		t.Fatalf("the setup code created a second group: %v", err)
	}
}
