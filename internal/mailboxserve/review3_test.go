package mailboxserve_test

import (
	"context"
	"encoding/base64"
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
)

func TestAChangeOnDiskAheadOfTheChainRecordCountsBeforeAnyRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	h.publish(p, c.group(), c.joined(b)...)
	ops := h.publish(h.client(as(b), ""), c.group(), c.op(b, 1))
	folder, _ := mailbox.OpenFolder(h.dir)
	if _, err := folder.Put(ctx, c.group(), changeBlob(c.remove(b))); err != nil { // stored, then a crash
		t.Fatal(err)
	}
	h.http.Close()
	h.start(mailboxserve.Limits{})
	h.clock.advance(mailboxserve.ReplayMargin + time.Second)
	names, _, err := h.client(as(b), "").List(ctx, c.group(), "")
	if err != nil || slices.Contains(names, ops[0]) {
		t.Fatalf("a device removed by a change on disk still reads ops: %v, %v", names, err)
	}
}

// blockingWriter is a response writer whose body write waits until released: a client that stopped reading.
type blockingWriter struct {
	header  http.Header
	status  int
	writing chan struct{}
	release chan struct{}
}

func (b *blockingWriter) Header() http.Header { return b.header }
func (b *blockingWriter) WriteHeader(s int)   { b.status = s }
func (b *blockingWriter) Write(p []byte) (int, error) {
	close(b.writing)
	<-b.release
	return len(p), nil
}

func (h *harness) signedGet(c *chain, path, nonce string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Host, req.RemoteAddr = "127.0.0.1", "192.0.2.7:4000"
	m := mailbox.Request{V: 1, Method: http.MethodGet, Path: path, Date: h.clock.Now().UnixMilli(), Nonce: nonce,
		Body: mailbox.BodyHash(nil), Signer: c.primary.id}
	req.Header.Set(mailbox.HeaderDate, strconv.FormatInt(m.Date, 10))
	req.Header.Set(mailbox.HeaderNonce, nonce)
	req.Header.Set(mailbox.HeaderBodyHash, m.Body)
	req.Header.Set(mailbox.HeaderDevice, c.primary.id+" "+base64.StdEncoding.EncodeToString(mailbox.SignRequest(c.primary.sign, m)))
	return req
}

func TestASlowReaderHoldsItsPlaceUntilItsAnswerIsWritten(t *testing.T) {
	t.Parallel()
	h := newHarness(t, mailboxserve.Limits{PerIPConcurrent: 1})
	c := newChain(t)
	h.created(c)
	slow := &blockingWriter{header: http.Header{}, writing: make(chan struct{}), release: make(chan struct{})}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		h.srv.ServeHTTP(slow, h.signedGet(c, "/v1/groups/"+c.group()+"/blobs", strings.Repeat("1", 32)))
	}()
	<-slow.writing
	next := httptest.NewRecorder()
	h.srv.ServeHTTP(next, h.signedGet(c, "/v1/groups/"+c.group()+"/blobs", strings.Repeat("2", 32)))
	close(slow.release)
	wg.Wait()
	if next.Code != http.StatusTooManyRequests {
		t.Fatalf("a second request while the first's answer was still being written = %d", next.Code)
	}
}

func TestAChangeIsJudgedAgainstTheCachedHeadAndAReaderPastItsQuotaCostsNothing(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	h := newHarness(t, mailboxserve.Limits{ReaderBlobs: 1})
	c := newChain(t)
	p := h.created(c)
	b := newDevice(t)
	for range 6 {
		h.publish(p, c.group(), c.joined(newDevice(t))...)
	}
	h.publish(p, c.group(), c.joined(b)...)
	h.publish(p, c.group(), changeBlob(c.remove(b)))
	removed := h.client(as(b), "")
	if _, err := removed.Put(ctx, c.group(), changeBlob(c.enroll(newDevice(t)))); err != nil {
		t.Fatal(err)
	}
	before := mailboxserve.Resolves(h.srv)
	unrecorded := c.head().NewEnroll(newDevice(t).member(), "")
	unrecorded.Sign(c.primary.id, c.primary.sign)
	if _, err := removed.Put(ctx, c.group(), changeBlob(unrecorded)); err == nil {
		t.Fatal("a reader stored past its quota")
	}
	if n := mailboxserve.Resolves(h.srv) - before; n != 0 {
		t.Fatalf("a submission refused on quota resolved the chain %d times", n)
	}
	before = mailboxserve.Resolves(h.srv)
	h.publish(p, c.group(), changeBlob(c.enroll(newDevice(t))))
	if n := mailboxserve.Resolves(h.srv) - before; n > 1 {
		t.Fatalf("judging one change resolved the whole chain %d times", n)
	}
}

func TestTheLogNamesNoRawMethodAndCoalescesRefusals(t *testing.T) {
	t.Parallel()
	h := newHarness(t, mailboxserve.Limits{Burst: 1 << 20, PerSecond: 1e6})
	c := newChain(t)
	h.created(c)
	before := strings.Count(h.log.String(), "\n")
	for range 50 {
		h.send(rawRequest{method: http.MethodGet, path: "/v1/groups/" + c.group() + "/blobs"})
	}
	h.clock.advance(2 * time.Second) // past the quiet spell: the next refusal is logged
	req, _ := http.NewRequest("BREWCOFFEE", h.http.URL+"/v1/groups/"+c.group()+"/blobs", nil)
	if resp, err := h.http.Client().Do(req); err == nil {
		_ = resp.Body.Close()
	}
	log := h.log.String()
	if lines := strings.Count(log, "\n") - before; lines > 5 {
		t.Fatalf("51 refused requests wrote %d log lines", lines)
	}
	if strings.Contains(log, "BREWCOFFEE") || !strings.Contains(log, " OTHER ") {
		t.Fatalf("the log holds a client's method:\n%s", log)
	}
}
