package mailbox_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
)

// limiting answers every request 429 with the given Retry-After, counting the requests.
func limiting(t *testing.T, retryAfter string, requests *atomic.Int32) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if retryAfter != "" {
			w.Header().Set("Retry-After", retryAfter)
		}
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestARateLimitCarriesTheWaitTheMailboxAskedFor(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		header string
		want   time.Duration
	}{
		{"7", 7 * time.Second},
		{now.Add(90 * time.Second).Format(http.TimeFormat), 90 * time.Second},
		{"", 0},
		{"soon", 0},
		{"-3", 0},
	} {
		var requests atomic.Int32
		srv := limiting(t, c.header, &requests)
		remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client(), Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		bucket, err := mailbox.OpenS3("s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region,
			mailbox.S3Credentials{AccessKeyID: s3KeyID, SecretAccessKey: s3Secret}, mailbox.S3Options{Client: srv.Client(), Now: func() time.Time { return now }})
		if err != nil {
			t.Fatal(err)
		}
		for name, box := range map[string]mailbox.Mailbox{"mailbox serve": remote, "bucket": bucket} {
			requests.Store(0)
			_, _, err := box.List(ctx, group, "")
			if !errors.Is(err, mailbox.ErrBusy) {
				t.Fatalf("%s, Retry-After %q: %v", name, c.header, err)
			}
			if got, _ := mailbox.RetryAfter(err); got != c.want {
				t.Errorf("%s, Retry-After %q: wait %v, want %v", name, c.header, got, c.want)
			}
			if n := requests.Load(); n != 1 {
				t.Errorf("%s: a rate limit was asked again at once (%d requests)", name, n)
			}
			if strings.Contains(err.Error(), c.header) && c.header != "" {
				t.Errorf("%s: the error repeats what the server sent: %v", name, err)
			}
		}
	}
}

func TestAWaitAskedForIsCapped(t *testing.T) {
	var requests atomic.Int32
	srv := limiting(t, "86400", &requests)
	remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = remote.List(context.Background(), group, "")
	if got, ok := mailbox.RetryAfter(err); !ok || got != mailbox.MaxRetryAfter {
		t.Errorf("a day's Retry-After = %v, %v; want the cap %v", got, ok, mailbox.MaxRetryAfter)
	}
}

// A direct caller's put (sync init, join) still waits out a rate-limited existence check a few times.
func TestS3PutRetriesARateLimitedExistenceCheck(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	limited := 1
	fake.fail = func(r *http.Request) int {
		if r.Method == http.MethodHead && limited > 0 {
			limited--
			return http.StatusTooManyRequests
		}
		return 0
	}
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(context.Background(), group, []byte("after a 429")); err != nil {
		t.Fatalf("a put whose first HEAD was rate limited = %v", err)
	}
}

// A wait longer than the caller's deadline is handed back at once, with how long is left to wait.
func TestS3PutHandsBackAWaitLongerThanTheDeadline(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.fail = func(r *http.Request) int {
		if r.Method == http.MethodHead {
			return http.StatusTooManyRequests
		}
		return 0
	}
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	limitedFor(fake, "120")
	started := time.Now()
	_, err := box.Put(ctx, group, []byte("rate limited"))
	if wait, ok := mailbox.RetryAfter(err); !ok || wait != 2*time.Minute {
		t.Fatalf("a put limited past its deadline = %v (wait %v)", err, wait)
	}
	if time.Since(started) > 4*time.Second {
		t.Error("the put waited instead of handing the wait back")
	}
}

func limitedFor(f *fakeS3, seconds string) {
	f.mu.Lock()
	f.retryAfter = seconds
	f.mu.Unlock()
}

// stalledBody answers 429 with its Retry-After at once, then never finishes the body.
func stalledBody(t *testing.T) *httptest.Server {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "9")
		w.Header().Set("Content-Length", "1000")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("partial"))
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(func() { close(release); srv.Close() })
	return srv
}

func TestARateLimitIsReadFromItsHeadersEvenWhenItsBodyStalls(t *testing.T) {
	srv := stalledBody(t)
	remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	bucket := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	for name, box := range map[string]mailbox.Mailbox{"mailbox serve": remote, "bucket": bucket} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		started := time.Now()
		_, _, err := box.List(ctx, group, "")
		cancel()
		if wait, ok := mailbox.RetryAfter(err); !ok || wait != 9*time.Second {
			t.Errorf("%s: a 429 with a stalled body = %v", name, err)
		}
		if time.Since(started) > 2*time.Second {
			t.Errorf("%s: the client waited for the body of a 429", name)
		}
	}
}

func TestS3FallbackDeleteWaitsOutARateLimitedCheck(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.forbidVersionDelete = true
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(ctx, group, []byte("kept-version")); err != nil {
		t.Fatal(err)
	}
	limited := 1
	fake.mu.Lock()
	fake.fail = func(r *http.Request) int {
		if r.Method == http.MethodHead && limited > 0 {
			limited--
			return http.StatusTooManyRequests
		}
		return 0
	}
	fake.mu.Unlock()
	if err := box.DeleteGroup(ctx, group); !errors.Is(err, mailbox.ErrOldVersionsRemain) {
		t.Fatalf("DeleteGroup after a rate-limited check = %v", err)
	}
	if names, _, err := box.List(ctx, group, ""); err != nil || len(names) != 0 {
		t.Fatalf("the current objects remain: %v, %v", names, err)
	}
}

// A checked put asks its check right before the write itself, after the existence check, and writes nothing
// when it fails.
func TestS3CheckedPutAsksRightBeforeTheWrite(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	refused := errors.New("the step's config moved")
	_, err := box.PutChecked(context.Background(), group, []byte("guarded"), func(context.Context) error {
		fake.mu.Lock()
		defer fake.mu.Unlock()
		if !slices.ContainsFunc(fake.seen, func(r string) bool { return strings.HasPrefix(r, "HEAD ") }) {
			t.Error("the check ran before the existence check")
		}
		return refused
	})
	if !errors.Is(err, refused) {
		t.Fatalf("a refused checked put = %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if slices.ContainsFunc(fake.seen, func(r string) bool { return strings.HasPrefix(r, "PUT ") }) {
		t.Error("the blob was written although its check failed")
	}
}

var errStepMoved = errors.New("the step's config moved")

// checkOnce passes its first check and refuses every later one.
func checkOnce() (func(context.Context) error, *atomic.Int32) {
	var calls atomic.Int32
	return func(context.Context) error {
		if calls.Add(1) > 1 {
			return errStepMoved
		}
		return nil
	}, &calls
}

// A retried upload to mailbox serve asks its check again before the retry is sent.
func TestARemotePutChecksAgainBeforeEveryRetry(t *testing.T) {
	var puts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPut && puts.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(srv.Close)
	remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	check, calls := checkOnce()
	if _, err := remote.PutChecked(context.Background(), group, []byte("retried"), check); !errors.Is(err, errStepMoved) {
		t.Fatalf("a retried put whose check then failed = %v", err)
	}
	if puts.Load() != 1 || calls.Load() != 2 {
		t.Errorf("%d puts, %d checks; want the retry refused before it was sent", puts.Load(), calls.Load())
	}
}

func TestAnS3PutChecksAgainBeforeEveryRetry(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	var puts atomic.Int32
	fake.fail = func(r *http.Request) int {
		if r.Method == http.MethodPut && puts.Add(1) == 1 {
			return http.StatusServiceUnavailable
		}
		return 0
	}
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	check, calls := checkOnce()
	if _, err := box.PutChecked(context.Background(), group, []byte("retried"), check); !errors.Is(err, errStepMoved) {
		t.Fatalf("a retried put whose check then failed = %v", err)
	}
	if puts.Load() != 1 || calls.Load() != 2 {
		t.Errorf("%d puts, %d checks; want the retry refused before it was sent", puts.Load(), calls.Load())
	}
}

// A bucket listing cut short by a 429 on a later page resumes from that page's token.
func TestAnS3ListingResumesAfterARateLimitedPage(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box, err := mailbox.OpenS3("s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region,
		mailbox.S3Credentials{AccessKeyID: s3KeyID, SecretAccessKey: s3Secret},
		mailbox.S3Options{Client: srv.Client(), Now: func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) },
			Resume: &mailbox.S3ListResume{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := range 5 {
		if _, err := box.Put(ctx, group, fmt.Appendf(nil, "blob %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	var lists []url.Values
	limited := false
	fake.mu.Lock()
	fake.fail = func(r *http.Request) int {
		q := r.URL.Query()
		if q.Get("list-type") != "2" {
			return 0
		}
		lists = append(lists, q)
		if q.Get("continuation-token") != "" && !limited {
			limited = true
			return http.StatusTooManyRequests
		}
		return 0
	}
	fake.mu.Unlock()
	if _, _, err := box.List(ctx, group, ""); !errors.Is(err, mailbox.ErrBusy) {
		t.Fatalf("a listing limited on its second page = %v", err)
	}
	asked := len(lists)
	names, _, err := box.List(ctx, group, "")
	if err != nil || len(names) != 5 {
		t.Fatalf("the resumed listing = %d names, %v", len(names), err)
	}
	if lists[asked].Get("continuation-token") == "" {
		t.Error("the listing started over instead of resuming from the page the rate limit cut")
	}
}

// A carried-over token the bucket no longer takes is dropped, and the listing starts over.
func TestAnS3ListingStartsOverWhenItsCarriedTokenIsRefused(t *testing.T) {
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box, err := mailbox.OpenS3("s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region,
		mailbox.S3Credentials{AccessKeyID: s3KeyID, SecretAccessKey: s3Secret},
		mailbox.S3Options{Client: srv.Client(), Now: func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) },
			Resume: &mailbox.S3ListResume{}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for i := range 5 {
		if _, err := box.Put(ctx, group, fmt.Appendf(nil, "blob %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	answers := []int{0, http.StatusTooManyRequests, http.StatusBadRequest}
	fake.mu.Lock()
	fake.fail = func(r *http.Request) int {
		if r.URL.Query().Get("list-type") != "2" || len(answers) == 0 {
			return 0
		}
		code := answers[0]
		answers = answers[1:]
		return code
	}
	fake.mu.Unlock()
	if _, _, err := box.List(ctx, group, ""); !errors.Is(err, mailbox.ErrBusy) {
		t.Fatalf("a listing limited on its second page = %v", err)
	}
	names, _, err := box.List(ctx, group, "")
	if err != nil || len(names) != 5 {
		t.Fatalf("a listing whose carried token was refused = %d names, %v", len(names), err)
	}
}
