package mailbox_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
)

const (
	s3KeyID  = "AKIDS1DFAKEKEY0001"
	s3Secret = "s1d/FAKE+secret+NEVER+PRINTED/0001"
	s3Region = "eu-central-1"
)

// fakeS3 is an S3-compatible store that checks every request's SigV4 signature on its own, from the
// algorithm AWS documents, before it answers.
type fakeS3 struct {
	t       *testing.T
	bucket  string
	virtual bool
	mu      sync.Mutex
	objects map[string][]byte
	seen    []string
	page    int
	fail    func(r *http.Request) int
}

func newFakeS3(t *testing.T, bucket string, virtual bool) (*fakeS3, *httptest.Server) {
	f := &fakeS3{t: t, bucket: bucket, virtual: virtual, objects: map[string][]byte{}, page: 2}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	var dump strings.Builder
	_ = r.Header.Write(&dump)
	f.seen = append(f.seen, r.Method+" "+r.URL.String()+"\n"+dump.String())
	f.mu.Unlock()
	if !f.verify(r, body) {
		http.Error(w, `<Error><Code>SignatureDoesNotMatch</Code></Error>`, http.StatusForbidden)
		return
	}
	if f.fail != nil {
		if code := f.fail(r); code != 0 {
			w.WriteHeader(code)
			return
		}
	}
	key, ok := f.objectKey(r)
	if !ok {
		http.Error(w, "<Error><Code>NoSuchBucket</Code></Error>", http.StatusNotFound)
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPut && key != "":
		f.objects[key] = body
	case r.Method == http.MethodGet && key != "":
		data, ok := f.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	case r.Method == http.MethodDelete && key != "":
		delete(f.objects, key)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		f.list(w, r.URL.Query())
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

func (f *fakeS3) objectKey(r *http.Request) (string, bool) {
	path := r.URL.EscapedPath()
	if f.virtual {
		if !strings.HasPrefix(r.Host, f.bucket+".") {
			return "", false
		}
		key, _ := url.PathUnescape(strings.TrimPrefix(path, "/"))
		return key, true
	}
	prefix := "/" + f.bucket
	if path != prefix && !strings.HasPrefix(path, prefix+"/") {
		return "", false
	}
	key, _ := url.PathUnescape(strings.TrimPrefix(strings.TrimPrefix(path, prefix), "/"))
	return key, true
}

type listResult struct {
	XMLName               xml.Name `xml:"ListBucketResult"`
	Contents              []struct{ Key string }
	IsTruncated           bool
	NextContinuationToken string `xml:",omitempty"`
}

func (f *fakeS3) list(w http.ResponseWriter, q url.Values) {
	var keys []string
	for k := range f.objects {
		if strings.HasPrefix(k, q.Get("prefix")) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	start := 0
	if token := q.Get("continuation-token"); token != "" {
		start = slices.Index(keys, token)
	}
	var out listResult
	end := min(start+f.page, len(keys))
	for _, k := range keys[start:end] {
		out.Contents = append(out.Contents, struct{ Key string }{k})
	}
	if end < len(keys) {
		out.IsTruncated, out.NextContinuationToken = true, keys[end]
	}
	_ = xml.NewEncoder(w).Encode(out)
}

// verify recomputes the SigV4 signature as AWS documents it: canonical request, string to sign, signing key.
func (f *fakeS3) verify(r *http.Request, body []byte) bool {
	auth := r.Header.Get("Authorization")
	const algo = "AWS4-HMAC-SHA256 "
	if !strings.HasPrefix(auth, algo) {
		return false
	}
	fields := map[string]string{}
	for _, part := range strings.Split(strings.TrimPrefix(auth, algo), ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		fields[k] = v
	}
	scope := strings.SplitN(fields["Credential"], "/", 2)
	if len(scope) != 2 || scope[0] != s3KeyID {
		return false
	}
	payload := r.Header.Get("X-Amz-Content-Sha256")
	sum := sha256.Sum256(body)
	if payload != hex.EncodeToString(sum[:]) {
		return false
	}
	var headers []string
	for _, h := range strings.Split(fields["SignedHeaders"], ";") {
		v := r.Header.Get(h)
		if h == "host" {
			v = r.Host
		}
		headers = append(headers, h+":"+strings.TrimSpace(v)+"\n")
	}
	query := r.URL.Query()
	var pairs []string
	for k, vs := range query {
		for _, v := range vs {
			pairs = append(pairs, awsEscape(k)+"="+awsEscape(v))
		}
	}
	sort.Strings(pairs)
	canonical := strings.Join([]string{r.Method, r.URL.EscapedPath(), strings.Join(pairs, "&"),
		strings.Join(headers, ""), fields["SignedHeaders"], payload}, "\n")
	date := r.Header.Get("X-Amz-Date")
	crSum := sha256.Sum256([]byte(canonical))
	toSign := "AWS4-HMAC-SHA256\n" + date + "\n" + scope[1] + "\n" + hex.EncodeToString(crSum[:])
	parts := strings.Split(scope[1], "/")
	key := []byte("AWS4" + s3Secret)
	for _, p := range parts {
		key = hmacSHA(key, p)
	}
	return hex.EncodeToString(hmacSHA(key, toSign)) == fields["Signature"]
}

func hmacSHA(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

func awsEscape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || strings.IndexByte("-_.~", c) >= 0 {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func dialOnly(addr string) *http.Client {
	return &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}}}
}

func openS3(t *testing.T, raw string, client *http.Client) *mailbox.S3 {
	t.Helper()
	box, err := mailbox.OpenS3(raw, mailbox.S3Credentials{AccessKeyID: s3KeyID, SecretAccessKey: s3Secret},
		mailbox.S3Options{Client: client, Now: func() time.Time { return time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	return box
}

func TestS3PutListGetPathStyle(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box := openS3(t, "s3://vault-mailbox/team/sync?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	var want []string
	for i := range 5 {
		name, err := box.Put(ctx, group, fmt.Appendf(nil, "blob %d", i))
		if err != nil {
			t.Fatal(err)
		}
		want = append(want, name)
	}
	again, err := box.Put(ctx, group, []byte("blob 0"))
	if err != nil || again != want[0] {
		t.Fatalf("re-uploading the same bytes = %s, %v", again, err)
	}
	names, cursor, err := box.List(ctx, group, "")
	slices.Sort(want)
	if err != nil || !slices.Equal(names, want) || cursor != "" {
		t.Fatalf("List over pages = %v %q %v; want %v", names, cursor, err, want)
	}
	data, err := box.Get(ctx, group, want[2])
	if err != nil || mailbox.Name(data) != want[2] {
		t.Fatalf("Get = %q, %v", data, err)
	}
	if _, err := box.Get(ctx, group, strings.Repeat("0", 64)); !errors.Is(err, mailbox.ErrNotFound) {
		t.Fatalf("a missing blob = %v", err)
	}
	fake.mu.Lock()
	for k := range fake.objects {
		if !strings.HasPrefix(k, "team/sync/"+group+"/") {
			t.Errorf("object outside the prefix: %s", k)
		}
	}
	fake.objects["team/sync/"+group+"/"+want[1]] = []byte("tampered")
	fake.mu.Unlock()
	if _, err := box.Get(ctx, group, want[1]); !errors.Is(err, mailbox.ErrCorrupt) {
		t.Fatalf("a blob that does not match its name = %v", err)
	}
	if _, err := box.Put(ctx, group, make([]byte, mailbox.MaxBlob+1)); !errors.Is(err, mailbox.ErrTooLarge) {
		t.Fatalf("an oversized blob = %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, req := range fake.seen {
		if strings.Contains(req, s3Secret) {
			t.Fatalf("the secret key went over the wire:\n%s", req)
		}
	}
}

func TestS3VirtualHostStyle(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vbucket", true)
	endpoint := "http://localhost:" + strings.TrimPrefix(srv.URL, "http://127.0.0.1:")
	box := openS3(t, "s3://vbucket?endpoint="+url.QueryEscape(endpoint)+"&region="+s3Region+"&style=virtual",
		dialOnly(strings.TrimPrefix(srv.URL, "http://")))
	name, err := box.Put(ctx, group, []byte("virtual"))
	if err != nil {
		t.Fatal(err)
	}
	if names, _, err := box.List(ctx, group, ""); err != nil || !slices.Equal(names, []string{name}) {
		t.Fatalf("List = %v, %v", names, err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if _, ok := fake.objects[group+"/"+name]; !ok {
		t.Fatalf("objects = %v", fake.objects)
	}
}

func TestS3ErrorsNeverRepeatTheCredentials(t *testing.T) {
	ctx := context.Background()
	_, srv := newFakeS3(t, "vault-mailbox", false)
	box, err := mailbox.OpenS3("s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region,
		mailbox.S3Credentials{AccessKeyID: s3KeyID, SecretAccessKey: "a-wrong-secret-0002"}, mailbox.S3Options{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = box.Put(ctx, group, []byte("x"))
	if !errors.Is(err, mailbox.ErrDenied) || strings.Contains(err.Error(), "a-wrong-secret-0002") || strings.Contains(err.Error(), s3KeyID) {
		t.Fatalf("a refused request = %v", err)
	}
}

func TestS3ServerErrorsAreRetriedAndThenReported(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fails := 2
	fake.fail = func(r *http.Request) int {
		if r.Method == http.MethodPut && fails > 0 {
			fails--
			return http.StatusServiceUnavailable
		}
		return 0
	}
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(ctx, group, []byte("retried")); err != nil {
		t.Fatalf("a put after two 503s = %v", err)
	}
	fake.fail = func(*http.Request) int { return http.StatusInternalServerError }
	if _, _, err := box.List(ctx, group, ""); err == nil {
		t.Fatal("a list that always fails succeeded")
	}
}

func TestS3LocationsAreParsedAndPlainHTTPOnlyOnLoopback(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		ok   bool
		host string
	}{
		{"s3://bucket/prefix?region=us-east-1", true, "bucket.s3.us-east-1.amazonaws.com"},
		{"s3://bucket", false, ""}, // no region
		{"s3://bucket?region=auto&endpoint=https%3A%2F%2Facct.r2.cloudflarestorage.com", true, "acct.r2.cloudflarestorage.com"},
		{"s3://bucket?region=us-east-1&endpoint=http%3A%2F%2F127.0.0.1%3A9000", true, "127.0.0.1:9000"},
		{"s3://bucket?region=us-east-1&endpoint=http%3A%2F%2Fminio.lan%3A9000", false, ""},
		{"s3://bucket?region=us-east-1&endpoint=https%3A%2F%2Fu%3Ap%40minio.lan", false, ""},
		{"s3://Bad_Bucket?region=us-east-1", false, ""},
		{"s3://bucket?region=us-east-1&style=sideways", false, ""},
		{"s3://bucket?region=us-east-1&secret=x", false, ""},
	} {
		loc, err := mailbox.ParseS3(tc.raw)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err = %v", tc.raw, err)
			continue
		}
		if tc.ok && loc.Host() != tc.host {
			t.Errorf("%s: host = %s, want %s", tc.raw, loc.Host(), tc.host)
		}
	}
}

func TestMailboxKinds(t *testing.T) {
	for raw, want := range map[string]string{
		"/srv/share":                mailbox.KindFolder,
		"relative/dir":              mailbox.KindFolder,
		"https://box.example/m":     mailbox.KindServe,
		"http://127.0.0.1:8789":     mailbox.KindServe,
		"s3://bucket?region=auto":   mailbox.KindS3,
		"HTTPS://Box.Example:8443/": mailbox.KindServe,
	} {
		if got := mailbox.KindOf(raw); got != want {
			t.Errorf("KindOf(%s) = %s, want %s", raw, got, want)
		}
	}
	for _, raw := range []string{"http://box.example", "ftp://x", "https://user:pw@box.example", "https://box.example/?q=1"} {
		if _, err := mailbox.OpenRemote(raw, mailbox.RemoteOptions{}); err == nil {
			t.Errorf("OpenRemote(%s) accepted it", raw)
		}
	}
	for _, raw := range []string{"https://box.example", "http://127.0.0.1:8789", "http://[::1]:8789/base", "http://localhost:1"} {
		if _, err := mailbox.OpenRemote(raw, mailbox.RemoteOptions{}); err != nil {
			t.Errorf("OpenRemote(%s) = %v", raw, err)
		}
	}
}
