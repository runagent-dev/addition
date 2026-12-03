package mailbox_test

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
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
	// versions counts each object's writes, as a versioned bucket keeps them.
	versions map[string]int
	// unconditional ignores If-None-Match, as some S3-compatible stores do.
	unconditional bool
	// dropToken truncates a listing without saying where it goes on.
	dropToken bool
	// rejectConditional refuses If-None-Match as NotImplemented, as Backblaze B2 does.
	rejectConditional bool
	// failAfterStore answers this many puts 503 after storing them: a lost answer.
	failAfterStore int
	// history is every version of each key, delete markers included, as a versioned bucket keeps them.
	history map[string][]fakeVersion
	// noVersionAPI refuses to list versions.
	noVersionAPI bool
	listQueries  []url.Values
	// headFails answers every HEAD with a 500.
	headFails bool
	// forbidVersionDelete refuses to delete a version by its id.
	forbidVersionDelete bool
	// versionPage, when set, pages version listings that many entries at a time.
	versionPage int
	// failAfterDelete answers this many plain deletes 503 after adding their delete marker.
	failAfterDelete int
	// conflicts answers this many conditional puts 409 ConditionalRequestConflict.
	conflicts int
	// retryAfter goes with every answer fail gives.
	retryAfter string
}

type fakeVersion struct {
	id     string
	marker bool
}

func newFakeS3(t *testing.T, bucket string, virtual bool) (*fakeS3, *httptest.Server) {
	f := &fakeS3{t: t, bucket: bucket, virtual: virtual, objects: map[string][]byte{}, page: 2, versions: map[string]int{}, history: map[string][]fakeVersion{}}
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
			if f.retryAfter != "" {
				w.Header().Set("Retry-After", f.retryAfter)
			}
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
		if r.Header.Get("If-None-Match") != "" && f.conflicts > 0 {
			f.conflicts--
			w.WriteHeader(http.StatusConflict)
			return
		}
		if r.Header.Get("If-None-Match") != "" && f.rejectConditional {
			w.WriteHeader(http.StatusNotImplemented)
			return
		}
		if _, exists := f.objects[key]; exists && r.Header.Get("If-None-Match") == "*" && !f.unconditional {
			w.WriteHeader(http.StatusPreconditionFailed)
			return
		}
		f.objects[key] = body
		f.versions[key]++
		f.history[key] = append(f.history[key], fakeVersion{id: fmt.Sprintf("v+%d", len(f.history[key])+1)})
		if f.failAfterStore > 0 {
			f.failAfterStore--
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	case r.Method == http.MethodHead && key != "":
		if f.headFails {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		if _, ok := f.objects[key]; !ok {
			w.WriteHeader(http.StatusNotFound)
		}
	case r.Method == http.MethodGet && key != "":
		data, ok := f.objects[key]
		if !ok {
			http.Error(w, "<Error><Code>NoSuchKey</Code></Error>", http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	case r.Method == http.MethodDelete && key != "":
		if id := r.URL.Query().Get("versionId"); id != "" {
			if f.forbidVersionDelete {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			f.history[key] = slices.DeleteFunc(f.history[key], func(v fakeVersion) bool { return v.id == id })
			if len(f.history[key]) == 0 {
				delete(f.history, key)
			}
			if len(f.history[key]) == 0 || f.history[key][len(f.history[key])-1].marker {
				delete(f.objects, key)
			}
		} else {
			delete(f.objects, key)
			f.history[key] = append(f.history[key], fakeVersion{id: fmt.Sprintf("m%d", len(f.history[key])+1), marker: true})
			if f.failAfterDelete > 0 {
				f.failAfterDelete--
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodGet && r.URL.Query().Has("versions"):
		if f.noVersionAPI {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		f.listVersions(w, r.URL.Query())
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		f.listQueries = append(f.listQueries, r.URL.Query())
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
		if q.Get("encoding-type") == "url" {
			k = url.QueryEscape(k)
		}
		out.Contents = append(out.Contents, struct{ Key string }{k})
	}
	if end < len(keys) {
		out.IsTruncated, out.NextContinuationToken = true, keys[end]
		if f.dropToken {
			out.NextContinuationToken = ""
		}
	}
	_ = xml.NewEncoder(w).Encode(out)
}

func (f *fakeS3) listVersions(w http.ResponseWriter, q url.Values) {
	type entry struct {
		Key       string
		VersionId string
	}
	out := struct {
		XMLName             xml.Name `xml:"ListVersionsResult"`
		Version             []entry
		DeleteMarker        []entry
		IsTruncated         bool
		NextKeyMarker       string `xml:",omitempty"`
		NextVersionIdMarker string `xml:",omitempty"`
	}{}
	var all []entry
	var markers []bool
	var keys []string
	for key := range f.history {
		if strings.HasPrefix(key, q.Get("prefix")) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		for _, v := range f.history[key] {
			all = append(all, entry{Key: key, VersionId: v.id})
			markers = append(markers, v.marker)
		}
	}
	start := 0
	if km := q.Get("key-marker"); km != "" {
		start = slices.IndexFunc(all, func(e entry) bool { return e.Key == km && e.VersionId == q.Get("version-id-marker") })
		if start < 0 {
			w.WriteHeader(http.StatusBadRequest) // a marker this listing never gave
			return
		}
	}
	end := len(all)
	if f.versionPage > 0 {
		end = min(start+f.versionPage, len(all))
	}
	for i := start; i < end; i++ {
		e := entry{Key: url.QueryEscape(all[i].Key), VersionId: all[i].VersionId}
		if markers[i] {
			out.DeleteMarker = append(out.DeleteMarker, e)
		} else {
			out.Version = append(out.Version, e)
		}
	}
	if end < len(all) {
		out.IsTruncated = true
		out.NextKeyMarker, out.NextVersionIdMarker = url.QueryEscape(all[end].Key), all[end].VersionId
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
	fake := &fakeS3{t: t, bucket: "vbucket", virtual: true, objects: map[string][]byte{}, page: 2, versions: map[string]int{}}
	srv := httptest.NewTLSServer(fake)
	t.Cleanup(srv.Close)
	endpoint := "https://s3.example.test:" + strings.TrimPrefix(srv.URL, "https://127.0.0.1:")
	client := dialOnly(strings.TrimPrefix(srv.URL, "https://"))
	client.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // the fake's certificate names no host
	box := openS3(t, "s3://vbucket?endpoint="+url.QueryEscape(endpoint)+"&region="+s3Region+"&style=virtual", client)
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
		{"s3://bucket?region=us-east-1&endpoint=%zz", false, ""},
		{"s3://bucket?region=us-east-1&region=eu-west-1", false, ""},
		{"s3://bucket?region=us-east-1;endpoint=x", false, ""},
		{"s3://my.dotted.bucket?region=us-east-1", true, "s3.us-east-1.amazonaws.com"},
		{"s3://my.dotted.bucket?region=us-east-1&style=virtual", false, ""},
		{"s3://bucket?region=us-east-1&style=virtual&endpoint=http%3A%2F%2Flocalhost%3A9000", false, ""},
		{"s3://bucket?region=us-east-1&style=virtual&endpoint=http%3A%2F%2F127.0.0.1%3A9000", false, ""},
		{"s3://bucket?region=us-east-1&endpoint=https%3A%2F%2F%5Bfe80%3A%3A1%2525eth0%5D%3A9000", false, ""},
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
	for _, raw := range []string{"http://box.example", "ftp://x", "https://user:pw@box.example", "https://box.example/?q=1", "https://[fe80::1%25eth0]:8789"} {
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

func TestS3PutIsIdempotentOnAVersionedBucket(t *testing.T) {
	ctx := context.Background()
	for _, unconditional := range []bool{false, true} {
		fake, srv := newFakeS3(t, "vault-mailbox", false)
		fake.unconditional = unconditional
		box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
		name, err := box.Put(ctx, group, []byte("once"))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := box.Put(ctx, group, []byte("once")); err != nil {
			t.Fatalf("re-uploading the same blob = %v", err)
		}
		fake.mu.Lock()
		versions := fake.versions[group+"/"+name]
		fake.mu.Unlock()
		if versions != 1 {
			t.Errorf("unconditional=%v: the object has %d versions after a re-upload", unconditional, versions)
		}
	}
}

func TestS3ATruncatedListingWithoutAContinuationIsAnError(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	for i := range 3 {
		if _, err := box.Put(ctx, group, fmt.Appendf(nil, "b%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	fake.dropToken = true
	if names, _, err := box.List(ctx, group, ""); err == nil {
		t.Fatalf("a truncated listing with no way on ended as %v", names)
	}
}

// echoing answers every request with a redirect whose malformed Location carries the access key, or with a
// broken response that does.
func echoing(t *testing.T, broken bool) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !broken {
			w.Header().Set("Location", "http://[::1%zz/"+s3KeyID)
			w.WriteHeader(http.StatusMovedPermanently)
			return
		}
		conn, buf, _ := w.(http.Hijacker).Hijack()
		_, _ = buf.WriteString("HTTP/1.1 200 OK\r\nBad Header " + s3KeyID + "\r\n\r\n")
		_ = buf.Flush()
		_ = conn.Close()
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestErrorsNeverCarryWhatTheServerSent(t *testing.T) {
	ctx := context.Background()
	for _, broken := range []bool{false, true} {
		srv := echoing(t, broken)
		box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
		if _, err := box.Get(ctx, group, strings.Repeat("0", 64)); err == nil || strings.Contains(err.Error(), s3KeyID) {
			t.Errorf("S3, broken=%v: %v", broken, err)
		}
		remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := remote.Get(ctx, group, strings.Repeat("0", 64)); err == nil || strings.Contains(err.Error(), s3KeyID) {
			t.Errorf("mailbox serve, broken=%v: %v", broken, err)
		}
	}
}

func TestASignedRequestIsNeverReplayedByTheTransport(t *testing.T) {
	ctx := context.Background()
	var mu sync.Mutex
	nonces := map[string]int{}
	requests := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		nonces[r.Header.Get(mailbox.HeaderNonce)]++
		requests++
		n := requests
		mu.Unlock()
		if n == 2 { // the second request, on a reused connection, loses its answer
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
			return
		}
		_, _ = w.Write([]byte(`{"names":[],"next":"0","more":false}`))
	}))
	t.Cleanup(srv.Close)
	remote, err := mailbox.OpenRemote(srv.URL, mailbox.RemoteOptions{Client: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, _, err := remote.List(ctx, group, ""); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	for nonce, n := range nonces {
		if n > 1 {
			t.Fatalf("nonce %s was sent %d times: the transport replayed a signed request", nonce, n)
		}
	}
}

var _ = bufio.NewReader

func TestS3PutFallsBackWhereConditionalWritesAreRefusedAndChecksAgainOnEveryRetry(t *testing.T) {
	ctx := context.Background()
	for name, setup := range map[string]func(*fakeS3){
		"refuses If-None-Match":        func(f *fakeS3) { f.rejectConditional = true },
		"ignores it, loses the answer": func(f *fakeS3) { f.unconditional, f.failAfterStore = true, 1 },
		"refuses it, loses the answer": func(f *fakeS3) { f.rejectConditional, f.failAfterStore = true, 1 },
	} {
		fake, srv := newFakeS3(t, "vault-mailbox", false)
		setup(fake)
		box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
		got, err := box.Put(ctx, group, []byte("versioned"))
		if err != nil {
			t.Errorf("%s: put = %v", name, err)
			continue
		}
		fake.mu.Lock()
		versions := fake.versions[group+"/"+got]
		fake.mu.Unlock()
		if versions != 1 {
			t.Errorf("%s: %d versions of one blob", name, versions)
		}
	}
}

func TestS3DeleteGroupRemovesEveryVersion(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	for i := range 3 {
		if _, err := box.Put(ctx, group, fmt.Appendf(nil, "v%d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := box.DeleteGroup(ctx, group); err != nil {
		t.Fatal(err)
	}
	if err := box.DeleteGroup(ctx, group); err != nil {
		t.Fatalf("deleting again = %v", err)
	}
	fake.mu.Lock()
	left := len(fake.history)
	fake.mu.Unlock()
	if left != 0 {
		t.Fatalf("%d keys keep versions or delete markers after the group was deleted", left)
	}
	fake2, srv2 := newFakeS3(t, "vault-mailbox", false)
	fake2.noVersionAPI = true
	box2 := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv2.URL)+"&region="+s3Region, srv2.Client())
	if _, err := box2.Put(ctx, group, []byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := box2.DeleteGroup(ctx, group); !errors.Is(err, mailbox.ErrOldVersionsRemain) {
		t.Fatalf("a bucket that hides its versions = %v; want old versions reported", err)
	}
	if names, _, _ := box2.List(ctx, group, ""); len(names) != 0 {
		t.Fatalf("the current objects were not deleted: %v", names)
	}
}

func TestS3ListingAsksForURLEncodedKeysAndDecodesThem(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	box := openS3(t, "s3://vault-mailbox/odd(prefix)!?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	name, err := box.Put(ctx, group, []byte("odd"))
	if err != nil {
		t.Fatal(err)
	}
	names, _, err := box.List(ctx, group, "")
	if err != nil || !slices.Equal(names, []string{name}) {
		t.Fatalf("List = %v, %v", names, err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, q := range fake.listQueries {
		if q.Get("encoding-type") != "url" {
			t.Fatalf("a listing asked for raw keys: %v", q)
		}
	}
}

func TestS3PutNeverWritesBlindWhenItCannotTellWhatIsThere(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.headFails, fake.rejectConditional = true, true
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(ctx, group, []byte("blind")); err == nil {
		t.Fatal("a put went through though every HEAD failed")
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.objects) != 0 {
		t.Fatalf("a put wrote without knowing whether the object was there: %v", fake.objects)
	}
}

func TestS3DeleteGroupDeletesTheCurrentObjectsWhenVersionsMayNotBeDeleted(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.forbidVersionDelete = true
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(ctx, group, []byte("kept-version")); err != nil {
		t.Fatal(err)
	}
	if err := box.DeleteGroup(ctx, group); !errors.Is(err, mailbox.ErrOldVersionsRemain) {
		t.Fatalf("DeleteGroup = %v; want old versions reported", err)
	}
	if names, _, err := box.List(ctx, group, ""); err != nil || len(names) != 0 {
		t.Fatalf("the current objects remain: %v, %v", names, err)
	}
}

func TestS3VersionPagesFollowTheMarkersDecodedOnce(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.versionPage = 2
	box := openS3(t, "s3://vault-mailbox/odd(prefix)?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	for i := range 5 {
		if _, err := box.Put(ctx, group, fmt.Appendf(nil, "page %d", i)); err != nil {
			t.Fatal(err)
		}
	}
	if err := box.DeleteGroup(ctx, group); err != nil {
		t.Fatalf("deleting a group whose versions span pages = %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	if len(fake.history) != 0 {
		t.Fatalf("%d keys keep versions", len(fake.history))
	}
}

func TestS3RetriesAConflictedConditionalPut(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.conflicts = 1
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, err := box.Put(ctx, group, []byte("conflicted")); err != nil {
		t.Fatalf("a put whose first conditional write conflicted = %v", err)
	}
}

func TestS3AFallbackDeleteNeverLeavesASecondMarker(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.noVersionAPI, fake.failAfterDelete = true, 1
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	name, err := box.Put(ctx, group, []byte("one"))
	if err != nil {
		t.Fatal(err)
	}
	if err := box.DeleteGroup(ctx, group); !errors.Is(err, mailbox.ErrOldVersionsRemain) {
		t.Fatalf("DeleteGroup = %v", err)
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	markers := 0
	for _, v := range fake.history[group+"/"+name] {
		if v.marker {
			markers++
		}
	}
	if markers != 1 {
		t.Fatalf("%d delete markers after a delete whose answer was lost", markers)
	}
}

func TestS3ServerErrorsAreUpstreamErrors(t *testing.T) {
	ctx := context.Background()
	fake, srv := newFakeS3(t, "vault-mailbox", false)
	fake.fail = func(*http.Request) int { return http.StatusInternalServerError }
	box := openS3(t, "s3://vault-mailbox?endpoint="+url.QueryEscape(srv.URL)+"&region="+s3Region, srv.Client())
	if _, _, err := box.List(ctx, group, ""); !errors.Is(err, mailbox.ErrUpstream) {
		t.Fatalf("a bucket that keeps failing = %v", err)
	}
	dead, err := mailbox.OpenRemote("http://127.0.0.1:1", mailbox.RemoteOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := dead.List(ctx, group, ""); !errors.Is(err, mailbox.ErrUnreachable) {
		t.Fatalf("a mailbox nobody answers = %v", err)
	}
}
