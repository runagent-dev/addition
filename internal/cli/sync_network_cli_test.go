package cli

import (
	"bytes"
	"encoding/xml"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/mailboxserve"
)

// serveMailbox starts `addition mailbox serve` on httptest, on the harness's clock, and returns it with its
// data dir.
func (s *syncHarness) serveMailbox() (*mailboxserve.Server, string, string) {
	s.t.Helper()
	dir := privateTempDir(s.t)
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: dir, Now: s.clock.Now, Log: io.Discard,
		Limits: mailboxserve.Limits{PerSecond: 1e6, Burst: 1 << 30}})
	if err != nil {
		s.t.Fatal(err)
	}
	ts := httptest.NewServer(srv)
	s.t.Cleanup(func() { ts.Close(); _ = srv.Close() })
	return srv, ts.URL, dir
}

func (s *syncHarness) setupCode(srv *mailboxserve.Server) string {
	s.t.Helper()
	code, err := srv.NewSetupCode()
	if err != nil {
		s.t.Fatal(err)
	}
	s.secrets = append(s.secrets, code)
	return code
}

// initSyncAt turns sync on with the mailbox at location, answering the prompts given.
func (s *syncHarness) initSyncAt(location string, answers ...string) string {
	s.t.Helper()
	s.tty.Reset()
	s.atTerminal(answers...)
	r := s.mustRun("sync", "init", "--mailbox", location)
	key := recoveryKeyText.FindString(s.tty.String())
	if key == "" {
		s.t.Fatalf("no recovery key on the terminal: %q", s.tty.String())
	}
	s.secrets = append(s.secrets, key, strings.ReplaceAll(key, "-", ""))
	if out := decodeSummary(s.t, r.stdout); out["mailbox"] != location {
		s.t.Fatalf("sync init output = %s", r.stdout)
	}
	return key
}

func TestTwoMachinesPairOverMailboxServeThroughTheCLI(t *testing.T) {
	s := newSyncHarness(t)
	srv, base, dir := s.serveMailbox()
	s.atTerminal("WRONG-SETUP-CODE")
	s.wantError(s.run("sync", "init", "--mailbox", base), ExitPolicyDenied, "mailbox-denied")
	if entries, _ := os.ReadDir(dir); slices.ContainsFunc(entries, func(e os.DirEntry) bool { return e.IsDir() }) {
		t.Fatalf("a refused init stored %v", entries)
	}
	s.initSyncAt(base, s.setupCode(srv))
	s.codeNamesMailbox = true
	s.pairOther()
	rows := decodeJSON[[]accountRow](t, s.runAt(s.other, "accounts", "list"))
	if len(rows) != 3 {
		t.Fatalf("the new machine has %d accounts", len(rows))
	}
	status := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)
	if status["role"] != "member" || status["mailbox"] != base {
		t.Fatalf("status on the new machine = %v", status)
	}
	assertMailboxHoldsNoSecret(t, dir, append(s.secrets, fakeClientSecret, fakeRefreshToken, fakeAccessToken, workIdentity,
		"gmail", "clickup", "slack", "google", `"work"`, `"main"`, `"team"`)...)
}

func TestAMailboxURLMustBeHTTPSOffLoopback(t *testing.T) {
	s := newSyncHarness(t)
	s.atTerminal()
	s.wantError(s.run("sync", "init", "--mailbox", "http://mailbox.example:8789"), ExitUsage, "invalid-mailbox")
	s.atTerminal()
	s.wantError(s.run("sync", "init", "--mailbox", "s3://bucket?region=us-east-1&endpoint=http%3A%2F%2Fminio.lan"), ExitUsage, "invalid-mailbox")
}

// fakeBucket is the smallest S3 a CLI test needs; the mailbox package checks the signatures in depth.
type fakeBucket struct {
	mu      sync.Mutex
	objects map[string][]byte
	auth    []string
	// expired are session tokens the bucket no longer takes.
	expired map[string]bool
}

func (f *fakeBucket) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	if !strings.Contains(r.Header.Get("Authorization"), "Credential="+s3TestKeyID+"/") || f.expired[r.Header.Get("X-Amz-Security-Token")] {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	key := strings.TrimPrefix(r.URL.Path, "/bucket/")
	switch {
	case r.Method == http.MethodPut:
		body, _ := io.ReadAll(r.Body)
		f.objects[key] = body
	case r.Method == http.MethodGet && r.URL.Query().Get("list-type") == "2":
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, r.URL.Query().Get("prefix")) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		type content struct{ Key string }
		out := struct {
			XMLName  xml.Name `xml:"ListBucketResult"`
			Contents []content
		}{}
		for _, k := range keys {
			out.Contents = append(out.Contents, content{k})
		}
		_ = xml.NewEncoder(w).Encode(out)
	case r.Method == http.MethodGet:
		data, ok := f.objects[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = w.Write(data)
	default:
		w.WriteHeader(http.StatusBadRequest)
	}
}

const (
	s3TestKeyID  = "AKIDCLITEST0001"
	s3TestSecret = "cli/S3+SECRET+never+printed+0001"
)

func TestSyncOverAnS3BucketKeepsItsCredentialsSealedOnTheDevice(t *testing.T) {
	s := newSyncHarness(t)
	bucket := &fakeBucket{objects: map[string][]byte{}}
	ts := httptest.NewServer(bucket)
	t.Cleanup(ts.Close)
	s.secrets = append(s.secrets, s3TestSecret)
	location := "s3://bucket/sync?endpoint=" + url.QueryEscape(ts.URL) + "&region=us-east-1"
	lookup := s.deps.env.LookupEnv
	s.deps.env.LookupEnv = func(key string) (string, bool) {
		switch key {
		case "AWS_ACCESS_KEY_ID":
			return s3TestKeyID, true
		case "AWS_SECRET_ACCESS_KEY":
			return s3TestSecret, true
		}
		return lookup(key)
	}
	s.initSyncAt(location)
	s.codeNamesMailbox = true
	s.pairOther()
	if rows := decodeJSON[[]accountRow](t, s.runAt(s.other, "accounts", "list")); len(rows) != 3 {
		t.Fatalf("the new machine has %d accounts", len(rows))
	}
	bucket.mu.Lock()
	defer bucket.mu.Unlock()
	if len(bucket.objects) == 0 {
		t.Fatal("nothing reached the bucket")
	}
	for _, a := range bucket.auth {
		if strings.Contains(a, s3TestSecret) {
			t.Fatal("the secret key went over the wire")
		}
	}
	for _, home := range []string{s.home, s.other} {
		data, err := os.ReadFile(filepath.Join(home, "addition.db"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(data, []byte(s3TestSecret)) || bytes.Contains(data, []byte(s3TestKeyID)) {
			t.Fatalf("the bucket credentials sit in %s's vault in plaintext", home)
		}
	}
}

func TestSyncMoveThroughTheCLIAndTheOtherMachineRejoins(t *testing.T) {
	s := newSyncHarness(t)
	oldKey := s.initSync()
	s.pairOther()
	s.atTerminal()
	s.wantError(s.run("sync", "move", "--resume"), ExitUsage, "no-move")
	srv, base, _ := s.serveMailbox()
	s.tty.Reset()
	s.atTerminal(s.setupCode(srv))
	r := s.mustRun("sync", "move", base)
	newKey := recoveryKeyText.FindString(s.tty.String())
	if newKey == "" || newKey == oldKey {
		t.Fatalf("no new recovery kit on the terminal: %q", s.tty.String())
	}
	s.secrets = append(s.secrets, newKey, strings.ReplaceAll(newKey, "-", ""))
	out := decodeSummary(t, r.stdout)
	if out["mailbox"] != base || out["group"] == nil {
		t.Fatalf("sync move output = %s", r.stdout)
	}
	s.runAt(s.other, "sync")
	status := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)
	if status["role"] != "moved" || !strings.Contains(strings.Join(anyStrings(status["warnings"]), "\n"), "sync join") {
		t.Fatalf("the other machine after the move = %v", status)
	}
	s.codeNamesMailbox = true
	s.pairOther()
	status = decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)
	if status["role"] != "member" || status["group"] != out["group"] {
		t.Fatalf("the other machine after rejoining = %v", status)
	}
}

func anyStrings(v any) []string {
	var out []string
	list, _ := v.([]any)
	for _, x := range list {
		if s, ok := x.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func TestMailboxServeRefusesPlainHTTPOffLoopbackAndTheDataDir(t *testing.T) {
	s := newSyncHarness(t)
	dir := privateTempDir(t)
	s.wantError(s.run("mailbox", "serve", "--dir", dir, "--host", "100.64.0.5", "--allow-host", "box.tailnet.ts.net"), ExitUsage, "usage")
	s.wantError(s.run("mailbox", "serve", "--dir", filepath.Join(s.home, "mailbox")), ExitUsage, "mailbox-in-data-dir")
	s.wantError(s.run("mailbox", "serve"), ExitUsage, "usage")
}

func TestARenewedSessionTokenInTheEnvironmentReplacesTheSealedOne(t *testing.T) {
	s := newSyncHarness(t)
	bucket := &fakeBucket{objects: map[string][]byte{}, expired: map[string]bool{}}
	ts := httptest.NewServer(bucket)
	t.Cleanup(ts.Close)
	s.secrets = append(s.secrets, s3TestSecret, "session-token-one", "session-token-two")
	location := "s3://bucket/sync?endpoint=" + url.QueryEscape(ts.URL) + "&region=us-east-1"
	lookup := s.deps.env.LookupEnv
	token := "session-token-one"
	withEnv := true
	s.deps.env.LookupEnv = func(key string) (string, bool) {
		if withEnv {
			switch key {
			case "AWS_ACCESS_KEY_ID":
				return s3TestKeyID, true
			case "AWS_SECRET_ACCESS_KEY":
				return s3TestSecret, true
			case "AWS_SESSION_TOKEN":
				return token, true
			}
		}
		return lookup(key)
	}
	s.initSyncAt(location)
	bucket.mu.Lock()
	bucket.expired["session-token-one"] = true
	bucket.mu.Unlock()
	token = "session-token-two"
	if r := s.run("sync"); r.code != ExitOK {
		t.Fatalf("sync with a renewed token in the environment: exit %d %s", r.code, r.stderr)
	}
	withEnv = false
	if r := s.run("sync"); r.code != ExitOK {
		t.Fatalf("sync on the sealed copy the renewed token replaced: exit %d %s", r.code, r.stderr)
	}
}
