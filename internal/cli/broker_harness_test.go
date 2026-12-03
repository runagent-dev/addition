package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

// syncedBuffer is a terminal that a running command writes while the test reads it.
type syncedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncedBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncedBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func (s *syncedBuffer) Reset() { s.mu.Lock(); defer s.mu.Unlock(); s.b.Reset() }

// execute is runContext with deps the caller chose, safe beside other commands.
func (h *harness) execute(ctx context.Context, d deps, args ...string) result {
	var stdout, stderr bytes.Buffer
	code := executeContext(ctx, args, &stdout, &stderr, d)
	r := result{args: args, code: code, stdout: stdout.String(), stderr: stderr.String()}
	h.mu.Lock()
	h.results = append(h.results, r)
	h.mu.Unlock()
	return r
}

// brokerHarness is a call harness (gmail:work, a fake Gmail API) that also holds an ungranted gmail:personal and
// clickup:main, with `addition serve` running on a loopback port until the test ends.
type brokerHarness struct {
	*callHarness
	term *syncedBuffer
	url  string

	stop   context.CancelFunc
	served chan result
}

const (
	hiddenAlias    = "personal"
	hiddenIdentity = hiddenAlias + "@example"
)

func newBrokerHarness(t *testing.T, serveArgs ...string) *brokerHarness {
	t.Helper()
	b := &brokerHarness{callHarness: newParallelCallHarness(t), term: &syncedBuffer{}}
	b.seedAccount("gmail", hiddenAlias, "2002", vault.Credential{AccessToken: "ya29.fake-access-token-0001-personal"})
	b.seedAccount("clickup", "main", "42", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	b.secrets = append(b.secrets, clickupToken)
	b.serve(serveArgs...)
	return b
}

// serve runs `addition serve` in the background and waits for its listener.
func (b *brokerHarness) serve(args ...string) {
	b.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ready := make(chan string, 1)
	d := b.brokerDeps()
	d.brokerReady = func(url string) { ready <- url }
	served := make(chan result, 1)
	args = append([]string{"serve", "--listen", "127.0.0.1:0"}, args...)
	go func() { served <- b.execute(ctx, d, args...) }()
	b.stop, b.served = cancel, served
	b.t.Cleanup(b.shutdown)
	select {
	case b.url = <-ready:
	case r := <-served:
		served <- r
		b.t.Fatalf("serve stopped: exit %d %s", r.code, r.stderr)
	}
}

func (b *brokerHarness) shutdown() {
	b.stop()
	r := <-b.served
	b.served <- r
}

// brokerDeps are the broker machine's edges with a person at its terminal who answers in order.
func (b *brokerHarness) brokerDeps(answers ...string) deps {
	d := b.deps
	d.tty = b.term
	d.prompter = &scriptedPrompter{interactive: true, answers: answers}
	return d
}

func (b *brokerHarness) admin(answers []string, args ...string) result {
	return b.execute(context.Background(), b.brokerDeps(answers...), args...)
}

func (b *brokerHarness) mustAdmin(args ...string) result {
	b.t.Helper()
	r := b.admin(nil, args...)
	if r.code != ExitOK {
		b.t.Fatalf("addition %v: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

var unattendedValue = regexp.MustCompile(`addn-remote1\.[A-Za-z0-9_-]+`)

// issue makes an unattended identity and returns its ADDITION_REMOTE value.
func (b *brokerHarness) issue(args ...string) string {
	b.t.Helper()
	b.term.Reset()
	b.mustAdmin(append([]string{"serve", "invite", "--unattended"}, args...)...)
	value := unattendedValue.FindString(b.term.String())
	if value == "" {
		b.t.Fatalf("no identity on the terminal: %q", b.term.String())
	}
	b.mu.Lock()
	b.secrets = append(b.secrets, value)
	b.mu.Unlock()
	return value
}

// thinClient is a machine of its own that reaches no provider.
type thinClient struct {
	b    *brokerHarness
	home string
	term *syncedBuffer
	deps deps

	mu     sync.Mutex
	remote *string
}

type noProviders struct{}

func (noProviders) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("a thin client reached a provider")
}

func (b *brokerHarness) newClient() *thinClient {
	b.t.Helper()
	c := &thinClient{b: b, home: filepath.Join(privateTempDir(b.t), "addition"), term: &syncedBuffer{}}
	d := b.deps
	lookup := b.deps.env.LookupEnv
	d.env.LookupEnv = func(key string) (string, bool) {
		switch key {
		case "ADDITION_HOME":
			return c.home, true
		case "ADDITION_AGENT":
			return "ci-agent", true
		case "ADDITION_MASTER_KEY":
			return "", false
		case "ADDITION_REMOTE":
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.remote == nil {
				return "", false
			}
			return *c.remote, true
		}
		return lookup(key)
	}
	d.httpClient = &http.Client{Transport: noProviders{}}
	d.tty = c.term
	d.prompter = &scriptedPrompter{}
	c.deps = d
	return c
}

// unattendedClient is a thin client with an identity granted what allow names.
func (b *brokerHarness) unattendedClient(args ...string) *thinClient {
	b.t.Helper()
	if len(args) == 0 {
		args = []string{"--allow", "gmail:work"}
	}
	c := b.newClient()
	c.setRemote(b.issue(append(args, "--reusable", "--expires", "1h")...))
	return c
}

func (c *thinClient) setRemote(value string) { c.mu.Lock(); defer c.mu.Unlock(); c.remote = &value }

func (c *thinClient) run(args ...string) result { return c.runStdin(nil, args...) }

func (c *thinClient) runStdin(stdin io.Reader, args ...string) result {
	d := c.deps
	d.stdin = stdin
	return c.b.execute(context.Background(), d, args...)
}

func (c *thinClient) mustRun(args ...string) result {
	c.b.t.Helper()
	r := c.run(args...)
	if r.code != ExitOK {
		c.b.t.Fatalf("client addition %v: exit %d\nstdout: %s\nstderr: %s", args, r.code, r.stdout, r.stderr)
	}
	return r
}

// assertHoldsNo fails when any file of the client's data dir holds one of secrets.
func (c *thinClient) assertHoldsNo(secrets ...string) {
	c.b.t.Helper()
	err := filepath.WalkDir(c.home, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		for _, secret := range secrets {
			if bytes.Contains(data, []byte(secret)) {
				c.b.t.Errorf("%s holds a broker secret", filepath.Base(path))
			}
		}
		return err
	})
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.b.t.Fatal(err)
	}
}

// pairing is one run of `serve invite` beside the client's `remote login`.
type pairing struct {
	invite, login      result
	code               string
	brokerWords, words string
}

var (
	brokerCode  = regexp.MustCompile(`[A-Z2-7]{4}(?:-[A-Z2-7]{1,4}){15,}`)
	brokerWords = regexp.MustCompile(`Pairing words[^:]*:\s+([a-z]+(?: [a-z]+){5})`)
)

type pairOptions struct {
	allow                     []string
	extra                     []string
	brokerAnswer, clientTyped string
	// code replaces the invite code the client types.
	code func(string) string
	// meanwhile runs once the code is shown, before the client uses it.
	meanwhile func(code string)
	// beforeConfirm runs once the client waits for the broker's yes.
	beforeConfirm func()
}

// pair runs both sides as two people would: the client types the code, then the broker's person answers.
func (b *brokerHarness) pair(c *thinClient, o pairOptions) pairing {
	b.t.Helper()
	if o.allow == nil {
		o.allow = []string{"gmail:work"}
	}
	if o.brokerAnswer == "" {
		o.brokerAnswer = "yes"
	}
	if o.clientTyped == "" {
		o.clientTyped = "yes"
	}
	var out pairing
	shown, requested := make(chan struct{}), make(chan struct{})
	invited, loggedIn := make(chan result, 1), make(chan result, 1)
	inviteDone, loginDone := make(chan struct{}), make(chan struct{})
	var showOnce, requestOnce sync.Once

	b.term.Reset()
	broker := b.brokerDeps(o.brokerAnswer)
	broker.sleep = func(ctx context.Context, _ time.Duration) error {
		showOnce.Do(func() { close(shown) })
		select {
		case <-requested:
		case <-loginDone:
			b.clock.Advance(time.Minute) // a client that gave up without asking lets the invite lapse
		case <-ctx.Done():
		}
		return ctx.Err()
	}
	args := []string{"serve", "invite"}
	for _, ref := range o.allow {
		args = append(args, "--allow", ref)
	}
	args = append(args, o.extra...)
	go func() {
		invited <- b.execute(context.Background(), broker, args...)
		close(inviteDone)
	}()
	select {
	case <-shown:
	case r := <-invited:
		out.invite = r
		return out
	}
	out.code = brokerCode.FindString(b.term.String())
	b.mu.Lock()
	b.secrets = append(b.secrets, out.code)
	b.mu.Unlock()
	if o.meanwhile != nil {
		o.meanwhile(out.code)
	}
	typed := out.code
	if o.code != nil {
		typed = o.code(typed)
	}

	client := c.deps
	client.prompter = &scriptedPrompter{interactive: true, answers: []string{typed, o.clientTyped}}
	var confirmOnce sync.Once
	var polls atomic.Int32
	client.sleep = func(ctx context.Context, _ time.Duration) error {
		confirmOnce.Do(func() {
			if o.beforeConfirm != nil {
				o.beforeConfirm()
			}
		})
		requestOnce.Do(func() { close(requested) })
		select {
		case <-inviteDone:
			if polls.Add(1) > 1 {
				b.clock.Advance(time.Minute) // still waiting after the broker was done: the invite lapses
			}
		case <-ctx.Done():
		}
		return ctx.Err()
	}
	c.term.Reset()
	go func() {
		loggedIn <- b.execute(context.Background(), client, "remote", "login", "--key-file")
		close(loginDone)
	}()
	out.invite, out.login = <-invited, <-loggedIn
	if m := brokerWords.FindStringSubmatch(b.term.String()); m != nil {
		out.brokerWords = m[1]
	}
	if m := brokerWords.FindStringSubmatch(c.term.String()); m != nil {
		out.words = m[1]
	}
	return out
}

// clientRows lists the broker's clients.
func (b *brokerHarness) clientRows() []map[string]any {
	b.t.Helper()
	return decodeJSON[[]map[string]any](b.t, b.mustAdmin("serve", "clients", "list"))
}

func (b *brokerHarness) log() string {
	b.t.Helper()
	return b.admin(nil, "log").stdout
}

func containsAny(s string, parts ...string) bool {
	for _, p := range parts {
		if strings.Contains(s, p) {
			return true
		}
	}
	return false
}
