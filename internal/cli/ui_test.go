package cli

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// syncBuffer is a terminal that a running command and the test can share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

var loginLink = regexp.MustCompile(`http://127\.0\.0\.1:\d+/login\?code=[A-Za-z0-9_-]+`)

// uiHarness is a call harness at a terminal whose browser opener hands each URL to the test.
type uiHarness struct {
	*callHarness
	tty    *syncBuffer
	opened chan string
}

func newUIHarness(t *testing.T, tweak ...func(*fakeGoogle)) *uiHarness {
	t.Helper()
	u := &uiHarness{callHarness: newCallHarness(t, tweak...), tty: &syncBuffer{}, opened: make(chan string, 4)}
	u.atTerminal()
	u.deps.tty = u.tty
	u.deps.openBrowser = func(url string) <-chan error {
		u.opened <- url
		exited := make(chan error, 1)
		exited <- nil
		return exited
	}
	return u
}

// start runs args (a command that opens the UI) until the test cancels it, and returns the link the browser
// was sent to through its login page.
func (u *uiHarness) start(args ...string) (link string, stop func() result) {
	u.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result, 1)
	go func() { done <- u.runContext(ctx, nil, args...) }()
	select {
	case page := <-u.opened:
		link = u.followPage(page)
	case r := <-done:
		cancel()
		u.t.Fatalf("addition %v ended before opening the UI: exit %d\nstderr: %s", args, r.code, r.stderr)
	case <-time.After(10 * time.Second):
		cancel()
		u.t.Fatal("the UI was never opened")
	}
	return link, func() result {
		cancel()
		return <-done
	}
}

// followPage checks that the browser was handed a private file in the data dir, not the code itself, and
// returns the link the file sends it to.
func (u *uiHarness) followPage(page string) string {
	u.t.Helper()
	if strings.Contains(page, "code") || filepath.Dir(page) != u.home {
		u.t.Fatalf("the browser was opened with %q, want a login page file in the data dir", page)
	}
	if info, err := os.Stat(page); err != nil || info.Mode().Perm() != 0o600 {
		u.t.Fatalf("login page %s: %v, %v; want a 0600 file", page, info, err)
	}
	links := loginLink.FindAllString(u.tty.String(), -1)
	if len(links) == 0 {
		u.t.Fatalf("no link on the terminal %q", u.tty.String())
	}
	link, pageLink := links[len(links)-1], u.pageLink(page)
	if pageLink == "" || pageLink == link || strings.Contains(u.tty.String(), pageLink) {
		u.t.Fatalf("the page links to %q and the terminal shows %q; want two separate codes", pageLink, link)
	}
	return link
}

func (u *uiHarness) pageLink(page string) string {
	data, _ := os.ReadFile(page)
	return loginLink.FindString(string(data))
}

// session logs in through link and returns a client holding the session.
func session(t *testing.T, link string) (*http.Client, string) {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 5 * time.Second}
	resp, err := client.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return client, link[:strings.Index(link, "/login")]
}

func getBody(t *testing.T, client *http.Client, url string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	req.Header.Set("X-Addition-Request", "1")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestUINeedsAPersonAtATerminal(t *testing.T) {
	u := newUIHarness(t)
	for _, p := range []secretPrompter{nil, &scriptedPrompter{}} {
		u.deps.prompter = p
		r := u.run("ui")
		u.wantError(r, ExitPolicyDenied, "human-only")
		if r.stdout != "" || u.tty.String() != "" {
			t.Errorf("a refused ui printed stdout %q and terminal %q", r.stdout, u.tty.String())
		}
	}
	if _, err := os.Stat(filepath.Join(u.home, "ui.json")); !os.IsNotExist(err) {
		t.Errorf("a refused ui started a server: %v", err)
	}
	select {
	case url := <-u.opened:
		t.Errorf("a refused ui opened %s", url)
	default:
	}
}

func TestUIShowsItsLinkOnlyOnTheTerminalAndASecondRunReusesTheServer(t *testing.T) {
	u := newUIHarness(t)
	link, stop := u.start("ui")
	if !strings.Contains(u.tty.String(), link) || !loginLink.MatchString(link) {
		t.Fatalf("terminal = %q, want the opened link %q", u.tty.String(), link)
	}
	client, base := session(t, link)
	for _, path := range []string{"/api/v1/accounts", "/api/v1/doctor"} {
		status, body := getBody(t, client, base+path)
		if status != http.StatusOK {
			t.Errorf("GET %s: status %d, body %q", path, status, body)
		}
		assertNoLeak(t, result{args: []string{"ui", path}, stdout: body}, fakeAccessToken, fakeRefreshToken, fakeClientSecret)
	}
	if status, body := getBody(t, client, base+"/api/v1/accounts"); !strings.Contains(body, `"alias":"work"`) {
		t.Errorf("accounts: status %d, body %q", status, body)
	}

	again := u.run("ui")
	if again.code != ExitOK || again.stdout != "" {
		t.Fatalf("second ui: exit %d, stdout %q, stderr %q", again.code, again.stdout, again.stderr)
	}
	second := u.followPage(<-u.opened)
	if second == link || !strings.HasPrefix(second, base+"/login?code=") || !strings.Contains(u.tty.String(), second) {
		t.Fatalf("second ui opened %q, want a new link to %s on the terminal %q", second, base, u.tty.String())
	}
	if client2, _ := session(t, second); func() int { s, _ := getBody(t, client2, base+"/api/v1/accounts"); return s }() != http.StatusOK {
		t.Error("the second run's link did not log in")
	}

	r := stop()
	if r.code != ExitOK || r.stdout != "" {
		t.Errorf("stopped ui: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	for _, out := range []string{r.stdout, r.stderr, again.stdout, again.stderr} {
		if strings.Contains(out, "code=") {
			t.Errorf("a login link reached stdout or stderr: %q", out)
		}
	}
	if _, err := client.Get(base + "/api/v1/accounts"); err == nil {
		t.Error("the server still answers after ui stopped")
	}
}

func TestTheLoginPageIsGoneOnceItsLinkIsUsed(t *testing.T) {
	u := newUIHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan result, 1)
	go func() { done <- u.runContext(ctx, nil, "ui") }()
	page := <-u.opened
	u.followPage(page)
	session(t, u.pageLink(page))
	if _, err := os.Stat(page); !os.IsNotExist(err) {
		t.Errorf("the login page outlived its code: %v", err)
	}
	cancel()
	<-done
}

func TestUIStopsWhenItCannotShowTheLink(t *testing.T) {
	u := newUIHarness(t)
	u.deps.tty = brokenTerminal{}
	r := u.run("ui")
	if r.code == ExitOK || r.stdout != "" {
		t.Fatalf("ui with an unwritable terminal: exit %d, stdout %q", r.code, r.stdout)
	}
	if code := decodeError(t, lastLine(r.stderr)).Error.Code; code != "no-terminal" {
		t.Errorf("error code = %q, want no-terminal", code)
	}
	if _, err := os.Stat(filepath.Join(u.home, "ui.json")); !os.IsNotExist(err) {
		t.Errorf("the server kept running: %v", err)
	}
	select {
	case url := <-u.opened:
		t.Errorf("ui opened %s without showing the link", url)
	default:
	}
}

func TestBareAdditionShowsHelpToAnAgentEvenAtATerminal(t *testing.T) {
	u := newUIHarness(t)
	t.Setenv("ADDITION_AGENT", "claude-code")
	r := u.run()
	if r.code != ExitOK || !strings.Contains(r.stdout, "Usage:") {
		t.Errorf("exit %d, stdout %q; want the help", r.code, r.stdout)
	}
	select {
	case url := <-u.opened:
		t.Errorf("addition opened %s for an agent", url)
	default:
	}
}

func TestUIHostFlags(t *testing.T) {
	u := newUIHarness(t)
	for _, args := range [][]string{
		{"ui", "--host", "100.101.102.103"},
		{"ui", "--host", "box.tailnet.ts.net", "--allow-host", "box.tailnet.ts.net"},
		{"ui", "--host", "0.0.0.0", "--allow-host", "box"},
		{"ui", "--port", "70000"},
		{"ui", "--allow-host", ""},
		{"ui", "--allow-host", "box:443"},
		{"ui", "--https-proxy"},
		{"ui", "--allow-host", "-box"},
		{"ui", "--allow-host", "box..ts.net"},
		{"ui", "--host", "100.101.102.103", "--allow-host", ""},
		{"ui", "--host", "100.101.102.103", "--allow-host", "http://box"},
	} {
		env := u.wantError(u.run(args...), ExitUsage, "usage")
		if strings.Contains(env.Error.Message, "unknown command") {
			t.Errorf("%v: %q, want the flag problem", args, env.Error.Message)
		}
	}
	select {
	case url := <-u.opened:
		t.Errorf("a refused ui opened %s", url)
	default:
	}
}

func TestNoArgumentsAtATerminalOpenTheUI(t *testing.T) {
	u := newUIHarness(t)
	link, stop := u.start()
	if !loginLink.MatchString(link) {
		t.Errorf("addition with no arguments opened %q, want a login link", link)
	}
	if r := stop(); r.code != ExitOK || r.stdout != "" {
		t.Errorf("exit %d, stdout %q", r.code, r.stdout)
	}

	u.deps.prompter = nil
	r := u.run()
	if r.code != ExitOK || !strings.Contains(r.stdout, "Usage:") {
		t.Errorf("without a terminal: exit %d, stdout %q; want the help", r.code, r.stdout)
	}
}

func TestASecondRunSaysItFollowsTheRunningServersSettings(t *testing.T) {
	u := newUIHarness(t)
	_, stop := u.start("ui", "--allow-host", "box.tailnet.ts.net")
	defer stop()
	if r := u.run("ui", "--allow-host", "other.tailnet.ts.net"); r.code != ExitOK {
		t.Fatalf("second ui: exit %d, stderr %q", r.code, r.stderr)
	}
	<-u.opened
	if !strings.Contains(u.tty.String(), "already running with its own settings") {
		t.Errorf("terminal = %q, want a note that the other flags were not used", u.tty.String())
	}
}

func TestATokenTheProviderEchoedIsNeverStoredOrShown(t *testing.T) {
	u := newUIHarness(t, func(g *fakeGoogle) {
		g.identity = "user " + fakeAccessToken
		g.scopeReply = func(granted []string) (any, bool) {
			return strings.Join(append(granted, "x:"+fakeRefreshToken, "y:"+fakeClientSecret), " "), true
		}
	})
	u.expireToken()
	u.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	if got := u.slept(); len(u.google.refreshes) == 0 {
		t.Fatalf("no refresh happened (slept %v)", got)
	}

	listed := u.mustRun("accounts", "list")
	if !strings.Contains(listed.stdout, "user [redacted]") {
		t.Errorf("accounts list = %s, want the echoed token stored redacted", listed.stdout)
	}
	link, stop := u.start("ui")
	defer stop()
	client, base := session(t, link)
	_, body := getBody(t, client, base+"/api/v1/accounts")
	assertNoLeak(t, result{args: []string{"ui", "accounts"}, stdout: body}, fakeAccessToken, fakeRefreshToken, fakeClientSecret)
	if !strings.Contains(body, "user [redacted]") {
		t.Errorf("/api/v1/accounts = %s, want the identity redacted", body)
	}
}
