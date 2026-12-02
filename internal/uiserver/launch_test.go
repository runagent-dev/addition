package uiserver_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
)

// running launches a UI server that serves until the test ends.
func (f *fixture) running(cfg uiserver.Config) *uiserver.Instance {
	f.t.Helper()
	inst, err := uiserver.Launch(context.Background(), cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	if !inst.Owned() {
		f.t.Fatal("the first launch found another server")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inst.Serve(ctx) }()
	f.t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			f.t.Errorf("Serve: %v", err)
		}
	})
	return inst
}

// visit opens a login link in a fresh browser and reports whether it got a session.
func visit(t *testing.T, link string) bool {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(link)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	req, _ := http.NewRequest(http.MethodGet, link[:strings.Index(link, "/login")]+"/api/v1/accounts", nil)
	req.Header.Set("X-Addition-Request", "1")
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func TestASecondLaunchFindsTheRunningServer(t *testing.T) {
	f := newFixture(t)
	first := f.running(f.config())
	if !strings.HasPrefix(first.BaseURL(), "http://127.0.0.1:") {
		t.Fatalf("BaseURL = %q, want loopback", first.BaseURL())
	}

	second, err := uiserver.Launch(context.Background(), f.config())
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if second.Owned() || second.BaseURL() != first.BaseURL() {
		t.Fatalf("second launch: owned %v at %q, want the first server at %q", second.Owned(), second.BaseURL(), first.BaseURL())
	}
	if err := second.Serve(context.Background()); err != nil {
		t.Errorf("Serve on a found server = %v, want nil at once", err)
	}
	login, err := second.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	link := login.URL
	firstLogin, _ := first.NewLogin()
	firstLink := firstLogin.URL
	if link == firstLink || !strings.HasPrefix(link, first.BaseURL()+"/login?code=") {
		t.Fatalf("second link = %q, want a new link to the first server", link)
	}
	if !visit(t, link) {
		t.Error("the second launch's link did not log in to the first server")
	}
	if visit(t, link) {
		t.Error("the second launch's link worked twice")
	}
}

func TestTheLockIsReleasedWhenTheServerStops(t *testing.T) {
	f := newFixture(t)
	inst, err := uiserver.Launch(context.Background(), f.config())
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(f.home, "ui.json"))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("ui.json: %v, %v; want a 0600 file", info, err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- inst.Serve(ctx) }()
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.home, "ui.json")); !os.IsNotExist(err) {
		t.Errorf("ui.json is still there after the server stopped: %v", err)
	}

	again, err := uiserver.Launch(context.Background(), f.config())
	if err != nil {
		t.Fatal(err)
	}
	defer again.Close()
	if !again.Owned() {
		t.Error("a launch after the server stopped did not start its own")
	}
}

func TestLaunchListensOnlyWhereItIsTold(t *testing.T) {
	f := newFixture(t)
	inst := f.running(f.config(func(c *uiserver.Config) { c.Host = "127.0.0.1"; c.Port = 0 }))
	if !strings.HasPrefix(inst.BaseURL(), "http://127.0.0.1:") {
		t.Errorf("BaseURL = %q", inst.BaseURL())
	}
	login, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	if !visit(t, login.URL) {
		t.Error("the launch's own link did not log in")
	}
}

// immediate makes a launch's waits return at once.
func immediate(c *uiserver.Config) {
	c.Service.Sleep = func(context.Context, time.Duration) error { return nil }
}

func wantCode(t *testing.T, err error, code string) {
	t.Helper()
	var typed *service.Error
	if !errors.As(err, &typed) || typed.Code != code {
		t.Fatalf("err = %v, want code %q", err, code)
	}
}

func TestASecondLaunchDoesNotTrustAStaleRecord(t *testing.T) {
	f := newFixture(t)
	f.running(f.config())
	record := filepath.Join(f.home, "ui.json")
	data, err := os.ReadFile(record)
	if err != nil {
		t.Fatal(err)
	}
	var info map[string]any
	if err := json.Unmarshal(data, &info); err != nil || info["instance"] == "" {
		t.Fatalf("ui.json = %s, want an instance id", data)
	}

	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	impostor := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"instance":"0123456789abcdef0123"}`))
	}))
	defer impostor.Close()
	for name, edit := range map[string]func(map[string]any){
		"another instance": func(m map[string]any) { m["instance"] = "0123456789abcdef0123" },
		"a dead address":   func(m map[string]any) { m["url"] = dead.URL },
		"another server":   func(m map[string]any) { m["url"] = impostor.URL },
		"a name":           func(m map[string]any) { m["url"] = strings.Replace(info["url"].(string), "127.0.0.1", "localhost", 1) },
		"a foreign IP":     func(m map[string]any) { m["url"] = "http://192.0.2.1:9" },
	} {
		stale := map[string]any{}
		for k, v := range info {
			stale[k] = v
		}
		edit(stale)
		out, _ := json.Marshal(stale)
		if err := os.WriteFile(record, out, 0o600); err != nil {
			t.Fatal(err)
		}
		inst, err := uiserver.Launch(context.Background(), f.config(immediate))
		if inst != nil {
			t.Errorf("%s: a launch trusted the stale record and found %q", name, inst.BaseURL())
		}
		wantCode(t, err, "ui-unavailable")
	}
}

func TestLoginPagesKeepTheCodeOutOfTheLauncherArguments(t *testing.T) {
	f := newFixture(t)
	inst := f.running(f.config())
	login, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(login.Page) != f.home || strings.Contains(login.Page, "code") || strings.Contains(login.Page, login.URL[strings.Index(login.URL, "=")+1:]) {
		t.Fatalf("page = %q, want a file in the data dir whose name holds no code", login.Page)
	}
	page, err := os.ReadFile(login.Page)
	pageLink := regexp.MustCompile(`http://[^"]+/login\?code=[A-Za-z0-9_-]+`).FindString(string(page))
	if err != nil || pageLink == "" || pageLink == login.URL {
		t.Fatalf("page holds %q (%v), want a redirect with a code of its own, apart from %s", page, err, login.URL)
	}
	if info, _ := os.Stat(login.Page); runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Errorf("page mode = %v, want 0600", info.Mode().Perm())
	}
	if !visit(t, pageLink) {
		t.Fatal("the page's link did not log in")
	}
	if _, err := os.Stat(login.Page); !os.IsNotExist(err) {
		t.Errorf("the page is still there after its code was used: %v", err)
	}
	if !visit(t, login.URL) {
		t.Fatal("opening the page spent the terminal's link")
	}

	unused, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	f.clock.Advance(6 * time.Minute)
	later, _ := inst.NewLogin()
	visit(t, later.URL)
	if _, err := os.Stat(unused.Page); !os.IsNotExist(err) {
		t.Errorf("an expired page is still there: %v", err)
	}
}

func TestLaunchRefusesADataDirOthersCanReach(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows relies on the profile's ACLs")
	}
	f := newFixture(t)
	if err := os.Chmod(f.home, 0o755); err != nil {
		t.Fatal(err)
	}
	_, err := uiserver.Launch(context.Background(), f.config())
	wantCode(t, err, "insecure-home")
	if _, err := os.Stat(filepath.Join(f.home, "ui.lock")); !os.IsNotExist(err) {
		t.Errorf("a refused launch wrote ui.lock: %v", err)
	}
}

func TestBehindAnHTTPSProxyTheBrowserOpensTheProxiedName(t *testing.T) {
	f := newFixture(t)
	inst := f.running(f.config(func(c *uiserver.Config) {
		c.AllowHosts = []string{"box.tailnet.ts.net"}
		c.HTTPSProxy = true
	}))
	login, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	page, _ := os.ReadFile(login.Page)
	if !strings.Contains(string(page), "https://box.tailnet.ts.net/login?code=") || !strings.HasPrefix(login.URL, "http://127.0.0.1:") {
		t.Errorf("page %q and link %q, want the page through the proxy and the link on loopback", page, login.URL)
	}
}

func TestASecondLaunchUsesTheRunningServersSettings(t *testing.T) {
	f := newFixture(t)
	f.running(f.config(func(c *uiserver.Config) {
		c.AllowHosts = []string{"box.tailnet.ts.net"}
		c.HTTPSProxy = true
	}))

	plain, err := uiserver.Launch(context.Background(), f.config(immediate))
	if err != nil {
		t.Fatal(err)
	}
	login, err := plain.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	page, _ := os.ReadFile(login.Page)
	if plain.Owned() || !strings.Contains(string(page), "https://box.tailnet.ts.net/login?code=") {
		t.Errorf("a plain second launch: page %q; want the running server's proxied name", page)
	}
	if plain.IgnoredSettings() {
		t.Error("a second launch without flags said it ignored some")
	}

	other, err := uiserver.Launch(context.Background(), f.config(immediate, func(c *uiserver.Config) {
		c.AllowHosts = []string{"other.tailnet.ts.net"}
	}))
	if err != nil {
		t.Fatal(err)
	}
	otherLogin, _ := other.NewLogin()
	otherPage, _ := os.ReadFile(otherLogin.Page)
	if !other.IgnoredSettings() || !strings.Contains(string(otherPage), "https://box.tailnet.ts.net/") {
		t.Errorf("a second launch with other flags: ignored %v, page %q; want the running server's settings, said so", other.IgnoredSettings(), otherPage)
	}

	same, err := uiserver.Launch(context.Background(), f.config(immediate, func(c *uiserver.Config) {
		c.AllowHosts = []string{"box.tailnet.ts.net"}
		c.HTTPSProxy = true
	}))
	if err != nil {
		t.Fatal(err)
	}
	if same.IgnoredSettings() {
		t.Error("a second launch with the same flags said it ignored them")
	}
}

func TestTheFirstAllowedHostIsTheOneGivenFirst(t *testing.T) {
	f := newFixture(t)
	f.running(f.config(func(c *uiserver.Config) {
		c.AllowHosts = []string{"zeta.tailnet.ts.net", "alpha.tailnet.ts.net"}
		c.HTTPSProxy = true
	}))
	second, err := uiserver.Launch(context.Background(), f.config(immediate))
	if err != nil {
		t.Fatal(err)
	}
	login, _ := second.NewLogin()
	page, _ := os.ReadFile(login.Page)
	if !strings.Contains(string(page), "https://zeta.tailnet.ts.net/login") {
		t.Errorf("page = %q, want the first --allow-host as given", page)
	}
}
