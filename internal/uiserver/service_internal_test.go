package uiserver

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

type answeringPrompter struct{}

func (answeringPrompter) Interactive() bool           { return true }
func (answeringPrompter) ReadSecret() (string, error) { return "secret", nil }

func TestTheServersServiceWritesNoLocalFileAndAsksNoTerminal(t *testing.T) {
	out := filepath.Join(t.TempDir(), "log.jsonl")
	srv, err := NewServer(Config{Service: service.Deps{LocalFiles: true, Prompter: answeringPrompter{}}}, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = srv.svc.ExportCallLog(context.Background(), service.LogExportOptions{Output: out})
	var typed *service.Error
	if !errors.As(err, &typed) || typed.Code != "bad-output" {
		t.Errorf("export through the server's service = %v, want bad-output", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("the server's service wrote %s", out)
	}
	if err := srv.svc.RequireHuman("test"); err == nil {
		t.Error("the server's service treats an HTTP caller as a person at the terminal")
	}
}

func TestStoppingTheServerEndsEveryEventStreamFirst(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": filepath.Join(dir, "home"),
		"ADDITION_MASTER_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	env := vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }}
	if _, err := vault.Init(context.Background(), env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	inst, err := Launch(context.Background(), Config{Service: service.Deps{CatalogFS: shared.FS, Env: env}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- inst.Serve(ctx) }()

	login, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar}
	resp, err := client.Get(login.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	stream, err := client.Get(inst.BaseURL() + "/api/v1/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	line, err := bufio.NewReader(stream.Body).ReadString('\n')
	if err != nil || line != "event: ready\n" {
		t.Fatalf("stream began %q (%v), want ready", line, err)
	}

	cancel()
	if err := <-served; err != nil {
		t.Fatal(err)
	}
	if n := inst.server.streams.Load(); n != 0 {
		t.Errorf("%d event streams, and their vault watchers, outlived the server", n)
	}
}

// testClock is a settable clock for the session table.
type testClock struct{ now time.Time }

func (c *testClock) Now() time.Time { return c.now }

func newTestSessions() (*sessions, *testClock) {
	clock := &testClock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}
	return newSessions([]byte("0123456789abcdef0123456789abcdef"), 30*time.Minute, 5*time.Minute, clock.Now), clock
}

func TestExpiredSessionsAreSweptByAnyRequest(t *testing.T) {
	s, clock := newTestSessions()
	for range 50 {
		code, err := MintCode(s.secret, clock.now, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.redeem(code); err != nil {
			t.Fatal(err)
		}
	}
	clock.now = clock.now.Add(2 * time.Hour)
	s.check("no such session")
	if n := len(s.lastSeen); n != 0 {
		t.Errorf("%d idle sessions are still held", n)
	}
	if n := len(s.used); n != 50 {
		t.Errorf("%d spent codes are held, want all 50 for the server's lifetime", n)
	}
}

func TestSpentCodesBeyondTheCapCloseOffOlderCodes(t *testing.T) {
	s, clock := newTestSessions()
	s.maxSpent = 3
	start := clock.now
	var codes []string
	for i := range 5 {
		code, _ := MintCode(s.secret, start.Add(time.Duration(i)*time.Second), 5*time.Minute)
		codes = append(codes, code)
	}
	for _, code := range codes[1:] {
		if _, _, err := s.redeem(code); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(s.used); n != 3 {
		t.Errorf("%d spent codes held, want the cap of 3", n)
	}
	if _, _, err := s.redeem(codes[0]); err == nil {
		t.Error("a code older than every remembered one was accepted")
	}
	if _, _, err := s.redeem(codes[1]); err == nil {
		t.Error("a spent code dropped at the cap worked again")
	}
}

func TestASpentCodeStaysSpentWhenTheClockGoesBack(t *testing.T) {
	s, clock := newTestSessions()
	start := clock.now
	code, _ := MintCode(s.secret, start, 5*time.Minute)
	if _, _, err := s.redeem(code); err != nil {
		t.Fatal(err)
	}
	clock.now = start.Add(3 * time.Hour)
	s.check("anything") // sweeps
	clock.now = start
	if _, _, err := s.redeem(code); err == nil {
		t.Error("a spent code worked again after the clock was set back")
	}

	early, _ := MintCode(s.secret, start.Add(2*time.Minute), 5*time.Minute)
	if _, _, err := s.redeem(early); err == nil {
		t.Error("a code whose expiry lies beyond its lifetime from now was accepted")
	}
}

func TestOnlyTheProxiedNameIsOpenedThroughTheProxy(t *testing.T) {
	cases := []struct {
		cfg  Config
		base string
		want string
	}{
		{Config{Host: "127.0.0.1"}, "http://127.0.0.1:8787", "http://127.0.0.1:8787"},
		{Config{Host: "::1"}, "http://[::1]:8787", "http://[::1]:8787"},
		{Config{Host: "100.64.0.1", AllowHosts: []string{"box"}}, "http://100.64.0.1:8787", ""},
		{Config{Host: "127.0.0.1", AllowHosts: []string{"box.tailnet.ts.net"}, HTTPSProxy: true}, "http://127.0.0.1:8787", "https://box.tailnet.ts.net"},
	}
	for _, c := range cases {
		if got := browserBase(c.cfg, c.base); got != c.want {
			t.Errorf("browserBase(%+v, %s) = %q, want %q", c.cfg, c.base, got, c.want)
		}
	}
}

func TestSlowClientsAreDisconnected(t *testing.T) {
	saved := readHeaderTimeout
	readHeaderTimeout = 50 * time.Millisecond
	defer func() { readHeaderTimeout = saved }()
	inst := launchTestInstance(t)
	conn, err := net.Dial("tcp", strings.TrimPrefix(inst.BaseURL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n")); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.ReadAll(conn); err != nil {
		t.Errorf("a client that never finished its headers was not disconnected: %v", err)
	}
}

func TestOnlyThisLaunchsLoginPagesAreRemoved(t *testing.T) {
	inst := launchTestInstance(t)
	foreign := []string{"ui-login-1-deadbeef.html", "ui-login-1-00112233445566778899aabbccddeeff-0011223344556677.html.bak",
		"ui-login-99999999999-00112233445566778899aabbccddeeff-0011223344556677.html"}
	crashed := filepath.Join(inst.home, "ui-login-1-00112233445566778899aabbccddeeff-0011223344556677.html")
	if err := os.WriteFile(crashed, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range foreign {
		if err := os.WriteFile(filepath.Join(inst.home, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	login, err := inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	inst.Close()
	if _, err := os.Stat(login.Page); !os.IsNotExist(err) {
		t.Errorf("this launch's page outlived it: %v", err)
	}
	if _, err := os.Stat(crashed); !os.IsNotExist(err) {
		t.Errorf("an expired page another launch left behind is still there: %v", err)
	}
	for _, name := range foreign {
		if _, err := os.Stat(filepath.Join(inst.home, name)); err != nil {
			t.Errorf("a page this launch did not write was removed: %v", err)
		}
	}
}

// launchTestInstance is a served UI on a fresh vault, stopped when the test ends.
func launchTestInstance(t *testing.T) *Instance {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": filepath.Join(dir, "home"),
		"ADDITION_MASTER_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	env := vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }}
	if _, err := vault.Init(context.Background(), env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	inst, err := Launch(context.Background(), Config{Service: service.Deps{CatalogFS: shared.FS, Env: env}})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- inst.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		<-served
	})
	return inst
}
