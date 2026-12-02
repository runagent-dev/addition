package uiserver_test

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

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
	resp, err = client.Get(link[:strings.Index(link, "/login")] + "/api/v1/accounts")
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
	link, err := second.LoginURL()
	if err != nil {
		t.Fatal(err)
	}
	firstLink, _ := first.LoginURL()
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
	link, err := inst.LoginURL()
	if err != nil {
		t.Fatal(err)
	}
	if !visit(t, link) {
		t.Error("the launch's own link did not log in")
	}
}
