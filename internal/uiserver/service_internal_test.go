package uiserver

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"os"
	"path/filepath"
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

func TestExpiredSessionsAreSweptByAnyRequest(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	s := newSessions([]byte("0123456789abcdef0123456789abcdef"), 30*time.Minute, 5*time.Minute)
	for range 50 {
		code, err := MintCode(s.secret, now, 5*time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.redeem(code, now); err != nil {
			t.Fatal(err)
		}
	}
	s.check("no such session", now.Add(time.Hour))
	if n := len(s.lastSeen); n != 0 {
		t.Errorf("%d idle sessions are still held", n)
	}
	if n := len(s.used); n != 0 {
		t.Errorf("%d expired codes are still held", n)
	}
}
