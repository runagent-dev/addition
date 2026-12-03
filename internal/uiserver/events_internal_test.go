package uiserver

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

func TestACallIsSignalledEvenWhenTheNewestRowCannotBeRead(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": filepath.Join(dir, "home"),
		"ADDITION_MASTER_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	env := vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }, Now: func() time.Time { return now }}
	ctx := context.Background()
	if _, err := vault.Init(ctx, env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	tick := make(chan struct{})
	secret := []byte("0123456789abcdef0123456789abcdef")
	srv, err := NewServer(Config{Service: service.Deps{CatalogFS: shared.FS, Env: env, Sleep: func(ctx context.Context, _ time.Duration) error {
		select {
		case <-tick:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}}}, secret)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	reads := 0
	srv.lastCallLogRow = func(context.Context) (int64, error) {
		reads++
		if reads == 1 {
			return 0, nil
		}
		return 0, errors.New("database is locked")
	}
	web := httptest.NewServer(srv)
	t.Cleanup(web.Close)
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	code, _ := MintCode(secret, now, 5*time.Minute)
	if resp, err := client.Get(web.URL + "/login?code=" + code); err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("login: %v %v", resp, err)
	}
	reqCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	time.AfterFunc(10*time.Second, cancel)
	req, _ := http.NewRequestWithContext(reqCtx, http.MethodGet, web.URL+"/api/v1/events", nil)
	stream, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	lines := bufio.NewReader(stream.Body)
	next := func() string {
		for {
			line, err := lines.ReadString('\n')
			if err != nil {
				t.Fatal(err)
			}
			if name, ok := strings.CutPrefix(line, "event: "); ok {
				return strings.TrimSpace(name)
			}
		}
	}
	if got := next(); got != "ready" {
		t.Fatalf("first event %q", got)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AppendCall(ctx, vault.CallRecord{CallID: "c", Event: vault.CallStarted, Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	tick <- struct{}{}
	if got := next(); got != "change" {
		t.Fatalf("event %q, want change", got)
	}
	if got := next(); got != "call-log" {
		t.Errorf("event %q after a failed read of the newest row, want call-log", got)
	}
}
