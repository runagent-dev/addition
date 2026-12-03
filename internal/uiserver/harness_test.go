package uiserver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

const (
	testMasterKey    = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
	testAccessToken  = "ya29.access-token-that-must-never-leave"
	testRefreshToken = "1//refresh-token-that-must-never-leave"
	testClientSecret = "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r-leave"
)

var testSecret = []byte("0123456789abcdef0123456789abcdef")

// clock is a settable time source shared by the vault and the server.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// fixture is an initialised vault holding a Google client and a connected gmail:work account.
type fixture struct {
	t     *testing.T
	home  string
	env   vault.Env
	clock *clock
	tick  chan struct{}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, home: filepath.Join(dir, "home"), clock: &clock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}, tick: make(chan struct{})}
	vars := map[string]string{"ADDITION_HOME": f.home, "ADDITION_MASTER_KEY": testMasterKey}
	f.env = vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }, Now: f.clock.Now}
	ctx := context.Background()
	if _, err := vault.Init(ctx, f.env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	st := f.store()
	defer st.Close()
	if err := st.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-id.apps.googleusercontent.com", ClientSecret: testClientSecret}); err != nil {
		t.Fatal(err)
	}
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@example.com", Subject: "sub-1",
		Scopes: []string{"https://www.googleapis.com/auth/gmail.modify"}, Status: vault.AccountActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: testAccessToken, RefreshToken: testRefreshToken,
		TokenType: "Bearer", ExpiresAt: f.clock.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return f
}

// store opens a second handle on the vault, as another addition process would.
func (f *fixture) store() *vault.Store {
	f.t.Helper()
	st, err := vault.Open(context.Background(), f.env)
	if err != nil {
		f.t.Fatal(err)
	}
	return st
}

func (f *fixture) deps() service.Deps {
	return service.Deps{
		CatalogFS: shared.FS, GuideFS: shared.Guide, Env: f.env, Version: "test", LocalFiles: true,
		Sleep: func(ctx context.Context, _ time.Duration) error {
			select {
			case <-f.tick:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	}
}

func (f *fixture) config(tweaks ...func(*uiserver.Config)) uiserver.Config {
	cfg := uiserver.Config{Service: f.deps(), IdleTimeout: 30 * time.Minute, CodeTTL: 5 * time.Minute,
		Assets: fakeAssets()}
	for _, tweak := range tweaks {
		tweak(&cfg)
	}
	return cfg
}

// serve runs a UI server for cfg on a local test server.
func (f *fixture) serve(cfg uiserver.Config, tls bool) *httptest.Server {
	f.t.Helper()
	handler, err := uiserver.NewServer(cfg, testSecret)
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(handler.Close)
	srv := httptest.NewUnstartedServer(handler)
	if tls {
		srv.StartTLS()
	} else {
		srv.Start()
	}
	f.t.Cleanup(srv.Close)
	return srv
}

func (f *fixture) code() string {
	f.t.Helper()
	code, err := uiserver.MintCode(testSecret, f.clock.Now(), 5*time.Minute)
	if err != nil {
		f.t.Fatal(err)
	}
	return code
}

// browser is an HTTP client that keeps cookies and does not follow redirects.
type browser struct {
	t      *testing.T
	srv    *httptest.Server
	client *http.Client
}

func newBrowser(t *testing.T, srv *httptest.Server) *browser {
	t.Helper()
	jar, _ := cookiejar.New(nil)
	shared := *srv.Client() // a copy, so each browser keeps its own jar
	client := &shared
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &browser{t: t, srv: srv, client: client}
}

// do sends a request as the app's page would, with X-Addition-Request set; a header given as "" is left out.
func (b *browser) do(method, path string, header ...string) *http.Response {
	b.t.Helper()
	return b.doBody(method, path, "", header...)
}

// doBody is do with a JSON request body.
func (b *browser) doBody(method, path, body string, header ...string) *http.Response {
	b.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, b.srv.URL+path, reader)
	if err != nil {
		b.t.Fatal(err)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("X-Addition-Request", "1")
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] == "" {
			req.Header.Del(header[i])
			continue
		}
		if header[i] == "Host" {
			// The jar files cookies under the Host header, so a session is carried over to the other name by hand.
			req.Host = header[i+1]
			for _, c := range b.client.Jar.Cookies(req.URL) {
				req.AddCookie(c)
			}
			continue
		}
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := b.client.Do(req)
	if err != nil {
		b.t.Fatal(err)
	}
	b.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

func (b *browser) get(path string, header ...string) *http.Response {
	b.t.Helper()
	return b.do(http.MethodGet, path, header...)
}

// login exchanges code for a session cookie and fails the test if that does not work.
func (b *browser) login(code string) {
	b.t.Helper()
	resp := b.get("/login?code=" + url.QueryEscape(code))
	if resp.StatusCode != http.StatusSeeOther {
		b.t.Fatalf("login: status %d, want 303", resp.StatusCode)
	}
}

func readBody(t *testing.T, resp *http.Response) string {
	t.Helper()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

type envelope struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func wantAPIError(t *testing.T, resp *http.Response, status int, code string) {
	t.Helper()
	body := readBody(t, resp)
	if resp.StatusCode != status {
		t.Fatalf("status = %d, want %d (body %q)", resp.StatusCode, status, body)
	}
	var env envelope
	if err := json.Unmarshal([]byte(body), &env); err != nil {
		t.Fatalf("body is not an error envelope: %q", body)
	}
	if env.Error.Code != code || env.Error.Message == "" {
		t.Errorf("error = %+v, want code %q with a message", env.Error, code)
	}
}

func assertNoSecret(t *testing.T, where, text string) {
	t.Helper()
	for _, secret := range []string{testAccessToken, testRefreshToken, testClientSecret, string(testSecret)} {
		if strings.Contains(text, secret) {
			t.Errorf("%s holds a secret: %q", where, text)
		}
	}
}

// sseEvent is one server-sent event; comments are skipped.
type sseEvent struct{ name, data string }

// readEvents parses the stream of resp onto a channel until it ends.
func readEvents(t *testing.T, resp *http.Response) <-chan sseEvent {
	t.Helper()
	events := make(chan sseEvent, 16)
	go func() {
		defer close(events)
		scanner := bufio.NewScanner(resp.Body)
		var ev sseEvent
		for scanner.Scan() {
			line := scanner.Text()
			switch {
			case line == "":
				if ev.name != "" || ev.data != "" {
					events <- ev
				}
				ev = sseEvent{}
			case strings.HasPrefix(line, "event: "):
				ev.name = strings.TrimPrefix(line, "event: ")
			case strings.HasPrefix(line, "data: "):
				ev.data = strings.TrimPrefix(line, "data: ")
			}
		}
	}()
	return events
}

func nextEvent(t *testing.T, events <-chan sseEvent) (sseEvent, bool) {
	t.Helper()
	select {
	case ev, ok := <-events:
		return ev, ok
	case <-time.After(10 * time.Second):
		t.Fatal("no event")
	}
	return sseEvent{}, false
}
