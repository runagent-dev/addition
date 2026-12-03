package uiserver

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

// calling is a launched UI whose one gmail account calls a fake provider, and a signed-in client.
type calling struct {
	inst   *Instance
	client *http.Client
	env    vault.Env
	stop   context.CancelFunc
	served chan error
}

func launchCalling(t *testing.T, expiresIn time.Duration, provider http.HandlerFunc) *calling {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": filepath.Join(dir, "home"),
		"ADDITION_MASTER_KEY": "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"}
	c := &calling{env: vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok }, Now: time.Now}, served: make(chan error, 1)}
	ctx := context.Background()
	if _, err := vault.Init(ctx, c.env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, c.env)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if err := st.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id", ClientSecret: "client-secret-value"}); err != nil {
		t.Fatal(err)
	}
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Identity: "me@example.com", Subject: "s", Status: vault.AccountActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "access-value", RefreshToken: "refresh-value", TokenType: "Bearer",
		ExpiresAt: time.Now().Add(expiresIn)}); err != nil {
		t.Fatal(err)
	}
	fake := httptest.NewTLSServer(provider)
	t.Cleanup(fake.Close)
	httpClient := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, fake.Listener.Addr().String())
		},
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
	}}
	if c.inst, err = Launch(ctx, Config{Service: service.Deps{CatalogFS: shared.FS, Env: c.env, HTTPClient: httpClient}}); err != nil {
		t.Fatal(err)
	}
	serving, stop := context.WithCancel(ctx)
	c.stop = stop
	go func() { c.served <- c.inst.Serve(serving) }()
	t.Cleanup(stop)
	login, err := c.inst.NewLogin()
	if err != nil {
		t.Fatal(err)
	}
	jar, _ := cookiejar.New(nil)
	c.client = &http.Client{Jar: jar}
	resp, err := c.client.Get(login.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return c
}

func (c *calling) listMessages() (int, string, error) {
	req, err := http.NewRequest(http.MethodPost, c.inst.BaseURL()+"/api/v1/operations/gmail.users.messages.list/call",
		strings.NewReader(`{"account":"work"}`))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("X-Addition-Request", "1")
	req.Header.Set("Origin", c.inst.BaseURL())
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body), err
}

func TestACallMayOutlastTheTimeAllowedToSendTheRequest(t *testing.T) {
	saved := requestReadTimeout
	requestReadTimeout = 100 * time.Millisecond
	defer func() { requestReadTimeout = saved }()
	c := launchCalling(t, time.Hour, func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * requestReadTimeout):
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"slow":true}`)
	})
	status, body, err := c.listMessages()
	if err != nil || status != http.StatusOK || !strings.Contains(body, `slow`) {
		t.Errorf("slow call = %d %s %v", status, body, err)
	}
}

func TestStoppingTheServerWaitsForAStartedRefreshToCommit(t *testing.T) {
	reached, release := make(chan struct{}), make(chan struct{})
	c := launchCalling(t, -time.Minute, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Host != "oauth2.googleapis.com" {
			t.Errorf("a stopping server sent the API request")
			return
		}
		close(reached)
		<-release
		_, _ = io.WriteString(w, `{"access_token":"access-two","refresh_token":"refresh-two","expires_in":3600,"token_type":"Bearer"}`)
	})
	unblock := sync.OnceFunc(func() { close(release) })
	t.Cleanup(unblock)
	go func() { _, _, _ = c.listMessages() }()
	select {
	case <-reached:
	case <-time.After(10 * time.Second):
		t.Fatal("no refresh")
	}
	savedGrace := shutdownGrace
	shutdownGrace = 50 * time.Millisecond
	defer func() { shutdownGrace = savedGrace }()
	c.stop()
	select {
	case <-c.served:
		t.Fatal("the server stopped while a refresh was in flight")
	case <-time.After(500 * time.Millisecond):
	}
	unblock()
	select {
	case <-c.served:
	case <-time.After(10 * time.Second):
		t.Fatal("the server did not stop")
	}
	st, err := vault.Open(context.Background(), c.env)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	acct, err := st.GetAccount(context.Background(), "gmail", "work")
	if err != nil {
		t.Fatal(err)
	}
	if cred, err := st.GetCredential(context.Background(), acct.ID); err != nil || cred.RefreshToken != "refresh-two" {
		t.Errorf("the rotation was lost: %v", err)
	}
}
