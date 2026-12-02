package uiserver_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
)

func fakeAssets() fstest.MapFS {
	return fstest.MapFS{
		"index.html":           {Data: []byte(`<!doctype html><title>Addition</title><div id="root"></div>`)},
		"assets/app.js":        {Data: []byte(`console.log("app")`)},
		"manifest.webmanifest": {Data: []byte(`{"name":"Addition"}`)},
	}
}

func TestRefusesAHostItDoesNotServe(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(func(c *uiserver.Config) { c.AllowHosts = []string{"box.tailnet.ts.net"} }), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	port := srv.Listener.Addr().(interface{ String() string }).String()
	port = port[strings.LastIndex(port, ":"):]

	for _, host := range []string{"evil.example" + port, "evil.example", "127.0.0.1.evil.example" + port, "localhost.evil" + port} {
		for _, path := range []string{"/", "/api/v1/accounts", "/login?code=" + f.code()} {
			resp := b.get(path, "Host", host)
			wantAPIError(t, resp, http.StatusForbidden, "host-not-allowed")
			if resp.Header.Get("Set-Cookie") != "" {
				t.Errorf("Host %s got a cookie", host)
			}
		}
	}
	for _, host := range []string{"127.0.0.1" + port, "localhost" + port, "LOCALHOST" + port, "[::1]" + port, "box.tailnet.ts.net", "box.tailnet.ts.net:443"} {
		if resp := b.get("/api/v1/accounts", "Host", host); resp.StatusCode != http.StatusOK {
			t.Errorf("Host %s: status %d, want 200", host, resp.StatusCode)
		}
	}
}

func TestStateChangingRequestsNeedAnAllowedOrigin(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	for _, method := range []string{http.MethodPost, http.MethodDelete, http.MethodPut, http.MethodPatch} {
		b := newBrowser(t, srv)
		b.login(f.code())
		wantAPIError(t, b.do(method, "/api/v1/session"), http.StatusForbidden, "origin-not-allowed")
		wantAPIError(t, b.do(method, "/api/v1/session", "Origin", "http://evil.example"), http.StatusForbidden, "origin-not-allowed")
		wantAPIError(t, b.do(method, "/api/v1/session", "Origin", "null"), http.StatusForbidden, "origin-not-allowed")
		for _, origin := range []string{
			strings.Replace(srv.URL, "http://", "https://", 1),    // https only for --allow-host names
			srv.URL[:strings.LastIndex(srv.URL, ":")] + ":1",      // another port on the same host
			strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), // another name than the page's
			srv.URL + "/path",
		} {
			wantAPIError(t, b.do(method, "/api/v1/session", "Origin", origin), http.StatusForbidden, "origin-not-allowed")
		}
		if resp := b.get("/api/v1/accounts"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: a refused request ended the session (status %d)", method, resp.StatusCode)
		}
	}

	b := newBrowser(t, srv)
	b.login(f.code())
	if resp := b.do(http.MethodDelete, "/api/v1/session", "Origin", srv.URL); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout from the page's own origin: status %d, want 204", resp.StatusCode)
	}
	wantAPIError(t, b.get("/api/v1/accounts"), http.StatusUnauthorized, "unauthenticated")
}

func TestAnHTTPSProxyIsTrustedOnlyWhenTheLauncherSaysSo(t *testing.T) {
	f := newFixture(t)
	proxied := f.serve(f.config(func(c *uiserver.Config) {
		c.AllowHosts = []string{"box.tailnet.ts.net", "other.tailnet.ts.net"}
		c.HTTPSProxy = true
	}), false)
	for host, origin := range map[string]string{
		"box.tailnet.ts.net": "https://box.tailnet.ts.net", "box.tailnet.ts.net:8443": "https://box.tailnet.ts.net:8443",
	} {
		b := newBrowser(t, proxied)
		b.login(f.code())
		if resp := b.do(http.MethodDelete, "/api/v1/session", "Host", host, "Origin", origin); resp.StatusCode != http.StatusNoContent {
			t.Errorf("Host %s, Origin %s: status %d, want 204", host, origin, resp.StatusCode)
		}
	}
	for _, pair := range [][2]string{
		{"box.tailnet.ts.net", "https://box.tailnet.ts.net:8443"}, // another port than the request's
		{"box.tailnet.ts.net:8443", "https://box.tailnet.ts.net"},
		{"box.tailnet.ts.net", "https://other.tailnet.ts.net"}, // another allowed name
		{"box.tailnet.ts.net", "http://box.tailnet.ts.net"},    // plain http behind the proxy
	} {
		host, origin := pair[0], pair[1]
		b := newBrowser(t, proxied)
		b.login(f.code())
		wantAPIError(t, b.do(http.MethodDelete, "/api/v1/session", "Host", host, "Origin", origin), http.StatusForbidden, "origin-not-allowed")
	}
	if cookies := newBrowser(t, proxied).get("/login?code="+f.code(), "Host", "box.tailnet.ts.net").Cookies(); len(cookies) != 1 || !cookies[0].Secure {
		t.Errorf("cookies through the proxy = %+v, want one Secure cookie", cookies)
	}

	local := newBrowser(t, proxied)
	resp := local.get("/login?code=" + f.code())
	if cookies := resp.Cookies(); len(cookies) != 1 || cookies[0].Secure {
		t.Errorf("cookies on loopback beside --https-proxy = %+v, want one plain cookie", cookies)
	}
	wantAPIError(t, local.do(http.MethodDelete, "/api/v1/session", "Origin", strings.Replace(proxied.URL, "http://", "https://", 1)),
		http.StatusForbidden, "origin-not-allowed")
	if resp := local.do(http.MethodDelete, "/api/v1/session", "Origin", proxied.URL); resp.StatusCode != http.StatusNoContent {
		t.Errorf("logout on loopback beside --https-proxy: status %d, want 204", resp.StatusCode)
	}

	direct := f.serve(f.config(func(c *uiserver.Config) { c.AllowHosts = []string{"box.tailnet.ts.net"} }), false)
	b := newBrowser(t, direct)
	b.login(f.code())
	wantAPIError(t, b.do(http.MethodDelete, "/api/v1/session", "Host", "box.tailnet.ts.net", "Origin", "https://box.tailnet.ts.net"),
		http.StatusForbidden, "origin-not-allowed")
}

func TestAPIRequestsMustCarryTheAppsHeader(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	for _, path := range []string{"/api/v1/accounts", "/api/v1/doctor", "/api/v1/nope"} {
		wantAPIError(t, b.get(path, "X-Addition-Request", ""), http.StatusForbidden, "request-header-missing")
	}
	wantAPIError(t, b.do(http.MethodDelete, "/api/v1/session", "Origin", srv.URL, "X-Addition-Request", ""), http.StatusForbidden, "request-header-missing")
	if resp := b.get("/api/v1/events", "X-Addition-Request", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("events without the header (EventSource cannot set one): status %d, want 200", resp.StatusCode)
	}
	if resp := b.get("/api/v1/instance", "X-Addition-Request", ""); resp.StatusCode != http.StatusOK {
		t.Errorf("instance without the header: status %d, want 200", resp.StatusCode)
	}

	for range 3 {
		f.clock.Advance(14 * time.Minute)
		b.get("/api/v1/accounts", "X-Addition-Request", "")
	}
	wantAPIError(t, b.get("/api/v1/accounts"), http.StatusUnauthorized, "session-expired")
}

func TestHostsAreComparedInTheirCanonicalForm(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(func(c *uiserver.Config) { c.AllowHosts = []string{"2001:DB8:0:0::1", "Box.Tailnet.TS.net"} }), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	for _, host := range []string{"[0:0:0:0:0:0:0:1]", "[2001:db8::1]:8787", "[2001:0db8:0000::0001]", "box.tailnet.ts.net"} {
		if resp := b.get("/api/v1/accounts", "Host", host); resp.StatusCode != http.StatusOK {
			t.Errorf("Host %s: status %d, want 200", host, resp.StatusCode)
		}
	}
}

func TestACodeIsRedeemedOnceUnderConcurrency(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	code := f.code()
	results := make(chan int, 8)
	for range 8 {
		go func() {
			resp, err := newBrowser(t, srv).client.Get(srv.URL + "/login?code=" + code)
			if err != nil {
				results <- 0
				return
			}
			_ = resp.Body.Close()
			results <- resp.StatusCode
		}()
	}
	wins := 0
	for range 8 {
		if <-results == http.StatusSeeOther {
			wins++
		}
	}
	if wins != 1 {
		t.Errorf("%d of 8 concurrent redemptions won, want 1", wins)
	}
}

func TestSendsNoCORSHeaders(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	for _, resp := range []*http.Response{
		b.get("/api/v1/accounts", "Origin", "http://evil.example"),
		b.do(http.MethodOptions, "/api/v1/accounts", "Origin", "http://evil.example", "Access-Control-Request-Method", "GET"),
		b.get("/", "Origin", "http://evil.example"),
	} {
		for name := range resp.Header {
			if strings.HasPrefix(strings.ToLower(name), "access-control-") {
				t.Errorf("%s %s answered with %s", resp.Request.Method, resp.Request.URL.Path, name)
			}
		}
	}
}

func TestALoginCodeWorksOnceForAnHttpOnlyStrictCookie(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	code := f.code()

	first := newBrowser(t, srv)
	resp := first.get("/login?code=" + code)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/" {
		t.Fatalf("login: status %d to %q, want 303 to /", resp.StatusCode, resp.Header.Get("Location"))
	}
	cookies := resp.Cookies()
	if len(cookies) != 1 {
		t.Fatalf("login set %d cookies, want 1", len(cookies))
	}
	c := cookies[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure {
		t.Errorf("cookie = %+v, want HttpOnly, SameSite=Strict, Path=/ and not Secure over http", c)
	}
	if strings.Contains(c.Value, code) || c.MaxAge != 0 || !c.Expires.IsZero() {
		t.Errorf("cookie = %+v, want a fresh value that lasts the browser session", c)
	}
	if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") {
		t.Errorf("login Cache-Control = %q, want no-store", cc)
	}
	if resp := first.get("/api/v1/accounts"); resp.StatusCode != http.StatusOK {
		t.Fatalf("with the cookie: status %d, want 200", resp.StatusCode)
	}

	second := newBrowser(t, srv)
	resp = second.get("/login?code=" + code)
	if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
		t.Errorf("reusing the code: status %d with %d cookies, want 401 and none", resp.StatusCode, len(resp.Cookies()))
	}
	wantAPIError(t, second.get("/api/v1/accounts"), http.StatusUnauthorized, "unauthenticated")
}

func TestExpiredForgedAndMissingCodesAreRefused(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	expired := f.code()
	f.clock.Advance(5*time.Minute + time.Second)
	forged, err := uiserver.MintCode([]byte("another launch's secret, 32 byte"), f.clock.Now(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tooLong, err := uiserver.MintCode(testSecret, f.clock.Now(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	valid := f.code()
	for name, path := range map[string]string{
		"expired": "/login?code=" + expired, "forged": "/login?code=" + forged, "beyond the TTL": "/login?code=" + tooLong,
		"truncated": "/login?code=" + valid[:len(valid)-2], "missing": "/login", "garbage": "/login?code=%00%01",
	} {
		resp := newBrowser(t, srv).get(path)
		if resp.StatusCode != http.StatusUnauthorized || len(resp.Cookies()) != 0 {
			t.Errorf("%s code: status %d with %d cookies, want 401 and none", name, resp.StatusCode, len(resp.Cookies()))
		}
	}
	newBrowser(t, srv).login(valid)
}

func TestTheCookieIsSecureOverHTTPS(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), true)
	resp := newBrowser(t, srv).get("/login?code=" + f.code())
	if cookies := resp.Cookies(); len(cookies) != 1 || !cookies[0].Secure {
		t.Errorf("cookies over TLS = %+v, want one Secure cookie", cookies)
	}

	plain := f.serve(f.config(), false)
	resp = newBrowser(t, plain).get("/login?code="+f.code(), "X-Forwarded-Proto", "https", "X-Forwarded-Ssl", "on", "Forwarded", "proto=https")
	if cookies := resp.Cookies(); len(cookies) != 1 || cookies[0].Secure {
		t.Errorf("cookies over plain HTTP claiming a proxy = %+v, want one cookie that is not Secure", cookies)
	}
}

func TestEachLaunchNamesItsOwnCookie(t *testing.T) {
	f := newFixture(t)
	first := newBrowser(t, f.serve(f.config(), false)).get("/login?code=" + f.code()).Cookies()
	other, err := uiserver.NewServer(f.config(), []byte("another launch's secret, 32 byte"))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(other)
	t.Cleanup(srv.Close)
	code, _ := uiserver.MintCode([]byte("another launch's secret, 32 byte"), f.clock.Now(), 5*time.Minute)
	second := newBrowser(t, srv).get("/login?code=" + code).Cookies()
	if len(first) != 1 || len(second) != 1 || first[0].Name == second[0].Name || !strings.HasPrefix(first[0].Name, "addition_session_") {
		t.Errorf("cookies %+v and %+v, want one addition_session_<instance> cookie each, named apart", first, second)
	}
}

func TestBackgroundRefreshesDoNotKeepASessionAlive(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	for range 2 {
		f.clock.Advance(14 * time.Minute)
		if resp := b.get("/api/v1/accounts", "X-Addition-Background", "1"); resp.StatusCode != http.StatusOK {
			t.Fatalf("a background refresh within the timeout: status %d, want 200", resp.StatusCode)
		}
	}
	f.clock.Advance(3 * time.Minute)
	wantAPIError(t, b.get("/api/v1/doctor", "X-Addition-Background", "1"), http.StatusUnauthorized, "session-expired")

	b = newBrowser(t, srv)
	b.login(f.code())
	f.clock.Advance(20 * time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events", nil)
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	if ev, _ := nextEvent(t, readEvents(t, resp)); ev.name != "ready" {
		t.Fatalf("first event = %+v, want ready", ev)
	}
	cancel()
	_ = resp.Body.Close()
	f.clock.Advance(11 * time.Minute)
	wantAPIError(t, b.get("/api/v1/accounts"), http.StatusUnauthorized, "session-expired")
}

func TestTheInstanceRouteNamesOnlyTheLaunch(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	resp := newBrowser(t, srv).get("/api/v1/instance")
	body := readBody(t, resp)
	var got map[string]string
	if err := json.Unmarshal([]byte(body), &got); err != nil || resp.StatusCode != http.StatusOK || len(got) != 1 || len(got["instance"]) < 16 {
		t.Fatalf("instance: status %d, body %q; want only an instance id", resp.StatusCode, body)
	}
	assertNoSecret(t, "the instance route", body)
	wantAPIError(t, newBrowser(t, srv).get("/api/v1/instance", "Host", "evil.example"), http.StatusForbidden, "host-not-allowed")
}

func TestTheAPINeedsASession(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	for _, path := range []string{"/api/v1/doctor", "/api/v1/accounts", "/api/v1/events"} {
		wantAPIError(t, b.get(path), http.StatusUnauthorized, "unauthenticated")
		wantAPIError(t, b.get(path, "Cookie", "addition_session=forged"), http.StatusUnauthorized, "unauthenticated")
	}
}

func TestIdleTimeoutEndsTheSession(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())

	for range 3 {
		f.clock.Advance(20 * time.Minute)
		if resp := b.get("/api/v1/accounts"); resp.StatusCode != http.StatusOK {
			t.Fatalf("a request within the idle timeout: status %d, want 200", resp.StatusCode)
		}
	}
	f.clock.Advance(30*time.Minute + time.Second)
	wantAPIError(t, b.get("/api/v1/accounts"), http.StatusUnauthorized, "session-expired")
	wantAPIError(t, b.get("/api/v1/accounts"), http.StatusUnauthorized, "unauthenticated")
}

func TestOverviewRoutesNeverCarryASecret(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())

	resp := b.get("/api/v1/doctor")
	body := readBody(t, resp)
	assertNoSecret(t, "the doctor report", body)
	var report struct {
		OK     bool `json:"ok"`
		Checks []struct {
			ID string `json:"id"`
		} `json:"checks"`
	}
	if err := json.Unmarshal([]byte(body), &report); err != nil || resp.StatusCode != http.StatusOK || len(report.Checks) == 0 {
		t.Fatalf("doctor: status %d, body %q", resp.StatusCode, body)
	}
	if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Errorf("doctor Content-Type = %q", ct)
	}

	resp = b.get("/api/v1/accounts")
	body = readBody(t, resp)
	assertNoSecret(t, "the accounts list", body)
	var accounts []struct {
		Provider string `json:"provider"`
		Alias    string `json:"alias"`
	}
	if err := json.Unmarshal([]byte(body), &accounts); err != nil || len(accounts) != 1 || accounts[0].Alias != "work" {
		t.Fatalf("accounts: status %d, body %q", resp.StatusCode, body)
	}

	wantAPIError(t, b.get("/api/v1/nope"), http.StatusNotFound, "not-found")
	wantAPIError(t, b.get("/api/v2/accounts"), http.StatusNotFound, "not-found")
	wantAPIError(t, b.do(http.MethodPost, "/api/v1/accounts", "Origin", srv.URL), http.StatusMethodNotAllowed, "method-not-allowed")
}

func TestTheAPIReportsAVaultProblemAsAnError(t *testing.T) {
	f := newFixture(t)
	cfg := f.config()
	cfg.Service.Env.LookupEnv = func(k string) (string, bool) {
		if k == "ADDITION_MASTER_KEY" {
			return "ff112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", true
		}
		return f.env.LookupEnv(k)
	}
	srv := f.serve(cfg, false)
	b := newBrowser(t, srv)
	b.login(f.code())
	resp := b.get("/api/v1/accounts")
	if resp.StatusCode < 400 {
		t.Fatalf("accounts with the wrong key: status %d, want an error", resp.StatusCode)
	}
	wantAPIError(t, resp, resp.StatusCode, "wrong-master-key")
	doctor := b.get("/api/v1/doctor")
	body := readBody(t, doctor)
	if doctor.StatusCode != http.StatusOK || !strings.Contains(body, `"master-key"`) || strings.Contains(body, `"account:`) {
		t.Errorf("doctor with the wrong key: status %d, body %s; want only the vault and key checks", doctor.StatusCode, body)
	}
}

func TestEventsPushAChangeCommittedByAnotherProcess(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events", nil)
	resp, err := b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); ct != "text/event-stream" || resp.StatusCode != http.StatusOK {
		t.Fatalf("events: status %d, Content-Type %q", resp.StatusCode, ct)
	}
	events := readEvents(t, resp)
	if ev, _ := nextEvent(t, events); ev.name != "ready" {
		t.Fatalf("first event = %+v, want ready", ev)
	}

	other := f.store()
	acct, err := other.CreateAccount(context.Background(), vault.Account{Provider: "gmail", Alias: "home", Subject: "sub-2", Status: vault.AccountActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := other.PutCredential(context.Background(), acct.ID, vault.Credential{AccessToken: testAccessToken + "-2", RefreshToken: testRefreshToken}); err != nil {
		t.Fatal(err)
	}
	_ = other.Close()
	f.tick <- struct{}{}

	ev, _ := nextEvent(t, events)
	if ev.name != "change" {
		t.Fatalf("after another process wrote: event %+v, want change", ev)
	}
	assertNoSecret(t, "a change event", ev.data)
	var payload map[string]any
	if err := json.Unmarshal([]byte(ev.data), &payload); err != nil {
		t.Errorf("change data is not JSON: %q", ev.data)
	}
	if body := readBody(t, b.get("/api/v1/accounts")); !strings.Contains(body, `"alias":"home"`) {
		t.Errorf("accounts after the change = %q, want the new account", body)
	}
}

func TestEventsEndWhenTheSessionIdlesOut(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	resp := b.get("/api/v1/events")
	events := readEvents(t, resp)
	if ev, _ := nextEvent(t, events); ev.name != "ready" {
		t.Fatalf("first event = %+v, want ready", ev)
	}

	f.clock.Advance(31 * time.Minute)
	f.tick <- struct{}{}
	if ev, _ := nextEvent(t, events); ev.name != "session-ended" {
		t.Fatalf("after the idle timeout: event %+v, want session-ended", ev)
	}
	if ev, open := nextEvent(t, events); open {
		t.Errorf("the stream went on after the session ended: %+v", ev)
	}
}

func TestServesTheAppWithSecurityHeaders(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)

	for path, want := range map[string]string{
		"/": `<div id="root">`, "/accounts": `<div id="root">`, "/assets/app.js": `console.log`, "/manifest.webmanifest": `"Addition"`,
	} {
		resp := b.get(path)
		if body := readBody(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("GET %s: status %d, body %q", path, resp.StatusCode, body)
		}
		for header, want := range map[string]string{
			"X-Content-Type-Options": "nosniff", "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer",
		} {
			if got := resp.Header.Get(header); got != want {
				t.Errorf("GET %s: %s = %q, want %q", path, header, got, want)
			}
		}
		if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("GET %s: Content-Security-Policy = %q", path, csp)
		}
	}
	wantAPIError(t, b.get("/assets/missing.js"), http.StatusNotFound, "not-found")
	wantAPIError(t, b.do(http.MethodPost, "/", "Origin", srv.URL), http.StatusMethodNotAllowed, "method-not-allowed")
}

func TestServesAStubPageWithoutBuiltAssets(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(func(c *uiserver.Config) { c.Assets = fstest.MapFS{} }), false)
	resp := newBrowser(t, srv).get("/")
	body := readBody(t, resp)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "go generate ./internal/uiserver") {
		t.Errorf("stub: status %d, body %q", resp.StatusCode, body)
	}
}

func TestTheEventStreamTakesNoBody(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	for name, chunked := range map[string]bool{"sized": false, "chunked": true} {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/events", strings.NewReader("x"))
		if chunked {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		}
		resp, err := b.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s body: status %d, want 400", name, resp.StatusCode)
		}
	}
}

func TestAPIResponsesNeverRepeatACredentialAStoredFieldEchoed(t *testing.T) {
	f := newFixture(t)
	st := f.store()
	if _, err := st.CreateAccount(context.Background(), vault.Account{Provider: "google-drive", Alias: "echo", Subject: "sub-echo",
		Identity: "user " + testAccessToken, Scopes: []string{"scope " + testRefreshToken}, Status: vault.AccountActive}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	accounts := readBody(t, b.get("/api/v1/accounts"))
	assertNoSecret(t, "the accounts list", accounts)
	if !strings.Contains(accounts, "user [redacted]") {
		t.Errorf("accounts = %s, want the echoed token redacted", accounts)
	}
	assertNoSecret(t, "the doctor report", readBody(t, b.get("/api/v1/doctor")))
}
