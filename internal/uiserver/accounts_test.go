package uiserver_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/testfakes"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

const (
	testClientID = "client-id.apps.googleusercontent.com"
	testAPIToken = "pk_live_token-that-must-never-leave"
	wrongToken   = "pk_live_wrong-token-never-echoed"
)

// accountsFixture is the fixture's vault served by a UI whose catalog points Google at a fake and adds
// "tokenapp", connected with a token, on a fake API; b is a browser with a session.
type accountsFixture struct {
	*fixture
	google *testfakes.Google
	api    *testfakes.TokenAPI
	srv    *httptest.Server
	b      *browser
	// bodies is every response body the test read, checked for secrets when it ends.
	bodies []string
}

func newAccountsFixture(t *testing.T) *accountsFixture {
	t.Helper()
	a := &accountsFixture{fixture: newFixture(t)}
	a.google = testfakes.NewGoogle(t, testClientID, testClientSecret, testAccessToken, testRefreshToken)
	a.api = testfakes.NewTokenAPI(t, testAPIToken)
	a.srv = a.serve(a.config(a.wire), false)
	a.b = newBrowser(t, a.srv)
	a.b.login(a.code())
	t.Cleanup(a.assertNothingLeaked)
	return a
}

// wire points the service at the fakes.
func (a *accountsFixture) wire(c *uiserver.Config) {
	cat, err := testfakes.GoogleCatalog(shared.FS, a.google.URL)
	if err == nil {
		cat, err = testfakes.WithProvider(cat, "tokenapp", testfakes.TokenProviderYAML("tokenapp", a.api.Host))
	}
	if err != nil {
		a.t.Fatal(err)
	}
	c.Service.CatalogFS = cat
	c.Service.HTTPClient = a.api.Server.Client()
	c.Service.LoopbackProviders = true
}

// send makes a request from the page's own origin and returns its status and body.
func (a *accountsFixture) send(method, path, body string) (int, string) {
	a.t.Helper()
	resp := a.b.doBody(method, path, body, "Origin", a.srv.URL)
	text := readBody(a.t, resp)
	a.bodies = append(a.bodies, text)
	return resp.StatusCode, text
}

func (a *accountsFixture) mustSend(method, path, body string) string {
	a.t.Helper()
	status, text := a.send(method, path, body)
	if status != http.StatusOK {
		a.t.Fatalf("%s %s: status %d, body %s", method, path, status, text)
	}
	return text
}

func (a *accountsFixture) wantError(method, path, body string, status int, code string) string {
	a.t.Helper()
	got, text := a.send(method, path, body)
	var env envelope
	if got != status || json.Unmarshal([]byte(text), &env) != nil || env.Error.Code != code || env.Error.Message == "" {
		a.t.Fatalf("%s %s: status %d, body %s; want %d %s", method, path, got, text, status, code)
	}
	return env.Error.Message
}

// visit opens url as the browser does when the provider sends it back: no session, no app header.
func (a *accountsFixture) visit(rawURL string) (*http.Response, string) {
	a.t.Helper()
	resp, err := http.Get(rawURL)
	if err != nil {
		a.t.Fatal(err)
	}
	defer resp.Body.Close()
	text := readBody(a.t, resp)
	a.bodies = append(a.bodies, text)
	return resp, text
}

func (a *accountsFixture) accounts() []service.AccountListing {
	a.t.Helper()
	var rows []service.AccountListing
	if err := json.Unmarshal([]byte(a.mustSend(http.MethodGet, "/api/v1/accounts", "")), &rows); err != nil {
		a.t.Fatal(err)
	}
	return rows
}

func (a *accountsFixture) hasAccount(ref string) bool {
	return slices.ContainsFunc(a.accounts(), func(l service.AccountListing) bool { return l.Provider+":"+l.Alias == ref })
}

type authorization struct {
	Authorization struct {
		AuthorizeURL string `json:"authorize_url"`
		RedirectURI  string `json:"redirect_uri"`
		ExpiresAt    string `json:"expires_at"`
		State        string `json:"state"`
	} `json:"authorization"`
}

// startOAuth starts connecting app as alias and returns the URL the provider sends the browser back to.
func (a *accountsFixture) startOAuth(app, alias string) (authorization, string) {
	a.t.Helper()
	var started authorization
	body := a.mustSend(http.MethodPost, "/api/v1/connections", `{"app":"`+app+`","alias":"`+alias+`"}`)
	if err := json.Unmarshal([]byte(body), &started); err != nil || started.Authorization.AuthorizeURL == "" {
		a.t.Fatalf("start: %s", body)
	}
	return started, a.google.Consent(a.t, started.Authorization.AuthorizeURL)
}

var base64URLRun = regexp.MustCompile(`[A-Za-z0-9_-]{43,}`)

// assertNothingLeaked checks every body the test read for the tokens, the client secret, the authorization
// codes and any PKCE verifier: no 43-character run may hash to a challenge the fake saw.
func (a *accountsFixture) assertNothingLeaked() {
	a.t.Helper()
	secrets := append([]string{testAPIToken, wrongToken}, a.google.Codes()...)
	for _, v := range a.google.Verifiers() {
		if v != "" {
			secrets = append(secrets, v)
		}
	}
	challenges := a.google.Challenges()
	for _, body := range a.bodies {
		assertNoSecret(a.t, "a response", body)
		for _, secret := range secrets {
			if strings.Contains(body, secret) {
				a.t.Errorf("a response holds %q: %s", secret, body)
			}
		}
		for _, run := range base64URLRun.FindAllString(body, -1) {
			for i := 0; i+43 <= len(run); i++ {
				sum := sha256.Sum256([]byte(run[i : i+43]))
				if slices.Contains(challenges, base64.RawURLEncoding.EncodeToString(sum[:])) {
					a.t.Errorf("a PKCE verifier leaked into a response: %s", body)
				}
			}
		}
	}
}

func clientFileJSON(kind string) string {
	data, _ := json.Marshal(map[string]any{kind: map[string]any{
		"client_id": "uploaded-" + testClientID, "client_secret": testClientSecret + "-uploaded", "redirect_uris": []string{"http://localhost"},
	}})
	content, _ := json.Marshal(string(data))
	return `{"provider":"google","file_name":"client_secret.json","content":` + string(content) + `}`
}

func TestUploadsAnOAuthClientWithoutEchoingItsSecret(t *testing.T) {
	a := newAccountsFixture(t)

	body := a.mustSend(http.MethodPost, "/api/v1/clients", clientFileJSON("installed"))
	var added service.ClientAdded
	if err := json.Unmarshal([]byte(body), &added); err != nil || added.Provider != "google" || added.ClientID != "uploaded-"+testClientID || !added.Replaced {
		t.Errorf("upload = %s, want the google client replaced", body)
	}
	listed := a.mustSend(http.MethodGet, "/api/v1/clients", "")
	if !strings.Contains(listed, `"client_id":"uploaded-`+testClientID+`"`) {
		t.Errorf("clients = %s, want the uploaded client", listed)
	}

	a.wantError(http.MethodPost, "/api/v1/clients", clientFileJSON("web"), http.StatusBadRequest, "web-client")
	a.wantError(http.MethodPost, "/api/v1/clients", `{"provider":"google","content":"not json"}`, http.StatusBadRequest, "bad-client-file")
	a.wantError(http.MethodPost, "/api/v1/clients", `{"provider":"gmail","content":"{}"}`, http.StatusBadRequest, "not-identity-root")
	a.wantError(http.MethodPost, "/api/v1/clients", `{"provider":"google","content":"{}","extra":1}`, http.StatusBadRequest, "bad-request")
	a.wantError(http.MethodPost, "/api/v1/clients", `not json`, http.StatusBadRequest, "bad-request")
	for _, b := range a.bodies {
		if strings.Contains(b, "-uploaded") && strings.Contains(b, testClientSecret) {
			t.Errorf("a response holds the uploaded secret: %s", b)
		}
	}
}

func TestListsTheConnectableAppsAndHowEachConnects(t *testing.T) {
	a := newAccountsFixture(t)
	var apps []struct {
		ID            string   `json:"id"`
		AuthMethods   []string `json:"auth_methods"`
		DefaultMethod string   `json:"default_method"`
		IdentityRoot  string   `json:"identity_root"`
		Token         *struct {
			CreateURL    string   `json:"create_url"`
			Instructions []string `json:"instructions"`
		} `json:"token"`
	}
	if err := json.Unmarshal([]byte(a.mustSend(http.MethodGet, "/api/v1/providers", "")), &apps); err != nil {
		t.Fatal(err)
	}
	byID := map[string]int{}
	for i, app := range apps {
		byID[app.ID] = i
	}
	if _, listed := byID["google"]; listed {
		t.Error("google is listed, but it is shared by apps and is not one")
	}
	gmail, ok := byID["gmail"]
	if !ok || apps[gmail].IdentityRoot != "google" || !slices.Equal(apps[gmail].AuthMethods, []string{"oauth2"}) || apps[gmail].Token != nil {
		t.Errorf("gmail = %+v", apps[gmail])
	}
	token, ok := byID["tokenapp"]
	if !ok || apps[token].DefaultMethod != "api_key" || apps[token].Token == nil || apps[token].Token.CreateURL != "https://tokenapp.example/settings/tokens" ||
		len(apps[token].Token.Instructions) != 2 {
		t.Errorf("tokenapp = %+v", apps[token])
	}
}

// complete posts the redirect URL as the callback page's script does, from browser b.
func (a *accountsFixture) complete(b *browser, back string) (int, string) {
	a.t.Helper()
	pasted, _ := json.Marshal(map[string]string{"url": back})
	resp := b.doBody(http.MethodPost, "/api/v1/connections/complete", string(pasted), "Origin", a.srv.URL)
	text := readBody(a.t, resp)
	a.bodies = append(a.bodies, text)
	return resp.StatusCode, text
}

// connectionStatus reads, as b, what became of the authorization with state.
func (a *accountsFixture) connectionStatus(b *browser, state string) (int, string) {
	a.t.Helper()
	resp := b.get("/api/v1/connections/" + url.PathEscape(state))
	text := readBody(a.t, resp)
	a.bodies = append(a.bodies, text)
	return resp.StatusCode, text
}

func stateOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil || u.Query().Get("state") == "" {
		t.Fatalf("no state in %q", rawURL)
	}
	return u.Query().Get("state")
}

func TestConnectsAnOAuthAppThroughTheUICallback(t *testing.T) {
	a := newAccountsFixture(t)
	started, back := a.startOAuth("gmail", "new")

	if want := a.srv.URL + "/callback"; started.Authorization.RedirectURI != want {
		t.Errorf("redirect_uri = %q, want the UI's own loopback callback %q", started.Authorization.RedirectURI, want)
	}
	authorize, _ := url.Parse(started.Authorization.AuthorizeURL)
	q := authorize.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("redirect_uri") != started.Authorization.RedirectURI || q.Get("state") == "" {
		t.Errorf("authorize URL = %s, want PKCE S256, the callback and a state", started.Authorization.AuthorizeURL)
	}
	if started.Authorization.State != q.Get("state") {
		t.Errorf("state = %q, want the authorization's", started.Authorization.State)
	}
	if !strings.HasPrefix(back, a.srv.URL+"/callback?") {
		t.Fatalf("the provider sent the browser to %q", back)
	}
	if status, body := a.connectionStatus(a.b, stateOf(t, back)); status != http.StatusOK || !strings.Contains(body, `"status":"pending"`) {
		t.Errorf("status before the callback: %d %s", status, body)
	}

	resp, page := a.visit(back)
	if resp.StatusCode != http.StatusOK || !strings.Contains(page, `<script src="/oauth/callback.js"></script>`) {
		t.Fatalf("callback: status %d, page %s", resp.StatusCode, page)
	}
	if ct, cc := resp.Header.Get("Content-Type"), resp.Header.Get("Cache-Control"); !strings.HasPrefix(ct, "text/html") || cc != "no-store" {
		t.Errorf("callback Content-Type %q, Cache-Control %q", ct, cc)
	}
	if a.google.Exchanges() != 0 || a.hasAccount("gmail:new") {
		t.Fatal("the callback page completed the connection itself, without the session that started it")
	}
	if alias, page := a.visit(a.srv.URL + "/oauth/callback?" + strings.SplitN(back, "?", 2)[1]); alias.StatusCode != http.StatusOK ||
		!strings.Contains(page, `<script src="/oauth/callback.js"></script>`) {
		t.Errorf("the /oauth/callback alias: status %d, page %s", alias.StatusCode, page)
	}
	script, err := http.Get(a.srv.URL + "/oauth/callback.js")
	if err != nil {
		t.Fatal(err)
	}
	source := readBody(t, script)
	if !strings.HasPrefix(script.Header.Get("Content-Type"), "text/javascript") || !strings.Contains(source, "/api/v1/connections/complete") {
		t.Errorf("callback script: Content-Type %q, source %s", script.Header.Get("Content-Type"), source)
	}

	status, body := a.complete(a.b, back)
	if status != http.StatusOK || !strings.Contains(body, `"alias":"new"`) || !a.hasAccount("gmail:new") {
		t.Fatalf("complete from the session that started it: %d %s", status, body)
	}
	if status, body := a.connectionStatus(a.b, stateOf(t, back)); status != http.StatusOK || !strings.Contains(body, `"status":"connected"`) ||
		!strings.Contains(body, `"alias":"new"`) {
		t.Errorf("status after completing: %d %s", status, body)
	}
	if status, body := a.complete(a.b, back); status != http.StatusBadRequest || !strings.Contains(body, "unknown-state") {
		t.Errorf("a second completion: %d %s; want the state refused as used", status, body)
	}
	if n := a.google.Exchanges(); n != 1 {
		t.Errorf("code exchanges = %d, want 1", n)
	}
}

func TestACompletionIsBoundToTheSessionThatStartedIt(t *testing.T) {
	a := newAccountsFixture(t)
	_, back := a.startOAuth("gmail", "new")
	state := stateOf(t, back)

	other := newBrowser(t, a.srv)
	other.login(a.code())
	if status, body := a.complete(other, back); status != http.StatusForbidden || !strings.Contains(body, "authorization-not-yours") {
		t.Errorf("completion from another session: %d %s", status, body)
	}
	if status, _ := a.connectionStatus(other, state); status != http.StatusNotFound {
		t.Errorf("another session read the authorization's status: %d", status)
	}
	if status, body := a.complete(newBrowser(t, a.srv), back); status != http.StatusUnauthorized {
		t.Errorf("completion without a session: %d %s", status, body)
	}

	forged, _ := url.Parse(back)
	q := forged.Query()
	q.Set("state", "not-the-state-addition-issued-for-this-login")
	forged.RawQuery = q.Encode()
	if status, body := a.complete(a.b, forged.String()); status != http.StatusForbidden || !strings.Contains(body, "authorization-not-yours") {
		t.Errorf("a forged state: %d %s", status, body)
	}
	if a.google.Exchanges() != 0 || a.hasAccount("gmail:new") {
		t.Fatal("a refused completion redeemed the code")
	}

	if resp := a.b.do(http.MethodDelete, "/api/v1/session", "Origin", a.srv.URL); resp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout: %d", resp.StatusCode)
	}
	if status, _ := a.complete(a.b, back); status != http.StatusUnauthorized {
		t.Errorf("completion after the session ended: %d", status)
	}
	a.b.login(a.code())
	if status, body := a.complete(a.b, back); status != http.StatusForbidden || !strings.Contains(body, "authorization-not-yours") {
		t.Errorf("completion from a later session: %d %s", status, body)
	}
	if a.google.Exchanges() != 0 {
		t.Error("a refused completion redeemed the code")
	}
}

func TestSecretsAreRefusedOverCleartextOffLoopback(t *testing.T) {
	a := newAccountsFixture(t)
	served := func(tweak func(*uiserver.Config)) (*httptest.Server, *browser) {
		srv := a.serve(a.config(a.wire, tweak), false)
		b := newBrowser(t, srv)
		b.login(a.code())
		return srv, b
	}
	_, direct := served(func(c *uiserver.Config) { c.AllowHosts = []string{"box.tailnet.ts.net"} })
	for _, r := range []struct{ path, body string }{
		{"/api/v1/clients", clientFileJSON("installed")},
		{"/api/v1/connections", `{"app":"tokenapp","alias":"me","method":"api_key","token":"` + testAPIToken + `"}`},
	} {
		wantAPIError(t, direct.doBody(http.MethodPost, r.path, r.body, "Host", "box.tailnet.ts.net", "Origin", "http://box.tailnet.ts.net"),
			http.StatusForbidden, "cleartext-refused")
	}
	if a.api.Requests() != 0 {
		t.Error("a token sent over cleartext was verified")
	}
	if body := readBody(t, direct.get("/api/v1/setup", "Host", "box.tailnet.ts.net")); !strings.Contains(body, `"secrets_allowed":false`) {
		t.Errorf("setup over cleartext on the network = %s, want secrets_allowed false", body)
	}
	if body := readBody(t, direct.get("/api/v1/setup")); !strings.Contains(body, `"secrets_allowed":true`) {
		t.Errorf("setup on loopback = %s, want secrets_allowed true", body)
	}
	if resp := direct.doBody(http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":"x","method":"oauth2"}`,
		"Host", "box.tailnet.ts.net", "Origin", "http://box.tailnet.ts.net"); resp.StatusCode != http.StatusOK {
		t.Errorf("an OAuth start, which carries no secret: status %d", resp.StatusCode)
	}

	_, proxied := served(func(c *uiserver.Config) {
		c.AllowHosts = []string{"box.tailnet.ts.net"}
		c.HTTPSProxy = true
	})
	resp := proxied.doBody(http.MethodPost, "/api/v1/connections", `{"app":"tokenapp","alias":"me","method":"api_key","token":"`+testAPIToken+`"}`,
		"Host", "box.tailnet.ts.net", "Origin", "https://box.tailnet.ts.net")
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK {
		t.Errorf("a token through the HTTPS proxy: status %d, body %s", resp.StatusCode, body)
	}
}

func TestBodiesAreExactlyOneJSONObject(t *testing.T) {
	a := newAccountsFixture(t)
	for _, body := range []string{`{"alias":"work"} x`, `{"alias":"work"}]`, `{"alias":"work"}{"alias":"work"}`, `{"alias":"work"},`, `{"alias":"work","x":1}`, `[]`} {
		a.wantError(http.MethodPut, "/api/v1/accounts/gmail/default", body, http.StatusBadRequest, "bad-request")
	}
	a.mustSend(http.MethodPut, "/api/v1/accounts/gmail/default", "{\"alias\":\"work\"}\n")
}

func TestCompletesAPastedRedirect(t *testing.T) {
	a := newAccountsFixture(t)
	_, back := a.startOAuth("google-drive", "files")
	pasted, _ := json.Marshal(map[string]string{"url": back})

	body := a.mustSend(http.MethodPost, "/api/v1/connections/complete", string(pasted))
	if !strings.Contains(body, `"provider":"google-drive"`) || !strings.Contains(body, `"alias":"files"`) {
		t.Errorf("complete = %s", body)
	}
	a.wantError(http.MethodPost, "/api/v1/connections/complete", string(pasted), http.StatusBadRequest, "unknown-state")
	a.wantError(http.MethodPost, "/api/v1/connections/complete", `{"url":"not a url"}`, http.StatusBadRequest, "bad-redirect")
}

func TestAnOAuthConnectNeedsAClientAndAnApp(t *testing.T) {
	a := newAccountsFixture(t)
	a.wantError(http.MethodPost, "/api/v1/connections", `{"app":"google","alias":"x"}`, http.StatusBadRequest, "not-an-app")
	a.wantError(http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":"x","method":"api_key","token":"`+testAPIToken+`"}`,
		http.StatusBadRequest, "method-not-supported")
	a.wantError(http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":""}`, http.StatusBadRequest, "invalid-account")
}

func TestConnectsATokenAppVerifiedAndNeverEchoed(t *testing.T) {
	a := newAccountsFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, a.srv.URL+"/api/v1/events", nil)
	stream, err := a.b.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	events := readEvents(t, stream)
	if ev, _ := nextEvent(t, events); ev.name != "ready" {
		t.Fatalf("first event = %+v", ev)
	}

	message := a.wantError(http.MethodPost, "/api/v1/connections",
		`{"app":"tokenapp","alias":"bad","method":"api_key","token":"`+wrongToken+`"}`, http.StatusConflict, "invalid-token")
	if strings.Contains(message, wrongToken) {
		t.Errorf("the refusal repeats the token: %s", message)
	}
	if a.hasAccount("tokenapp:bad") {
		t.Error("a token the provider refused was stored")
	}

	body := a.mustSend(http.MethodPost, "/api/v1/connections", `{"app":"tokenapp","alias":"me","method":"api_key","token":"`+testAPIToken+`"}`)
	var connected struct {
		Account service.ConnectResult `json:"account"`
	}
	if err := json.Unmarshal([]byte(body), &connected); err != nil || connected.Account.Identity != "octo" || connected.Account.Method != "api_key" {
		t.Errorf("token connect = %s", body)
	}
	if !a.hasAccount("tokenapp:me") {
		t.Fatal("the verified token's account was not stored")
	}

	f := a.fixture
	f.tick <- struct{}{}
	for {
		ev, open := nextEvent(t, events)
		if !open {
			t.Fatal("the stream ended")
		}
		for _, secret := range []string{testAPIToken, wrongToken} {
			if strings.Contains(ev.data, secret) {
				t.Errorf("an event holds a token: %+v", ev)
			}
		}
		if ev.name == "change" {
			break
		}
	}

	check := a.mustSend(http.MethodPost, "/api/v1/accounts/tokenapp:me/check", "")
	if !strings.Contains(check, `"live":true`) {
		t.Errorf("live check = %s", check)
	}
	svc := service.New(f.deps())
	calls, err := svc.CallLog(context.Background(), service.LogFilter{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range calls {
		detail, err := svc.ShowCall(context.Background(), c.CallID)
		if err != nil {
			t.Fatal(err)
		}
		logged, _ := json.Marshal(detail)
		if strings.Contains(string(logged), testAPIToken) || strings.Contains(string(logged), wrongToken) {
			t.Errorf("the call log holds a token: %s", logged)
		}
	}
}

func TestChecksSetsTheDefaultAndRemovesAnAccount(t *testing.T) {
	a := newAccountsFixture(t)
	var check service.AccountCheck
	if err := json.Unmarshal([]byte(a.mustSend(http.MethodPost, "/api/v1/accounts/gmail:work/check", "")), &check); err != nil ||
		check.Alias != "work" || check.Live == nil || !*check.Live {
		t.Errorf("check = %+v", check)
	}
	a.wantError(http.MethodPost, "/api/v1/accounts/gmail:nobody/check", "", http.StatusConflict, "not-connected")

	if body := a.mustSend(http.MethodPut, "/api/v1/accounts/gmail/default", `{"alias":"work"}`); !strings.Contains(body, `"default":"work"`) {
		t.Errorf("default = %s", body)
	}
	if rows := a.accounts(); len(rows) != 1 || !rows[0].Default {
		t.Errorf("accounts = %+v, want gmail:work the default", rows)
	}

	body := a.mustSend(http.MethodDelete, "/api/v1/accounts/gmail:work", "")
	var removed service.RemoveResult
	if err := json.Unmarshal([]byte(body), &removed); err != nil || !removed.Removed || removed.Revoke.Attempted {
		t.Errorf("remove = %s, want removed without revoking", body)
	}
	if len(a.google.Revoked()) != 0 || a.hasAccount("gmail:work") {
		t.Error("a plain remove revoked, or kept the account")
	}
}

func TestRemovingWithRevokeFollowsTheCLI(t *testing.T) {
	a := newAccountsFixture(t)
	st := a.store()
	drive, err := st.CreateAccount(context.Background(), vault.Account{Provider: "google-drive", Alias: "work", Identity: "me@example.com", Subject: "sub-1",
		Scopes: []string{}, Status: vault.AccountActive})
	if err == nil {
		err = st.PutCredential(context.Background(), drive.ID, vault.Credential{AccessToken: testAccessToken + "-drive", RefreshToken: testRefreshToken + "-drive",
			TokenType: "Bearer", ExpiresAt: a.clock.Now().Add(time.Hour)})
	}
	_ = st.Close()
	if err != nil {
		t.Fatal(err)
	}

	message := a.wantError(http.MethodDelete, "/api/v1/accounts/gmail:work?revoke=true", "", http.StatusBadRequest, "revoke-affects-other-apps")
	if !strings.Contains(message, "google-drive:work") {
		t.Errorf("the refusal does not name the sibling: %s", message)
	}
	a.wantError(http.MethodDelete, "/api/v1/accounts/gmail:work?and_siblings=true", "", http.StatusBadRequest, "usage")
	for _, query := range []string{"revoke=maybe", "revoke=1", "revoke=TRUE", "revoke", "revoke=true&revoke=true", "revoke=%zz", "revoke=true;and_siblings=true", "other=true",
		"revoke=true&and_siblings=yes"} {
		a.wantError(http.MethodDelete, "/api/v1/accounts/gmail:work?"+query, "", http.StatusBadRequest, "bad-request")
	}
	if len(a.google.Revoked()) != 0 || !a.hasAccount("gmail:work") {
		t.Fatal("a refused remove changed something")
	}

	body := a.mustSend(http.MethodDelete, "/api/v1/accounts/gmail:work?revoke=true&and_siblings=true", "")
	var removed service.RemoveResult
	if err := json.Unmarshal([]byte(body), &removed); err != nil || !removed.Revoked || !slices.Equal(removed.AlsoInvalidated, []string{"google-drive:work"}) {
		t.Errorf("remove = %s", body)
	}
	if revoked := a.google.Revoked(); !slices.Equal(revoked, []string{testRefreshToken}) {
		t.Errorf("revoked %d tokens, want the refresh token once", len(revoked))
	}
	for _, row := range a.accounts() {
		if row.Provider == "google-drive" && row.Status != "needs-reauth" {
			t.Errorf("the sibling is %s, want needs-reauth", row.Status)
		}
	}
}

func TestEveryAccountsRouteThatChangesSomethingNeedsTheOriginAndTheHeader(t *testing.T) {
	a := newAccountsFixture(t)
	routes := []struct{ method, path, body string }{
		{http.MethodPost, "/api/v1/clients", clientFileJSON("installed")},
		{http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":"x"}`},
		{http.MethodPost, "/api/v1/connections/complete", `{"url":"http://127.0.0.1:1/oauth/callback?state=s&code=c"}`},
		{http.MethodPost, "/api/v1/accounts/gmail:work/check", ""},
		{http.MethodPut, "/api/v1/accounts/gmail/default", `{"alias":"work"}`},
		{http.MethodDelete, "/api/v1/accounts/gmail:work", ""},
		{http.MethodPost, "/api/v1/init", `{"key_file":true}`},
	}
	for _, r := range routes {
		wantAPIError(t, a.b.doBody(r.method, r.path, r.body), http.StatusForbidden, "origin-not-allowed")
		wantAPIError(t, a.b.doBody(r.method, r.path, r.body, "Origin", "http://evil.example"), http.StatusForbidden, "origin-not-allowed")
		wantAPIError(t, a.b.doBody(r.method, r.path, r.body, "Origin", a.srv.URL, "X-Addition-Request", ""), http.StatusForbidden, "request-header-missing")
		anonymous := newBrowser(t, a.srv)
		wantAPIError(t, anonymous.doBody(r.method, r.path, r.body, "Origin", a.srv.URL), http.StatusUnauthorized, "unauthenticated")
	}
	if !a.hasAccount("gmail:work") || len(a.google.Revoked()) != 0 {
		t.Error("a refused request changed the vault")
	}
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/api/v1/connections"},
		{http.MethodGet, "/api/v1/accounts/gmail:work/check"},
		{http.MethodGet, "/api/v1/init"},
		{http.MethodPatch, "/api/v1/accounts/gmail:work"},
	} {
		wantAPIError(t, a.b.do(r.method, r.path, "Origin", a.srv.URL), http.StatusMethodNotAllowed, "method-not-allowed")
	}
	for _, path := range []string{"/api/v1/accounts/gmail:work/nope", "/api/v1/accounts/a/b/c", "/api/v1/accounts/"} {
		wantAPIError(t, a.b.get(path), http.StatusNotFound, "not-found")
	}
}

func TestTheWizardInitialisesAnEmptyDataDir(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "home")
	f := &fixture{t: t, home: home, clock: &clock{now: time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)}, tick: make(chan struct{})}
	f.env = vault.Env{LookupEnv: func(k string) (string, bool) {
		if k == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}, Now: f.clock.Now}

	inst, err := uiserver.Launch(context.Background(), f.config())
	if err != nil {
		t.Fatalf("addition ui cannot start before the vault exists: %v", err)
	}
	inst.Close()

	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	setup := readBody(t, b.get("/api/v1/setup"))
	if !strings.Contains(setup, `"initialized":false`) || !strings.Contains(setup, `"master_key_from_env":false`) {
		t.Fatalf("setup before init = %s", setup)
	}

	resp := b.doBody(http.MethodPost, "/api/v1/init", `{"key_file":true}`, "Origin", srv.URL)
	body := readBody(t, resp)
	var res vault.InitResult
	if err := json.Unmarshal([]byte(body), &res); resp.StatusCode != http.StatusOK || err != nil || !res.Created || res.KeySource != vault.KeySourceFile {
		t.Fatalf("init: status %d, body %s", resp.StatusCode, body)
	}
	assertNoSecret(t, "the init answer", body)
	key, err := os.ReadFile(filepath.Join(home, "master.key"))
	if err != nil || strings.Contains(body, strings.TrimSpace(string(key))) {
		t.Errorf("init did not keep the key in the key file, or answered with it (%v)", err)
	}
	if setup := readBody(t, b.get("/api/v1/setup")); !strings.Contains(setup, `"initialized":true`) {
		t.Errorf("setup after init = %s", setup)
	}
	if doctor := readBody(t, b.get("/api/v1/doctor")); !strings.Contains(doctor, "the vault is initialised") {
		t.Errorf("doctor after init = %s", doctor)
	}
	again := b.doBody(http.MethodPost, "/api/v1/init", `{"key_file":true}`, "Origin", srv.URL)
	if body := readBody(t, again); again.StatusCode != http.StatusOK || !strings.Contains(body, `"created":false`) {
		t.Errorf("a second init: status %d, body %s; want the vault verified, not replaced", again.StatusCode, body)
	}
}

func TestTheWizardRepairsAHalfInitialisedVaultAndExplainsAKeyItCannotUse(t *testing.T) {
	f := newFixture(t)
	noKey := f.config()
	noKey.Service.Env.LookupEnv = func(k string) (string, bool) {
		if k == "ADDITION_MASTER_KEY" {
			return "", false
		}
		return f.env.LookupEnv(k)
	}
	srv := f.serve(noKey, false)
	b := newBrowser(t, srv)
	b.login(f.code())
	body := readBody(t, b.get("/api/v1/setup"))
	if !strings.Contains(body, `"initialized":false`) || !strings.Contains(body, `"can_init":false`) ||
		!strings.Contains(body, "the master key is not available from its recorded source") {
		t.Errorf("setup with the key missing = %s, want it explained as doctor does, with no init offered", body)
	}

	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	home := filepath.Join(dir, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "addition.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	half := &fixture{t: t, home: home, clock: f.clock, tick: make(chan struct{})}
	half.env = vault.Env{LookupEnv: func(k string) (string, bool) {
		if k == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}, Now: f.clock.Now}
	srv = half.serve(half.config(), false)
	b = newBrowser(t, srv)
	b.login(half.code())
	body = readBody(t, b.get("/api/v1/setup"))
	if !strings.Contains(body, `"initialized":false`) || !strings.Contains(body, `"can_init":true`) || !strings.Contains(body, `"problem":{`) {
		t.Fatalf("setup with a database but no init records = %s", body)
	}
	resp := b.doBody(http.MethodPost, "/api/v1/init", `{"key_file":true}`, "Origin", srv.URL)
	if body := readBody(t, resp); resp.StatusCode != http.StatusOK || !strings.Contains(body, `"created":true`) {
		t.Fatalf("init over the half-made vault: %d %s", resp.StatusCode, body)
	}
	if body := readBody(t, b.get("/api/v1/setup")); !strings.Contains(body, `"initialized":true`) || !strings.Contains(body, `"problem":null`) {
		t.Errorf("setup after the repair = %s", body)
	}
}

func TestTheRedirectFollowsTheLoopbackNameTheBrowserUses(t *testing.T) {
	a := newAccountsFixture(t)
	port := a.srv.URL[strings.LastIndex(a.srv.URL, ":"):]
	for host, want := range map[string]string{
		"localhost" + port: "http://localhost" + port + "/callback",
		"127.0.0.1" + port: "http://127.0.0.1" + port + "/callback",
		"[::1]" + port:     "http://[::1]" + port + "/callback",
	} {
		resp := a.b.doBody(http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":"x"}`, "Host", host, "Origin", "http://"+host)
		body := readBody(t, resp)
		a.bodies = append(a.bodies, body)
		var started authorization
		if err := json.Unmarshal([]byte(body), &started); err != nil || resp.StatusCode != http.StatusOK || started.Authorization.RedirectURI != want {
			t.Errorf("Host %s: status %d, redirect_uri %q, want %q (%s)", host, resp.StatusCode, started.Authorization.RedirectURI, want, body)
			continue
		}
		back := a.google.Consent(t, started.Authorization.AuthorizeURL)
		if !strings.HasPrefix(back, want+"?") {
			t.Errorf("Host %s: the provider sent the browser to %q", host, back)
		}
		if status, body := a.complete(a.b, back); status != http.StatusOK {
			t.Errorf("Host %s: completing: %d %s", host, status, body)
		}
	}
}

func TestTheRedirectLeavesOutTheDefaultPort(t *testing.T) {
	a := newAccountsFixture(t)
	for i, host := range []string{"localhost:80", "localhost"} {
		alias := []string{"eighty", "bare"}[i]
		resp := a.b.doBody(http.MethodPost, "/api/v1/connections", `{"app":"gmail","alias":"`+alias+`"}`, "Host", host, "Origin", "http://"+host)
		body := readBody(t, resp)
		a.bodies = append(a.bodies, body)
		var started authorization
		if err := json.Unmarshal([]byte(body), &started); err != nil || started.Authorization.RedirectURI != "http://localhost/callback" {
			t.Fatalf("Host %s: redirect_uri %q, want http://localhost/callback (%s)", host, started.Authorization.RedirectURI, body)
		}
		back := a.google.Consent(t, started.Authorization.AuthorizeURL)
		if i == 0 {
			back = strings.Replace(back, "http://localhost/", "http://localhost:80/", 1)
		}
		if status, body := a.complete(a.b, back); status != http.StatusOK {
			t.Errorf("completing %s: %d %s", back, status, body)
		}
	}
}
