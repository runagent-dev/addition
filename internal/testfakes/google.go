package testfakes

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
)

// Google is a fake Google OAuth server: consent, token (checking PKCE S256), userinfo and revoke endpoints.
// It issues AccessToken and RefreshToken to every valid exchange of a code it issued.
type Google struct {
	URL          string
	ClientID     string
	ClientSecret string
	AccessToken  string
	RefreshToken string
	Identity     string
	Subject      string

	mu         sync.Mutex
	codes      map[string]issuedCode
	issued     []string
	challenges []string
	verifiers  []string
	revoked    []string
	exchanges  int
}

type issuedCode struct {
	challenge   string
	redirectURI string
	scopes      []string
}

// NewGoogle starts a fake that accepts the given client and hands out the given tokens.
func NewGoogle(t testing.TB, clientID, clientSecret, accessToken, refreshToken string) *Google {
	t.Helper()
	g := &Google{ClientID: clientID, ClientSecret: clientSecret, AccessToken: accessToken, RefreshToken: refreshToken,
		Identity: "new@example.com", Subject: "sub-new", codes: map[string]issuedCode{}}
	mux := http.NewServeMux()
	mux.HandleFunc("/authorize", g.authorize)
	mux.HandleFunc("/token", g.token)
	mux.HandleFunc("/userinfo", g.userinfo)
	mux.HandleFunc("/revoke", g.revoke)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	g.URL = srv.URL
	return g
}

func (g *Google) authorize(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	q := r.URL.Query()
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || q.Get("client_id") != g.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" {
		http.Error(w, "bad authorize request", http.StatusBadRequest)
		return
	}
	code := fmt.Sprintf("4/fake-code-%d", len(g.issued)+1)
	g.codes[code] = issuedCode{challenge: q.Get("code_challenge"), redirectURI: q.Get("redirect_uri"), scopes: strings.Fields(q.Get("scope"))}
	g.issued = append(g.issued, code)
	g.challenges = append(g.challenges, q.Get("code_challenge"))
	back.RawQuery = url.Values{"state": {q.Get("state")}, "code": {code}, "scope": {q.Get("scope")}}.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (g *Google) token(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_ = r.ParseForm()
	form := r.PostForm
	g.verifiers = append(g.verifiers, form.Get("code_verifier"))
	issued, ok := g.codes[form.Get("code")]
	delete(g.codes, form.Get("code"))
	sum := sha256.Sum256([]byte(form.Get("code_verifier")))
	valid := ok && form.Get("grant_type") == "authorization_code" &&
		form.Get("client_id") == g.ClientID && form.Get("client_secret") == g.ClientSecret &&
		form.Get("redirect_uri") == issued.redirectURI &&
		base64.RawURLEncoding.EncodeToString(sum[:]) == issued.challenge
	w.Header().Set("Content-Type", "application/json")
	if !valid {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_grant"}`))
		return
	}
	g.exchanges++
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": g.AccessToken, "refresh_token": g.RefreshToken, "token_type": "Bearer",
		"expires_in": 3599, "scope": strings.Join(issued.scopes, " "),
	})
}

func (g *Google) userinfo(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !strings.HasPrefix(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), g.AccessToken) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"email": g.Identity, "email_verified": true, "sub": g.Subject})
}

func (g *Google) revoke(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	_ = r.ParseForm()
	g.revoked = append(g.revoked, r.PostForm.Get("token"))
}

// Consent plays the browser at the consent screen: it opens authorizeURL and returns where Google sent it back.
func (g *Google) Consent(t testing.TB, authorizeURL string) string {
	t.Helper()
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(authorizeURL)
	if err != nil {
		t.Fatalf("consent: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("consent: status %d", resp.StatusCode)
	}
	return resp.Header.Get("Location")
}

// Exchanges counts the codes redeemed with a valid PKCE verifier.
func (g *Google) Exchanges() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.exchanges
}

// Revoked lists the tokens sent to the revoke endpoint.
func (g *Google) Revoked() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.revoked...)
}

// Verifiers lists every PKCE verifier sent to the token endpoint.
func (g *Google) Verifiers() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.verifiers...)
}

// Challenges lists the PKCE challenges of every authorization the fake saw.
func (g *Google) Challenges() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.challenges...)
}

// Codes lists every authorization code issued.
func (g *Google) Codes() []string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.issued...)
}
