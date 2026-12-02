package testfakes

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// TokenAPI is a fake HTTPS API for a provider connected with a token the user created. Its identity endpoint
// /v1/me answers who the token belongs to, and a rejected token gets an error body repeating what was sent.
type TokenAPI struct {
	Server *httptest.Server
	Host   string

	mu    sync.Mutex
	valid map[string]bool
	seen  int
}

// NewTokenAPI starts a TLS fake that accepts the given tokens as Bearer credentials.
func NewTokenAPI(t testing.TB, valid ...string) *TokenAPI {
	t.Helper()
	a := &TokenAPI{valid: map[string]bool{}}
	for _, token := range valid {
		a.valid[token] = true
	}
	a.Server = httptest.NewTLSServer(http.HandlerFunc(a.serve))
	t.Cleanup(a.Server.Close)
	a.Host = strings.TrimPrefix(a.Server.URL, "https://")
	return a
}

func (a *TokenAPI) serve(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.seen++
	w.Header().Set("Content-Type", "application/json")
	sent := r.Header.Get("Authorization")
	if a.valid[strings.TrimPrefix(sent, "Bearer ")] && strings.HasPrefix(sent, "Bearer ") {
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 4242, "login": "octo"})
		return
	}
	w.WriteHeader(http.StatusUnauthorized)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": "Bad credentials", "received": sent})
}

// Requests counts the requests the API received.
func (a *TokenAPI) Requests() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.seen
}

// TokenProviderYAML is a provider connected with a "pk_" token, whose API and identity live on host.
func TokenProviderYAML(id, host string) string {
	return fmt.Sprintf(`id: %q
name: "Token App"
auth_type: "api_key"
api_key:
  create_url: "https://tokenapp.example/settings/tokens"
  instructions:
    - "Open the page."
    - "Create a token and copy it."
  token_prefix: "pk_"
  env_var: "TOKENAPP_TOKEN"
  identity:
    path: "/v1/me"
    field: "login"
    subject_field: "id"
api:
  base_url: "https://%s"
  allowed_hosts:
    - %q
  auth_header: "Authorization"
  auth_prefix: "Bearer"
  probe_path: "/v1/me"
`, id, host, host)
}
