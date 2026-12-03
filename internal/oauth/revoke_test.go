package oauth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/runagent-dev/addition/internal/catalog"
)

// Slack answers HTTP 200 whatever happened; only its adapter can tell a revocation that took effect.
func TestSlackRevokeIsConfirmedOnlyByItsBody(t *testing.T) {
	for body, want := range map[string]bool{
		`{"ok":true,"revoked":true}`:          true,
		`{"ok":true,"revoked":false}`:         false,
		`{"ok":false,"error":"invalid_auth"}`: false,
		``:                                    false,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(body)) }))
		p := &catalog.Provider{ID: "slack", OAuth2: &catalog.OAuth2{RevokeURL: srv.URL}}
		err := Revoke(context.Background(), srv.Client(), p, "xoxp-token")
		srv.Close()
		if (err == nil) != want {
			t.Errorf("slack answering %q: err = %v, want confirmed %v", body, err, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	if err := Revoke(context.Background(), srv.Client(), &catalog.Provider{ID: "google", OAuth2: &catalog.OAuth2{RevokeURL: srv.URL}}, "t"); err != nil {
		t.Errorf("a standard provider's empty 200 is a revocation: %v", err)
	}
}

// Only a confirmed revocation, or a refusal that says the token is already gone, means the token no longer works.
func TestRevocationOutcomesAreClassified(t *testing.T) {
	for _, tc := range []struct {
		provider, body string
		status         int
		gone           bool
	}{
		{"google", `{}`, 200, true},
		{"google", `{"error":"invalid_token"}`, 400, true},
		{"google", `{"error":"invalid_client"}`, 400, false},
		{"google", `{"error":"invalid_request"}`, 400, false},
		{"google", `{"error":"rate_limited"}`, 429, false},
		{"google", ``, 500, false},
		{"google", `{"error":"invalid_token"}`, 401, false},
		{"slack", `{"ok":false,"error":"token_revoked"}`, 200, true},
		{"slack", `{"ok":false,"error":"ratelimited"}`, 200, false},
		{"slack", `{"ok":false,"error":"invalid_auth"}`, 200, false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		}))
		err := Revoke(context.Background(), srv.Client(), &catalog.Provider{ID: tc.provider, OAuth2: &catalog.OAuth2{RevokeURL: srv.URL}}, "tok")
		srv.Close()
		if Revoked(err) != tc.gone {
			t.Errorf("%s %d %s: err = %v, gone %v, want %v", tc.provider, tc.status, tc.body, err, Revoked(err), tc.gone)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	url := srv.URL
	srv.Close()
	if err := Revoke(context.Background(), http.DefaultClient, &catalog.Provider{ID: "google", OAuth2: &catalog.OAuth2{RevokeURL: url}}, "tok"); Revoked(err) {
		t.Errorf("a network failure counts as revoked: %v", err)
	}
}
