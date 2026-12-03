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
