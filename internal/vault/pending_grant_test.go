package vault_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAPendingAuthorizationKeepsItsGrantSealed(t *testing.T) {
	s, f := newStore(t)
	ctx := context.Background()
	put := func(state, grant string, minutes int) {
		t.Helper()
		p := vault.PendingAuth{State: state, Provider: "gmail", Alias: "ci--mail", RedirectURI: "http://127.0.0.1:1/callback",
			ExpiresAt: testNow.Add(time.Duration(minutes) * time.Minute), Grant: grant}
		if grant != "" {
			p.Binding = "binding-of-" + state
		}
		if err := s.PutPendingAuth(ctx, p); err != nil {
			t.Fatal(err)
		}
	}
	put("local", "", 5)
	put("a", "one", 5)
	put("b", "one", 6)
	put("c", "one", 7)
	put("d", "two", 5)

	got, err := s.GetPendingAuth(ctx, "b")
	if err != nil || got.Grant != "one" || got.Binding != "binding-of-b" {
		t.Fatalf("pending = %+v %v", got, err)
	}
	var stored string
	if err := rawDB(t, f.home).QueryRow(`SELECT broker_binding FROM pending_auth WHERE state = 'b'`).Scan(&stored); err != nil || stored == got.Binding {
		t.Errorf("stored binding = %q %v", stored, err)
	}
	if _, err := rawDB(t, f.home).Exec(`UPDATE pending_auth SET broker_binding = (SELECT broker_binding FROM pending_auth WHERE state = 'd') WHERE state = 'a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPendingAuth(ctx, "a"); err == nil {
		t.Error("a binding moved from another authorization opened")
	}

	if err := s.TrimPendingAuth(ctx, "one", 1); err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]bool{"local": true, "b": false, "c": true, "d": true} {
		if _, err := s.GetPendingAuth(ctx, state); errors.Is(err, vault.ErrNotFound) == want {
			t.Errorf("%s: %v, want kept=%v", state, err, want)
		}
	}
	if err := errors.Join(s.DeletePendingAuthOf(ctx, ""), s.TrimPendingAuth(ctx, "", 0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetPendingAuth(ctx, "local"); err != nil {
		t.Errorf("no grant reached a local authorization: %v", err)
	}
	if err := s.DeletePendingAuthOf(ctx, "one"); err != nil {
		t.Fatal(err)
	}
	for state, want := range map[string]bool{"local": true, "c": false, "d": true} {
		if _, err := s.GetPendingAuth(ctx, state); errors.Is(err, vault.ErrNotFound) == want {
			t.Errorf("%s after removal: %v, want kept=%v", state, err, want)
		}
	}
}
