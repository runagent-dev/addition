package service

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestALogoutInFlightNeverEndsAReplacementGrant(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	env := vault.OSEnv()
	home := filepath.Join(t.TempDir(), "addition")
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	replacement := clientRecord{ID: "client", Serial: "second"}
	if err := writeRecord(ctx, st, vault.BrokerClient, replacement.ID, replacement); err != nil {
		t.Fatal(err)
	}
	b := &Broker{s: New(Deps{Env: env}), store: st}

	err = b.end(ctx, clientRecord{ID: "client", Serial: "first"})

	if !errors.Is(err, ErrBrokerDenied) {
		t.Errorf("end = %v", err)
	}
	if _, found, err := readRecord[clientRecord](ctx, st, vault.BrokerClient, replacement.ID); err != nil || !found {
		t.Errorf("the replacement is gone: %v", err)
	}
}
