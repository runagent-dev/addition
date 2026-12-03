package service

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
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

func TestPairingNeverTakesTheBrokerPastItsClientLimit(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		held   int
		lapsed bool
		want   error
	}{
		"the last place": {held: maxBrokerClients - 1},
		"full":           {held: maxBrokerClients, want: ErrBrokerDenied},
		"one lapsed":     {held: maxBrokerClients, lapsed: true},
	} {
		t.Run(name, func(t *testing.T) {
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
			s := New(Deps{Env: env})
			if err := s.PrepareBroker(ctx, "http://127.0.0.1:1"); err != nil {
				t.Fatal(err)
			}
			b, err := s.OpenBroker(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer b.Close()
			for i := range tc.held {
				held := clientRecord{ID: fmt.Sprintf("%032x", i)}
				if tc.lapsed && i == 0 {
					held.ExpiresAt = time.Unix(1, 0)
				}
				if err := writeRecord(ctx, b.store, vault.BrokerClient, held.ID, held); err != nil {
					t.Fatal(err)
				}
			}
			invite := brokerchan.Invite{Secret: brokerchan.NewSecret()}
			record := inviteRecord{ID: invite.ID(), MACKey: invite.MACKey(), Expires: time.Now().Add(time.Hour)}
			if err := writeRecord(ctx, b.store, vault.BrokerInvite, record.ID, record); err != nil {
				t.Fatal(err)
			}
			_, key, err := ed25519.GenerateKey(nil)
			if err != nil {
				t.Fatal(err)
			}

			_, _, err = b.Pair(ctx, brokerchan.NewPairRequest(b.Identity().Fingerprint(), invite.ID(), invite.MACKey(), key))

			if !errors.Is(err, tc.want) {
				t.Errorf("pair = %v, want %v", err, tc.want)
			}
			if keys, err := b.store.BrokerKeys(ctx, vault.BrokerClient); err != nil || len(keys) > maxBrokerClients {
				t.Errorf("%d clients %v", len(keys), err)
			}
		})
	}
}
