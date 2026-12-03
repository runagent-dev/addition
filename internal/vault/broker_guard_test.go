package vault_test

import (
	"context"
	"errors"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAThinClientVaultStoresNothingOfItsOwn(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	other, _ := newStore(t)
	if err := other.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		_, err := tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "theirs"})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	theirs, err := other.Ops(ctx)
	if err != nil || len(theirs) != 1 {
		t.Fatalf("the other device's ops = %d %v", len(theirs), err)
	}
	if err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.SetRemoteLogin(ctx, true) }); err != nil {
		t.Fatal(err)
	}
	inTx := func(write func(tx *vault.Tx) error) error { return s.WithImmediateTx(ctx, write) }
	for name, write := range map[string]func() error{
		"an account": func() error {
			return inTx(func(tx *vault.Tx) error {
				_, err := tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work"})
				return err
			})
		},
		"an OAuth client": func() error {
			return inTx(func(tx *vault.Tx) error {
				return tx.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "id", ClientSecret: "secret"})
			})
		},
		"a sync value":            func() error { return s.SetSyncValue(ctx, "config", "{}") },
		"a sync value in a write": func() error { return inTx(func(tx *vault.Tx) error { return tx.SetSyncValue(ctx, "head", "x") }) },
		"a guarded sync value": func() error {
			return s.Guarded(func(context.Context, *vault.Tx) error { return nil }).SetSyncValue(ctx, "head", "x")
		},
		"an op header": func() error { return s.PutSyncHeader(ctx, vault.SyncHeader{Device: "d", Seq: 1}) },
		"an outbox entry": func() error {
			return s.PutOutbox(ctx, vault.OutboxEntry{Group: "g", Device: "d", Seq: 1, Blob: []byte("b")})
		},
		"a seen blob": func() error { return s.MarkBlobSeen(ctx, "name") },
		"a logged call": func() error {
			_, err := s.AppendCall(ctx, vault.CallRecord{CallID: "0011223344556677", Event: vault.CallRefused, Method: "GET"})
			return err
		},
		"another device's op": func() error { return s.MergeOps(ctx, theirs, func(string) bool { return false }) },
	} {
		if err := write(); !errors.Is(err, vault.ErrRemoteLogin) {
			t.Errorf("storing %s: %v, want ErrRemoteLogin", name, err)
		}
	}
	if accounts, err := s.ListAccounts(ctx, ""); err != nil || len(accounts) != 0 {
		t.Errorf("accounts = %v %v", accounts, err)
	}
	if ops, err := s.Ops(ctx); err != nil || len(ops) != 0 {
		t.Errorf("ops = %d %v", len(ops), err)
	}

	if err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.SetRemoteLogin(ctx, false) }); err != nil {
		t.Fatal(err)
	}
	if err := s.SetSyncValue(ctx, "config", "{}"); err != nil {
		t.Errorf("a vault no longer marked: %v", err)
	}
}
