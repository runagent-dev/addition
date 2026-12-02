package vault_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAFreshLogVerifiesAndAMissingHeadDoesNot(t *testing.T) {
	s, f := newStore(t)
	if n, err := s.VerifyCallLog(context.Background()); err != nil || n != 0 {
		t.Fatalf("a fresh vault: verify = %d, %v; want an empty valid log", n, err)
	}
	cases := map[string]string{
		"head of an empty log removed":   `DELETE FROM meta WHERE key = 'call_log_head'`,
		"every row and the head removed": `DELETE FROM call_log; DELETE FROM meta WHERE key = 'call_log_head'`,
	}
	for name, statements := range cases {
		t.Run(name, func(t *testing.T) {
			s, f = newStore(t)
			if strings.Contains(name, "every row") {
				appendCall(t, s, "c", vault.CallStarted, `{}`)
			}
			if _, err := rawDB(t, f.home).Exec(statements); err != nil {
				t.Fatal(err)
			}
			_, err := s.VerifyCallLog(context.Background())
			if !errors.Is(err, vault.ErrCallLogTampered) || !strings.Contains(err.Error(), "head") {
				t.Errorf("verify = %v, want a tamper error naming the head", err)
			}
		})
	}
}

func TestAListReadsOneSnapshot(t *testing.T) {
	s, f := newStore(t)
	f.now = oldNow
	appendCall(t, s, "old", vault.CallFinished, `{"path":"/old"}`)
	f.now = testNow
	purger := mustOpen(t, f)
	ctx := context.Background()
	err := s.ReadCallLog(ctx, func(v vault.CallLogView) error {
		var ids []int64
		if err := v.CallEvents(ctx, vault.CallQuery{}, func(r vault.CallRecord) bool { ids = append(ids, r.ID); return true }); err != nil {
			return err
		}
		if _, err := purger.PurgeCalls(ctx, cutoff); err != nil {
			return err
		}
		if _, err := v.CallDetails(ctx, ids[0]); err != nil {
			t.Errorf("a row purged after the snapshot began no longer opens in it: %v", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAccountFilterResolvesInTheSameQuery(t *testing.T) {
	s, _ := newStore(t)
	ctx := context.Background()
	acct, err := s.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "home", Subject: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.AppendCall(ctx, vault.CallRecord{CallID: "c", Event: vault.CallStarted, Provider: "gmail", AccountID: acct.ID}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{"gmail:home", "home"} {
		got, _ := callEvents(t, s, vault.CallQuery{Account: ref})
		if len(got) != 1 {
			t.Errorf("Account %q matched %d rows, want 1", ref, len(got))
		}
	}
	if got, _ := callEvents(t, s, vault.CallQuery{Account: "gmail:work"}); len(got) != 0 {
		t.Errorf("another account matched %d rows", len(got))
	}
}
