package vault_test

import (
	"context"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

// Two revocation attempts hold their locks side by side; settling one leaves the other's in force.
func TestRevocationLocksOfTwoAttemptsCoexist(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t)
	first := vault.RevokeLock{Attempt: "a1", Records: []string{"record-1"}}
	second := vault.RevokeLock{Attempt: "a2", Records: []string{"record-2"}, Root: "google", Subject: "1001"}
	err := s.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.SetRevokeLocks(ctx, []vault.RevokeLock{first, second}) })
	if err != nil {
		t.Fatal(err)
	}
	for record, want := range map[string]bool{"record-1": true, "record-2": true, "record-3": false} {
		if got, err := s.RevokeLocked(ctx, record); err != nil || got != want {
			t.Errorf("%s locked = %v, %v; want %v", record, got, err, want)
		}
	}
	err = s.WithImmediateTx(ctx, func(tx *vault.Tx) error { return tx.SetRevokeLocks(ctx, []vault.RevokeLock{second}) })
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := s.RevokeLocked(ctx, "record-1"); got {
		t.Error("the settled attempt's lock stayed")
	}
	if got, _ := s.RevokeLocked(ctx, "record-2"); !got {
		t.Error("settling one attempt released the other's")
	}
	if got, _ := s.RevokeLockedIdentity(ctx, "google", "1001"); !got {
		t.Error("the grant's identity is not locked")
	}
	if got, _ := s.RevokeLockedIdentity(ctx, "google", "2002"); got {
		t.Error("another identity is locked")
	}
}
