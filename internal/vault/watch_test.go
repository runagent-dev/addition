package vault_test

import (
	"context"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestAWatcherSeesCommitsFromOtherHandlesAndNotReads(t *testing.T) {
	ctx := context.Background()
	watched, f := newStore(t)
	w, err := watched.WatchChanges(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()

	other := mustOpen(t, f)
	if _, err := other.ListAccounts(ctx, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := watched.Snapshot(ctx); err != nil {
		t.Fatal(err)
	}
	if changed, err := w.Changed(ctx); err != nil || changed {
		t.Fatalf("after reads only: changed = %v, err = %v; want no change", changed, err)
	}

	if _, err := other.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Subject: "s-1"}); err != nil {
		t.Fatal(err)
	}
	if changed, err := w.Changed(ctx); err != nil || !changed {
		t.Fatalf("after another handle's commit: changed = %v, err = %v; want a change", changed, err)
	}
	if changed, _ := w.Changed(ctx); changed {
		t.Error("a change was reported twice")
	}

	if _, err := watched.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "home", Subject: "s-2"}); err != nil {
		t.Fatal(err)
	}
	if changed, _ := w.Changed(ctx); !changed {
		t.Error("a commit through the watched store's own pool was missed")
	}
}
