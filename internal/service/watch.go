package service

import (
	"context"

	"github.com/runagent-dev/addition/internal/vault"
)

// WatchVault calls onPoll once at once and then every PollInterval, saying whether any process committed to the
// vault since the previous poll. A vault that cannot be opened yet is retried; its first opening counts as a change.
// It returns nil when ctx ends, or onPoll's error.
func (s *Service) WatchVault(ctx context.Context, onPoll func(changed bool) error) error {
	w := vaultWatch{openStore: vault.Open}
	if s.d.ReadOnly {
		w.openStore = vault.OpenReadOnly
	}
	defer w.close()
	for {
		changed := w.poll(ctx, s.d.Env)
		if ctx.Err() != nil {
			return nil
		}
		if err := onPoll(changed); err != nil {
			return err
		}
		if err := s.sleep(ctx, s.d.PollInterval); err != nil || ctx.Err() != nil {
			return nil
		}
	}
}

// vaultWatch keeps a store and its watcher open between polls, reopening them after a failure.
type vaultWatch struct {
	openStore func(context.Context, vault.Env) (*vault.Store, error)
	store     *vault.Store
	watcher   *vault.ChangeWatcher
	// unavailable is set while the vault could not be watched, so its return counts as a change.
	unavailable bool
}

func (w *vaultWatch) poll(ctx context.Context, env vault.Env) bool {
	if w.watcher == nil {
		return w.open(ctx, env)
	}
	changed, err := w.watcher.Changed(ctx)
	if err != nil {
		w.close()
		w.unavailable = true
		return false
	}
	return changed
}

func (w *vaultWatch) open(ctx context.Context, env vault.Env) bool {
	store, err := w.openStore(ctx, env)
	if err != nil {
		w.unavailable = true
		return false
	}
	watcher, err := store.WatchChanges(ctx)
	if err != nil {
		_ = store.Close()
		w.unavailable = true
		return false
	}
	w.store, w.watcher = store, watcher
	appeared := w.unavailable
	w.unavailable = false
	return appeared
}

func (w *vaultWatch) close() {
	if w.watcher != nil {
		_ = w.watcher.Close()
		w.watcher = nil
	}
	if w.store != nil {
		_ = w.store.Close()
		w.store = nil
	}
}
