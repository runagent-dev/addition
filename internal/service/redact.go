package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/runagent-dev/addition/internal/vault"
)

// Redactor returns a function that replaces, in any text, every credential the vault holds, in each form a
// URL, body or JSON string may carry it, as the call log does. Only a vault that does not exist yet has nothing
// to redact; any other failure to read the credentials is an error, so callers never pass text through unchecked.
// The secrets are read again only after a commit to the vault, by any process.
func (s *Service) Redactor(ctx context.Context) (func(string) string, error) {
	forms, err := s.redactor.forms(ctx, s.d.Env, s.hooks)
	if err != nil {
		return nil, err
	}
	return func(text string) string { return scrub(text, forms) }, nil
}

// redactorCache holds the secret forms with a connection that sees, through PRAGMA data_version, any later commit.
type redactorCache struct {
	mu      sync.Mutex
	store   *vault.Store
	watcher *vault.ChangeWatcher
	// file is the database the watcher reads, so a vault replaced on disk is noticed too.
	file   os.FileInfo
	cached []string
}

func (c *redactorCache) forms(ctx context.Context, env vault.Env, hooks testHooks) ([]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.watcher != nil {
		changed, err := c.watcher.Changed(ctx)
		switch {
		case err != nil || !c.sameFile(env):
			c.close()
		case !changed:
			return c.cached, nil
		}
	}
	if c.watcher == nil {
		if err := c.open(ctx, env); errors.Is(err, vault.ErrNotInitialized) {
			return nil, nil
		} else if err != nil {
			return nil, vaultError(err)
		}
	}
	hooks.count(hooks.secretsLoaded)
	held, err := c.store.AllSecrets(ctx)
	if err != nil {
		c.close()
		return nil, vaultError(err)
	}
	c.cached = secretForms(held)
	return c.cached, nil
}

// open starts watching before the secrets are read, so a commit in between is seen as a change.
func (c *redactorCache) open(ctx context.Context, env vault.Env) error {
	st, err := vault.Open(ctx, env)
	if err != nil {
		return err
	}
	watcher, err := st.WatchChanges(ctx)
	if err != nil {
		_ = st.Close()
		return err
	}
	c.store, c.watcher, c.file = st, watcher, databaseInfo(env)
	return nil
}

func (c *redactorCache) sameFile(env vault.Env) bool {
	now := databaseInfo(env)
	return c.file != nil && now != nil && os.SameFile(c.file, now)
}

func databaseInfo(env vault.Env) os.FileInfo {
	home, err := vault.ResolveHome(env)
	if err != nil {
		return nil
	}
	info, err := os.Stat(filepath.Join(home, databaseFile))
	if err != nil {
		return nil
	}
	return info
}

func (c *redactorCache) close() {
	if c.watcher != nil {
		_ = c.watcher.Close()
	}
	if c.store != nil {
		_ = c.store.Close()
	}
	c.store, c.watcher, c.file, c.cached = nil, nil, nil, nil
}

func (c *redactorCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.close()
}

// ScrubSecrets replaces each of secrets in text, in every form a URL or body may carry it.
func ScrubSecrets(text string, secrets ...string) string {
	return scrub(text, secretForms(secrets))
}
