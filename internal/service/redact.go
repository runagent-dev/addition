package service

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/runagent-dev/addition/internal/vault"
)

// Redactor returns a function that replaces, in any text, every credential the vault holds, however the text
// spells it, as the call log does. Only a vault that does not exist yet has nothing to redact; any other failure
// to read the credentials is an error, so callers never pass text through unchecked. The secrets are read again
// only after a write to a table that holds one, by any process.
func (s *Service) Redactor(ctx context.Context) (func(string) string, error) {
	m, err := s.matcherNow(ctx)
	if err != nil {
		return nil, err
	}
	return m.redact, nil
}

// SecretTailTrimmer returns a function for a text cut short: it drops from the end what the cut left of a
// secret, in any spelling, and an escape it split.
func (s *Service) SecretTailTrimmer(ctx context.Context) (func(string) string, error) {
	m, err := s.matcherNow(ctx)
	if err != nil {
		return nil, err
	}
	return func(text string) string { return m.trim(text, true) }, nil
}

// NameRedactor is Redactor for header names, whose case may have changed since they were given.
func (s *Service) NameRedactor(ctx context.Context) (func(string) string, error) {
	m, err := s.matcherNow(ctx)
	if err != nil {
		return nil, err
	}
	return m.redactName, nil
}

func (s *Service) matcherNow(ctx context.Context) (*secretMatcher, error) {
	open := vault.Open
	if s.d.ReadOnly {
		open = vault.OpenReadOnly
	}
	return s.redactor.matcher(ctx, s.d.Env, open, s.hooks)
}

// redactorCache holds the secrets' matcher, with the store they came from and the secrets version they match.
type redactorCache struct {
	mu    sync.Mutex
	store *vault.Store
	// file is the database the store reads, so a vault replaced on disk is noticed too.
	file    os.FileInfo
	version int64
	cached  *secretMatcher
}

func (c *redactorCache) matcher(ctx context.Context, env vault.Env, open func(context.Context, vault.Env) (*vault.Store, error), hooks testHooks) (*secretMatcher, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.store != nil && !c.sameFile(env) {
		c.close()
	}
	if c.store == nil {
		st, err := open(ctx, env)
		if errors.Is(err, vault.ErrNotInitialized) {
			return nil, nil
		}
		if err != nil {
			return nil, vaultError(err)
		}
		c.store, c.file, c.version = st, databaseInfo(env), -1
	}
	version, err := c.store.SecretsVersion(ctx)
	if err != nil {
		c.close()
		return nil, vaultError(err)
	}
	if version == c.version {
		return c.cached, nil
	}
	hooks.count(hooks.secretsLoaded)
	held, err := c.store.AllSecrets(ctx)
	if err != nil {
		c.close()
		return nil, vaultError(err)
	}
	// Reading the version first means a write in between is seen as a change next time.
	c.cached, c.version = newSecretMatcher(held), version
	return c.cached, nil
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
	if c.store != nil {
		_ = c.store.Close()
	}
	c.store, c.file, c.cached = nil, nil, nil
}

func (c *redactorCache) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.close()
}

// ScrubSecrets replaces each of secrets in text, however the text spells it.
func ScrubSecrets(text string, secrets ...string) string {
	return newSecretMatcher(secrets).redact(text)
}
