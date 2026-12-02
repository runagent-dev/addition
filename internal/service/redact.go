package service

import (
	"context"
	"errors"

	"github.com/runagent-dev/addition/internal/vault"
)

// Redactor returns a function that replaces, in any text, every credential the vault holds, in each form a
// URL or body may carry it, as the call log does. Only a vault that does not exist yet has nothing to redact;
// any other failure to read the credentials is an error, so callers never pass text through unchecked.
func (s *Service) Redactor(ctx context.Context) (func(string) string, error) {
	st, err := vault.Open(ctx, s.d.Env)
	if errors.Is(err, vault.ErrNotInitialized) {
		return func(text string) string { return text }, nil
	}
	if err != nil {
		return nil, vaultError(err)
	}
	defer st.Close()
	held, err := st.AllSecrets(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	forms := secretForms(held)
	return func(text string) string { return scrub(text, forms) }, nil
}

// ScrubSecrets replaces each of secrets in text, in every form a URL or body may carry it.
func ScrubSecrets(text string, secrets ...string) string {
	return scrub(text, secretForms(secrets))
}
