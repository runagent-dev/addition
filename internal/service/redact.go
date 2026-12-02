package service

import (
	"context"
)

// Redactor returns a function that replaces, in any text, every credential the vault holds, in each form a
// URL or body may carry it, as the call log does. Without a vault to unlock there is nothing to redact.
func (s *Service) Redactor(ctx context.Context) (func(string) string, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return func(text string) string { return text }, nil
	}
	defer st.Close()
	held, err := st.AllSecrets(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	forms := secretForms(held)
	return func(text string) string { return scrub(text, forms) }, nil
}
