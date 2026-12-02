package service

import (
	"context"
	"errors"

	"github.com/runagent-dev/addition/internal/crypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// Init creates the vault and its master key, or verifies an existing one.
func (s *Service) Init(ctx context.Context, opts vault.InitOptions) (vault.InitResult, error) {
	res, err := vault.Init(ctx, s.d.Env, opts)
	if err != nil {
		return vault.InitResult{}, vaultError(err)
	}
	return res, nil
}

var vaultErrorCodes = []struct {
	err  error
	code string
}{
	{vault.ErrKeychainUnavailable, "keychain-unavailable"},
	{vault.ErrNoMasterKey, "no-master-key"},
	{vault.ErrWrongMasterKey, "wrong-master-key"},
	{crypto.ErrInvalidKey, "invalid-master-key"},
	{vault.ErrInsecureKeyFile, "insecure-key-file"},
	{vault.ErrInsecureHome, "insecure-home"},
	{vault.ErrKeyFileUnsupported, "key-file-unsupported"},
	{vault.ErrSchemaTooNew, "schema-too-new"},
	{vault.ErrNotInitialized, "not-initialized"},
	{vault.ErrRelativePath, "relative-path"},
	{vault.ErrInvalidAccount, "invalid-account"},
}

// vaultError maps known setup problems to exit 2; anything else is a failure of addition itself.
func vaultError(err error) *Error {
	if errors.Is(err, context.Canceled) {
		return interrupted()
	}
	if errors.Is(err, vault.ErrBusy) {
		return &Error{Code: "vault-busy", Message: vault.ErrBusy.Error(), Exit: ExitInternal}
	}
	for _, c := range vaultErrorCodes {
		if errors.Is(err, c.err) {
			return &Error{Code: c.code, Message: err.Error(), Exit: ExitUsage}
		}
	}
	return &Error{Code: "vault", Message: err.Error(), Exit: ExitInternal}
}

// PrepareDataDir creates the data dir if needed and checks it as the vault does, returning its path.
func (s *Service) PrepareDataDir() (string, error) {
	home, err := vault.PrepareHome(s.d.Env)
	if err != nil {
		return "", vaultError(err)
	}
	return home, nil
}
