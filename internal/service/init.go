package service

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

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

type vaultErrorCode struct {
	err  error
	code string
}

var vaultErrorCodes = []vaultErrorCode{
	{vault.ErrKeychainUnavailable, "keychain-unavailable"},
	{vault.ErrNoMasterKey, "no-master-key"},
	{vault.ErrWrongMasterKey, "wrong-master-key"},
	{crypto.ErrInvalidKey, "invalid-master-key"},
	{vault.ErrInsecureKeyFile, "insecure-key-file"},
	{vault.ErrInsecureHome, "insecure-home"},
	{vault.ErrKeyFileUnsupported, "key-file-unsupported"},
	{vault.ErrSchemaTooNew, "schema-too-new"},
	{vault.ErrNotInitialized, "not-initialized"},
	{vault.ErrNeedsUpgrade, "vault-needs-upgrade"},
	{vault.ErrRelativePath, "relative-path"},
	{vault.ErrInvalidAccount, "invalid-account"},
	{vault.ErrRemoteLogin, "remote-logged-in"},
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

// SetupStatus is what the first-run wizard needs to know: whether the vault opens, and if not, what doctor
// says about it and whether `addition init` would make or finish it.
type SetupStatus struct {
	Initialized bool          `json:"initialized"`
	CanInit     bool          `json:"can_init"`
	Problem     *SetupProblem `json:"problem"`
	// KeyFileSupported is false where init cannot keep the key in a file (Windows).
	KeyFileSupported bool `json:"key_file_supported"`
	// MasterKeyFromEnv says ADDITION_MASTER_KEY is set, so init keeps no key of its own.
	MasterKeyFromEnv bool `json:"master_key_from_env"`
}

// SetupProblem is why an existing vault does not open, and the fix, in doctor's words.
type SetupProblem struct {
	Summary string `json:"summary"`
	Fix     string `json:"fix,omitempty"`
}

// Setup reports whether the vault opens with its init records and recorded key source, as every command needs.
func (s *Service) Setup(ctx context.Context) (SetupStatus, error) {
	goos := s.d.Env.GOOS
	if goos == "" {
		goos = runtime.GOOS
	}
	_, fromEnv := s.lookupEnv("ADDITION_MASTER_KEY")
	status := SetupStatus{KeyFileSupported: goos != "windows", MasterKeyFromEnv: fromEnv}
	home, err := vault.ResolveHome(s.d.Env)
	if err != nil {
		return SetupStatus{}, vaultError(err)
	}
	if _, err := os.Stat(filepath.Join(home, databaseFile)); errors.Is(err, fs.ErrNotExist) {
		status.CanInit = true
		return status, nil
	}
	open := vault.Open
	if s.d.ReadOnly {
		open = vault.OpenReadOnly
	}
	st, err := open(ctx, s.d.Env)
	switch {
	case err == nil:
		_ = st.Close()
		status.Initialized = true
		return status, nil
	case errors.Is(err, vault.ErrNeedsUpgrade):
		status.Initialized = true
		return status, nil
	case errors.Is(err, vault.ErrNotInitialized):
		status.CanInit = true
		status.Problem = &SetupProblem{Summary: "the vault database exists, but init never finished in it", Fix: fixInitVault}
		return status, nil
	}
	checks, known := openFailureChecks(home, err)
	if !known {
		return SetupStatus{}, vaultError(err)
	}
	for _, c := range checks {
		if c.Status == checkFail {
			status.Problem = &SetupProblem{Summary: c.Summary, Fix: c.Fix}
			break
		}
	}
	return status, nil
}

func (s *Service) lookupEnv(key string) (string, bool) {
	if s.d.Env.LookupEnv == nil {
		return os.LookupEnv(key)
	}
	return s.d.Env.LookupEnv(key)
}
