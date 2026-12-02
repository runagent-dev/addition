package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

const fakeAccessToken = "ya29.fake-access-token-0001"

// asError is the typed failure the CLI reports for err.
func asError(err error) *Error {
	typed, _ := errors.AsType[*Error](err)
	return typed
}

func TestCallFailureReportsAReplacedAccountAsAUsageError(t *testing.T) {
	err := callFailure(vault.Account{Provider: "gmail", Alias: "work"}, &catalog.Provider{ID: "gmail", IdentityRoot: "google"}, proxy.ErrAccountChanged)

	failure := asError(err)
	if failure.Code != "account-changed" || failure.Exit != ExitUsage {
		t.Errorf("failure = %+v, want account-changed with exit 2", failure)
	}
}

func TestVaultBusyIsAStableLocalError(t *testing.T) {
	failure := vaultError(fmt.Errorf("open vault database: %w", vault.ErrBusy))

	if failure.Code != "vault-busy" || failure.Exit != ExitInternal || strings.Contains(strings.ToLower(failure.Message), "sqlite") {
		t.Errorf("failure = %+v, want vault-busy with exit 1 and no driver text", failure)
	}
}

func TestInterruptionMessageNamesNoCommand(t *testing.T) {
	if msg := interrupted().Message; strings.Contains(msg, "call") {
		t.Errorf("message %q names the call command", msg)
	}
}

func TestSealCallErrorKeepsOnlyAdditionsOwnErrors(t *testing.T) {
	own := &Error{Code: "bad-output", Exit: ExitUsage, Message: "cannot write"}
	if got := sealCallError(context.Background(), own); got != own {
		t.Errorf("a typed error was replaced by %v", got)
	}

	got := asError(sealCallError(context.Background(), fmt.Errorf("parser said %s", fakeAccessToken)))

	if strings.Contains(got.Message, fakeAccessToken) || got.Code != "network" || got.Exit != ExitUpstreamServer {
		t.Errorf("failure = %+v, want the fixed network error without upstream text", got)
	}
}

func TestTheAccountChangedMessageSaysTheCredentialChanged(t *testing.T) {
	err := asError(callFailure(vault.Account{Provider: "gmail", Alias: "work"}, &catalog.Provider{ID: "gmail", IdentityRoot: "google"}, proxy.ErrAccountChanged))

	if strings.Contains(err.Message, "removed") || !strings.Contains(err.Message, "credential") {
		t.Errorf("message = %q", err.Message)
	}
}

func TestCorruptVaultIsInternal(t *testing.T) {
	failure := vaultError(fmt.Errorf("%w: schema_version is not a valid version", vault.ErrCorrupt))

	if failure.Exit != ExitInternal || failure.Code != "vault" {
		t.Errorf("got exit %d code %q, want exit %d code vault", failure.Exit, failure.Code, ExitInternal)
	}
}

func TestUnexpectedVaultFailureIsInternal(t *testing.T) {
	failure := vaultError(errors.New("disk I/O error"))

	if failure.Exit != ExitInternal || failure.Code != "vault" {
		t.Errorf("got exit %d code %q, want exit %d code vault", failure.Exit, failure.Code, ExitInternal)
	}
}

func TestKeyFileUnsupportedIsAUsageError(t *testing.T) {
	failure := vaultError(fmt.Errorf("%w: use the Windows Credential Manager", vault.ErrKeyFileUnsupported))

	if failure.Exit != ExitUsage || failure.Code != "key-file-unsupported" {
		t.Errorf("got exit %d code %q, want exit %d code key-file-unsupported", failure.Exit, failure.Code, ExitUsage)
	}
}
