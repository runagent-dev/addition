// Package proxy sends authenticated requests to a provider's API: it validates where a request
// may go, injects the stored access token, refreshes it under the vault lock, and retries
// throttling and one expired token. It never follows redirects.
package proxy

import (
	"errors"
	"fmt"
)

var (
	ErrNeedsReauth    = errors.New("the account needs to be reconnected")
	ErrNoRefreshToken = errors.New("the account has no refresh token")
	ErrNoCredential   = errors.New("the account has no stored credential")
	ErrNoOAuthClient  = errors.New("no OAuth client is stored for the provider")
	ErrAccountChanged = errors.New("the account was replaced after it was selected")
	// ErrTokenRejected is a pasted API token the provider refused. It is a kind of ErrNeedsReauth: the
	// token cannot be refreshed, only replaced.
	ErrTokenRejected = fmt.Errorf("the provider rejected the stored token: %w", ErrNeedsReauth)
	// ErrClientChanged is a refresh token issued by an OAuth client other than the stored one, which is never
	// refreshed with the stored one. It is a kind of ErrNeedsReauth.
	ErrClientChanged = fmt.Errorf("the credential was issued by an OAuth client that has since been replaced: %w", ErrNeedsReauth)
	// ErrRevocationInProgress is a refresh paused while `sync rotate` revokes the account's credential.
	ErrRevocationInProgress = errors.New("a revocation of this account is in progress")
	// ErrRefreshOwnedElsewhere is a rotating refresh token another device of the sync group keeps.
	ErrRefreshOwnedElsewhere = errors.New("the refresh token stays on another device")
)

// OwnedElsewhere names the device that keeps the refresh token; it is ErrRefreshOwnedElsewhere.
type OwnedElsewhere struct{ Home string }

func (e *OwnedElsewhere) Error() string { return ErrRefreshOwnedElsewhere.Error() }

func (e *OwnedElsewhere) Is(target error) bool { return target == ErrRefreshOwnedElsewhere }

// RequestError is a request addition refuses to send. Code is a stable machine-readable identifier
// and Message never repeats the caller's path, query, header values or URL userinfo.
type RequestError struct {
	Code    string
	Message string
}

func (e *RequestError) Error() string { return e.Message }

// NetworkError is a request that got no HTTP response. Its text never names the URL or any header.
type NetworkError struct{ err error }

func (e *NetworkError) Error() string { return "network error contacting the provider's API" }

func (e *NetworkError) Unwrap() error { return e.err }

// AuthFailure is an access token the API rejected that could not be renewed. Err says why.
type AuthFailure struct {
	Status int
	Err    error
}

func (e *AuthFailure) Error() string {
	return "the provider rejected the access token and it could not be renewed: " + e.Err.Error()
}

func (e *AuthFailure) Unwrap() error { return e.Err }

// Attempted wraps a failure that came after a request was sent. Status is the last status
// the API answered with, 0 if it never answered.
type Attempted struct {
	Status int
	// Attempts are the statuses of every attempt in order, 0 for one that got no response.
	Attempts []int
	Err      error
}

func (e *Attempted) Error() string { return e.Err.Error() }

func (e *Attempted) Unwrap() error { return e.Err }
