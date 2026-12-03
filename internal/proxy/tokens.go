package proxy

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/vault"
)

// AccessTokenSkew is how long before its expiry an access token is refreshed.
const AccessTokenSkew = 60 * time.Second

// refreshTimeout bounds a token exchange that cancellation no longer interrupts.
const refreshTimeout = 30 * time.Second

// TokenManager hands out a usable access token for one account and refreshes it under the
// vault's writer lock, so concurrent addition processes refresh each rotation once.
type TokenManager struct {
	Store    *vault.Store
	Client   *http.Client
	Provider *catalog.Provider
	Account  vault.Account
	// Connection, when set, is the only connection of the account whose token is handed out.
	Connection string
	Now        func() time.Time
	// BeforeWriterLock, if set, runs once the credential has been read and the writer lock is about to be requested.
	BeforeWriterLock func()
	// BeforeExchange, if set, runs once the writer lock is held and the token endpoint is about to be called.
	BeforeExchange func()
	// Permit, if set, is asked under the writer lock before a token exchange; its error refuses it.
	Permit func(ctx context.Context, tx *vault.Tx) error
	// AfterAccountRead, if set, runs once Access has chosen the account row and credential it will hand out.
	AfterAccountRead func()

	mu         sync.Mutex
	handedOut  *seen
	method     string
	obtained   []string
	connection string
}

// Obtained lists every access and refresh token this manager has read or received, oldest first.
func (m *TokenManager) Obtained() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.obtained)
}

// AuthMethod is how the credential last handed out was obtained: catalog.MethodOAuth2 or MethodAPIKey.
func (m *TokenManager) AuthMethod() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.method
}

// ReadConnection is the connection whose credential Access last read, "" when it has read none.
func (m *TokenManager) ReadConnection() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.connection
}

// Access returns the account's access token, refreshing it first if it expires within AccessTokenSkew.
func (m *TokenManager) Access(ctx context.Context) (string, error) {
	return m.access(ctx, false)
}

// access is Access; retried says the credential already changed under it once, so it does not try again.
func (m *TokenManager) access(ctx context.Context, retried bool) (string, error) {
	// One read gives the account row and the credential of the connection it names, so the token handed out
	// is always the one of the provider and record this call chose.
	acct, cred, found, err := m.Store.RecordWithCredential(ctx, m.Account.Provider, m.Account.Alias, m.Account.RecordID)
	if errors.Is(err, vault.ErrNotFound) {
		return "", ErrNoCredential
	}
	if errors.Is(err, vault.ErrAccountReplaced) {
		return "", ErrAccountChanged
	}
	if err != nil {
		return "", err
	}
	if m.AfterAccountRead != nil {
		m.AfterAccountRead()
	}
	if !m.sameAccount(acct) {
		return "", ErrAccountChanged
	}
	m.mu.Lock()
	m.connection = acct.ConnectionID
	m.mu.Unlock()
	if acct.Status != vault.AccountActive {
		return "", m.reauthError(ctx, m.Store, acct.ID)
	}
	if !found {
		return "", ErrNoCredential
	}
	m.remember(cred)
	replaced, err := m.issuerReplaced(ctx, m.Store, cred)
	if err != nil {
		return "", err
	}
	if replaced {
		switch verdict, err := m.refuseReplacedClient(ctx, cred); {
		case err != nil:
			return "", err
		case verdict == credentialChanged && !retried:
			return m.access(ctx, true)
		case verdict != issuerCurrent:
			return "", ErrClientChanged
		}
	}
	if cred.Kind == vault.KindAPIKey || !m.expiring(cred) {
		return cred.AccessToken, nil
	}
	return m.refresh(ctx, seen{revision: cred.Revision, haveRevision: true})
}

// issuerReplaced reports whether cred's refresh token was issued by a client other than the stored one, which
// makes even its unexpired access token unusable here. With no stored client the issuer cannot be confirmed,
// so it counts as replaced; a client that cannot be read is an error. Only a credential with no refresh token
// is exempt, whatever the provider says about refreshing.
func (m *TokenManager) issuerReplaced(ctx context.Context, store credentialReader, cred vault.Credential) (bool, error) {
	if cred.Kind == vault.KindAPIKey || cred.RefreshToken == "" || cred.IssuerClientID == "" {
		return false, nil
	}
	client, err := store.GetOAuthClient(ctx, m.Provider.IdentityRoot)
	if errors.Is(err, vault.ErrNotFound) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	return issuedByAnother(cred, client), nil
}

type issuerVerdict int

const (
	issuerMarked      issuerVerdict = iota // the account was marked needs-reauth
	issuerCurrent                          // the issuing client is the stored one again
	credentialChanged                      // the credential or account changed since it was judged
)

// refuseReplacedClient marks the account as needing a reconnect, after checking again under the writer lock
// that the credential judged is still the account's and its issuing client is still not the stored one.
func (m *TokenManager) refuseReplacedClient(ctx context.Context, judged vault.Credential) (issuerVerdict, error) {
	if m.BeforeWriterLock != nil {
		m.BeforeWriterLock()
	}
	verdict := issuerMarked
	err := m.Store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		acct, err := tx.AccountOfRecord(ctx, m.Account.Provider, m.Account.Alias, m.Account.RecordID)
		if err != nil || acct.ID != m.Account.ID || acct.Status != vault.AccountActive {
			verdict = credentialChanged
			return nil
		}
		cred, err := tx.GetCredential(ctx, acct.ID)
		if err != nil || cred.Revision != judged.Revision {
			verdict = credentialChanged
			return nil
		}
		replaced, err := m.issuerReplaced(ctx, tx, cred)
		if err != nil {
			return err
		}
		if !replaced {
			verdict = issuerCurrent
			return nil
		}
		return recordRefreshFailure(ctx, tx, acct, true)
	})
	return verdict, err
}

// sameAccount reports whether acct is still the record and provider, and any pinned connection, this manager
// was made for.
func (m *TokenManager) sameAccount(acct vault.Account) bool {
	return acct.ID == m.Account.ID && acct.Provider == m.Provider.ID &&
		(m.Account.RecordID == "" || acct.RecordID == m.Account.RecordID) &&
		(m.Connection == "" || acct.ConnectionID == m.Connection)
}

// Renew replaces an access token the API rejected. If another process committed a refresh since
// this one read the credential, that token is returned without a second refresh.
func (m *TokenManager) Renew(ctx context.Context, rejected string) (string, error) {
	return m.refresh(ctx, m.lastSeen(rejected))
}

// seen is what a caller knew of the credential before asking for a refresh: its revision, or,
// for a caller that never read it, only the text of the token the API rejected.
type seen struct {
	revision     int64
	haveRevision bool
	rejected     string
}

func (s seen) isStale(c vault.Credential) bool {
	if s.haveRevision {
		return c.Revision == s.revision
	}
	return c.AccessToken == s.rejected
}

func (m *TokenManager) remember(c vault.Credential) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.handedOut = &seen{revision: c.Revision, haveRevision: true}
	m.method = c.Kind
	for _, token := range []string{c.AccessToken, c.RefreshToken} {
		if token != "" && !slices.Contains(m.obtained, token) {
			m.obtained = append(m.obtained, token)
		}
	}
}

// reauthError says the account must be reconnected: with a new token if its credential is an API key, and
// why, if its refresh token belongs to a replaced OAuth client.
func (m *TokenManager) reauthError(ctx context.Context, store credentialReader, accountID int64) error {
	cred, err := store.GetCredential(ctx, accountID)
	if err != nil {
		return ErrNeedsReauth
	}
	if cred.Kind == vault.KindAPIKey {
		return ErrTokenRejected
	}
	if replaced, err := m.issuerReplaced(ctx, store, cred); err == nil && replaced {
		return ErrClientChanged
	}
	return ErrNeedsReauth
}

type credentialReader interface {
	GetCredential(ctx context.Context, accountID int64) (vault.Credential, error)
	GetOAuthClient(ctx context.Context, provider string) (vault.OAuthClient, error)
}

// issuedByAnother reports whether cred's refresh token is stamped with a client other than client.
func issuedByAnother(cred vault.Credential, client vault.OAuthClient) bool {
	return cred.RefreshToken != "" && cred.IssuerClientID != "" && cred.IssuerClientID != client.ClientID
}

func (m *TokenManager) lastSeen(rejected string) seen {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.handedOut != nil {
		return *m.handedOut
	}
	return seen{rejected: rejected}
}

func (m *TokenManager) now() time.Time {
	if m.Now != nil {
		return m.Now()
	}
	return time.Now()
}

// expiring reports whether c must be refreshed before use: it is about to expire, or it holds no access
// token at all, as a credential that arrived from an export or a sync with only its refresh token does.
func (m *TokenManager) expiring(c vault.Credential) bool {
	if c.AccessToken == "" {
		return true
	}
	return !c.ExpiresAt.IsZero() && !m.now().Add(AccessTokenSkew).Before(c.ExpiresAt)
}

// refresh re-reads the credential inside the writer transaction and, only if stale still holds,
// trades its refresh token for new tokens. A refusal is committed as audit and account state.
// Once the exchange starts the provider may have rotated the grant, so it and its commit finish
// whatever ctx says, and a cancellation is reported only afterwards.
func (m *TokenManager) refresh(ctx context.Context, caller seen) (string, error) {
	var latest vault.Credential
	var failure error
	exchanged := false
	if m.BeforeWriterLock != nil {
		m.BeforeWriterLock()
	}
	err := m.Store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		acct, err := tx.AccountOfRecord(ctx, m.Account.Provider, m.Account.Alias, m.Account.RecordID)
		if errors.Is(err, vault.ErrNotFound) {
			failure = ErrNoCredential
			return nil
		}
		if errors.Is(err, vault.ErrAccountReplaced) {
			failure = ErrAccountChanged
			return nil
		}
		if err != nil {
			return err
		}
		if !m.sameAccount(acct) {
			failure = ErrAccountChanged
			return nil
		}
		if acct.Status != vault.AccountActive {
			failure = m.reauthError(ctx, tx, acct.ID)
			return nil
		}
		cred, err := tx.GetCredential(ctx, acct.ID)
		if errors.Is(err, vault.ErrNotFound) {
			failure = ErrNoCredential
			return nil
		}
		if err != nil {
			return err
		}
		replaced, err := m.issuerReplaced(ctx, tx, cred)
		if err != nil {
			return err
		}
		if replaced {
			failure = ErrClientChanged
			return recordRefreshFailure(ctx, tx, acct, true)
		}
		if !caller.isStale(cred) && cred.AccessToken != "" {
			latest = cred
			return nil
		} // an empty access token (a merged reconnect leaves none) is refreshed like a stale one
		if cred.Kind == vault.KindAPIKey {
			failure = ErrTokenRejected
			acct.Status = vault.AccountNeedsReauth
			_, err := tx.UpdateAccount(ctx, acct)
			return err
		}
		if cred.RefreshToken == "" && cred.RefreshHome != "" {
			failure = &OwnedElsewhere{Home: cred.RefreshHome}
			return nil
		}
		if cred.RefreshToken == "" || m.Provider.OAuth2 == nil || !m.Provider.OAuth2.RefreshSupported {
			failure = ErrNoRefreshToken // a provider that never refreshes is never sent a refresh token
			return nil
		}
		if locked, err := tx.RevokeLocked(ctx, acct.RecordID); err != nil || locked {
			failure = ErrRevocationInProgress // the token being revoked must not change under the revocation
			return err
		}
		client, err := tx.GetOAuthClient(ctx, m.Provider.IdentityRoot)
		if errors.Is(err, vault.ErrNotFound) {
			failure = ErrNoOAuthClient
			return nil
		}
		if err != nil {
			return err
		}
		if m.BeforeExchange != nil {
			m.BeforeExchange()
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if m.Permit != nil {
			if err := m.Permit(ctx, tx); err != nil {
				return err
			}
		}
		exchanged = true
		settle := tx.Settle(ctx)
		exchangeCtx, stop := context.WithTimeout(settle, refreshTimeout)
		defer stop()
		fresh, err := oauth.Refresh(exchangeCtx, m.Client, m.Provider, oauth.Client{ID: client.ClientID, Secret: client.ClientSecret}, cred.RefreshToken)
		if err != nil {
			failure = err
			if isDeadGrant(err) {
				failure = ErrNeedsReauth
			}
			return recordRefreshFailure(settle, tx, acct, isDeadGrant(err))
		}
		if err := storeRefreshed(settle, tx, acct, cred, client.ClientID, !m.Provider.OAuth2.RotatesRefreshTokens(), fresh, m.now()); err != nil {
			return err
		}
		latest, err = tx.GetCredential(settle, acct.ID)
		return err
	})
	if err != nil {
		return "", err
	}
	if cancelled := ctx.Err(); exchanged && cancelled != nil {
		return "", cancelled
	}
	if failure != nil {
		return "", failure
	}
	m.remember(latest)
	return latest.AccessToken, nil
}

// storeRefreshed keeps the credential's connection; the client that refreshed it is its issuer from now on.
// Whether the refresh token may sync is read from the provider data each time.
func storeRefreshed(ctx context.Context, tx *vault.Tx, acct vault.Account, old vault.Credential, issuer string, portable bool, fresh oauth.Tokens, now time.Time) error {
	next := vault.Credential{AccessToken: fresh.AccessToken, RefreshToken: old.RefreshToken, TokenType: old.TokenType,
		IssuerClientID: issuer, RefreshPortable: portable}
	if fresh.RefreshToken != "" {
		next.RefreshToken = fresh.RefreshToken
	}
	if fresh.TokenType != "" {
		next.TokenType = fresh.TokenType
	}
	if fresh.ExpiresIn > 0 {
		next.ExpiresAt = now.Add(fresh.ExpiresIn)
	}
	if err := tx.RefreshCredential(ctx, acct.ID, next); err != nil {
		return err
	}
	return tx.Audit(ctx, vault.RefreshEvent{AccountID: acct.ID, Outcome: vault.RefreshOK})
}

// isDeadGrant is the provider saying the refresh token is revoked, expired or otherwise unusable.
func isDeadGrant(err error) bool {
	var refused *oauth.ProviderError
	return errors.As(err, &refused) && refused.Code == "invalid_grant"
}

// recordRefreshFailure commits a refused refresh: a dead grant marks the account needs-reauth,
// anything else leaves it active. It returns nil once recorded, so the transaction commits.
func recordRefreshFailure(ctx context.Context, tx *vault.Tx, acct vault.Account, deadGrant bool) error {
	outcome := vault.RefreshFailed
	if deadGrant {
		outcome = vault.RefreshNeedsReauth
		acct.Status = vault.AccountNeedsReauth
		if _, err := tx.UpdateAccount(ctx, acct); err != nil {
			return err
		}
	}
	return tx.Audit(ctx, vault.RefreshEvent{AccountID: acct.ID, Outcome: outcome})
}
