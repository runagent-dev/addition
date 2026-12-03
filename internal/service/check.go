package service

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// expiringWindow is how close to expiry an access token counts as expiring.
const expiringWindow = 5 * time.Minute

// CheckOptions select the accounts `accounts check` reports: those Refs names (<app>:<alias>), or all
// when it is empty. Live also asks the provider whether each token works.
type CheckOptions struct {
	Refs []string
	Live bool
	// Grant, when set, limits the check to a broker client's accounts.
	Grant *Grant
}

// AccountCheck is one account's token and scope status.
type AccountCheck struct {
	Provider        string     `json:"provider"`
	Alias           string     `json:"alias"`
	Connected       bool       `json:"connected"`
	Method          string     `json:"method"`
	Status          string     `json:"status"`
	AccessToken     string     `json:"access_token"`
	ExpiresAt       *time.Time `json:"expires_at"`
	HasRefreshToken bool       `json:"has_refresh_token"`
	Scopes          []string   `json:"scopes"`
	ScopesReady     bool       `json:"scopes_ready"`
	MissingScopes   []string   `json:"missing_scopes"`
	Live            *bool      `json:"live,omitempty"`
	LiveReason      string     `json:"live_reason,omitempty"`
}

// CheckAccounts reports, from the vault alone unless Live, whether each account's tokens and scopes are in place.
func (s *Service) CheckAccounts(ctx context.Context, o CheckOptions) ([]AccountCheck, error) {
	live := o.Live
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return nil, err
	}
	defer a.store.Close()
	accts, err := a.checkTargets(ctx, o)
	if err != nil {
		return nil, err
	}
	rows := []AccountCheck{}
	for _, acct := range accts {
		reason := ""
		conflict, err := a.store.AliasInConflict(ctx, acct.Provider, acct.Alias)
		if err != nil {
			return nil, vaultError(err)
		}
		switch {
		case live && conflict:
			reason = "alias-conflict" // two accounts claim the alias; neither credential is sent
		case live:
			if reason, err = a.liveCheck(ctx, s, o.Grant, acct); err != nil {
				return nil, err
			}
			current, err := a.reread(ctx, o.Grant, acct)
			if errors.Is(err, vault.ErrNotFound) && o.Grant != nil {
				if len(o.Refs) > 0 {
					return nil, notGranted()
				}
				continue // the alias no longer names the granted account
			}
			if err != nil {
				return nil, vaultError(err)
			}
			acct = current
		}
		cred, found, err := a.credential(ctx, acct)
		if err != nil {
			return nil, err
		}
		ready, missing := readiness(a.catalog, acct, credentialKind(cred, found))
		row := AccountCheck{
			Provider: acct.Provider, Alias: acct.Alias, Connected: found, Method: credentialKind(cred, found), Status: a.statusOf(ctx, acct, cred, found),
			AccessToken: accessTokenState(cred, found, s.now()), ExpiresAt: expiryOf(cred),
			HasRefreshToken: cred.RefreshToken != "", Scopes: acct.Scopes, ScopesReady: ready, MissingScopes: missing,
		}
		if live {
			ok := reason == liveOK
			row.Live, row.LiveReason = &ok, reason
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// reread is acct as stored now. For a grant it is read by record id, so whatever took its alias is never read.
func (a *accountSession) reread(ctx context.Context, g *Grant, acct vault.Account) (vault.Account, error) {
	if g == nil {
		return a.store.GetAccount(ctx, acct.Provider, acct.Alias)
	}
	now, err := a.store.AccountsByRecord(ctx, []string{acct.RecordID})
	if err == nil && (len(now) == 0 || now[0].Alias != acct.Alias) {
		err = vault.ErrNotFound
	}
	if err != nil {
		return vault.Account{}, err
	}
	return now[0], nil
}

// checkTargets are the accounts a check names, or every one the caller may see.
func (a *accountSession) checkTargets(ctx context.Context, o CheckOptions) ([]vault.Account, error) {
	var accts []vault.Account
	for _, ref := range o.Refs {
		var acct vault.Account
		var err error
		if o.Grant != nil {
			acct, err = a.grantedRef(ctx, o.Grant, ref)
		} else {
			acct, err = a.account(ctx, ref)
		}
		if err != nil {
			return nil, err
		}
		accts = append(accts, acct)
	}
	switch {
	case len(o.Refs) > 0:
		return accts, nil
	case o.Grant != nil:
		return a.granted(ctx, o.Grant)
	}
	accts, err := a.store.ListAccounts(ctx, "")
	if err != nil {
		return nil, vaultError(err)
	}
	return accts, nil
}

func accessTokenState(cred vault.Credential, found bool, now time.Time) string {
	switch {
	case !found:
		return "missing"
	case cred.ExpiresAt.IsZero():
		return "no-expiry"
	case !now.Before(cred.ExpiresAt):
		return "expired"
	case cred.ExpiresAt.Sub(now) <= expiringWindow:
		return "expiring"
	}
	return "valid"
}

const liveOK = "ok"

// liveCheck gives a reason code addition chose, never provider text. One credential read supplies the token and
// its kind, which picks the endpoint; it fails only once a grant has ended, and then sends nothing more.
func (a *accountSession) liveCheck(ctx context.Context, s *Service, g *Grant, acct vault.Account) (string, error) {
	live := func() error {
		if g == nil {
			return nil
		}
		return g.Live(ctx, a.store)
	}
	if err := live(); err != nil {
		return "", err
	}
	tokens := &proxy.TokenManager{Store: a.store, Client: s.d.HTTPClient, Account: acct, Now: s.now}
	if g != nil {
		tokens.Permit = g.permitExchange
	}
	token, reason := a.liveToken(ctx, s, tokens)
	if err := live(); err != nil {
		return "", err
	}
	if reason != "" {
		return reason, nil
	}
	return liveProbe(ctx, s, tokens, token), nil
}

// liveToken is the account's token, refreshed if needed, or the reason there is none to check.
func (a *accountSession) liveToken(ctx context.Context, s *Service, tokens *proxy.TokenManager) (token, reason string) {
	acct := tokens.Account
	provider, found := a.catalog.Provider(acct.Provider)
	if found && !a.catalog.Connectable(provider.ID) {
		return "", "legacy-account"
	}
	if !found {
		return "", "no-identity-endpoint"
	}
	if a.kindOf(ctx, acct) != vault.KindAPIKey {
		if refusal := oauthIdentityRefusal(provider, s); refusal != "" {
			return "", refusal
		}
	}
	tokens.Provider = provider
	if s.d.BeforeLiveToken != nil {
		s.d.BeforeLiveToken()
	}
	token, err := tokens.Access(ctx)
	if err != nil {
		return "", liveTokenReason(err)
	}
	return token, ""
}

// liveProbe asks the provider whether token works.
func liveProbe(ctx context.Context, s *Service, tokens *proxy.TokenManager, token string) string {
	provider := tokens.Provider
	if tokens.AuthMethod() == vault.KindAPIKey {
		return liveCheckToken(ctx, s, provider, tokens.Account, token)
	}
	if refusal := oauthIdentityRefusal(provider, s); refusal != "" {
		return refusal
	}
	_, err := oauth.FetchIdentity(ctx, s.d.HTTPClient, provider, token)
	return liveIdentityReason(err)
}

// oauthIdentityRefusal says why an OAuth token cannot be checked at the provider's identity endpoint, or "".
func oauthIdentityRefusal(provider *catalog.Provider, s *Service) string {
	switch {
	case provider.OAuth2 == nil || provider.OAuth2.Identity == nil:
		return "no-identity-endpoint"
	case !identityURLAllowed(provider, s.d.LoopbackProviders):
		return "identity-not-allowed"
	}
	return ""
}

// identityURLAllowed checks the identity endpoint the token is about to be sent to against the provider's allowed hosts.
func identityURLAllowed(provider *catalog.Provider, allowCleartext bool) bool {
	target, err := url.Parse(provider.OAuth2.Identity.URL)
	return err == nil && proxy.CheckDestination(provider.API, target, allowCleartext) == nil
}

func liveTokenReason(err error) string {
	var refused *oauth.ProviderError
	var unreachable *oauth.NetworkError
	switch {
	case errors.Is(err, proxy.ErrClientChanged):
		return "client-changed"
	case errors.Is(err, proxy.ErrNeedsReauth):
		return "needs-reauth"
	case errors.Is(err, proxy.ErrNoRefreshToken):
		return "no-refresh-token"
	case errors.Is(err, proxy.ErrNoCredential):
		return "no-credential"
	case errors.Is(err, proxy.ErrNoOAuthClient):
		return "no-oauth-client"
	case errors.Is(err, proxy.ErrRevocationInProgress):
		return "revocation-in-progress"
	case errors.As(err, &refused):
		return "refresh-rejected"
	case errors.As(err, &unreachable):
		return "network"
	}
	return "internal"
}

func liveIdentityReason(err error) string {
	var refused *oauth.ProviderError
	var unreachable *oauth.NetworkError
	switch {
	case err == nil:
		return liveOK
	case errors.As(err, &refused) && (refused.Status == http.StatusUnauthorized || refused.Status == http.StatusForbidden):
		return "token-rejected"
	case errors.As(err, &refused):
		return "identity-rejected"
	case errors.As(err, &unreachable):
		return "network"
	}
	return "internal"
}

// liveCheckToken asks the app's identity endpoint, or its probe path, whether an API token still works.
// The request goes through the call engine, so the host and path allow-lists apply. With an identity
// schema the answer is read as connect reads it (bounded, echo-guarded, within the deadline) and must hold
// the subject and display fields. A token is never refreshed, and a rejection does not change the account.
func liveCheckToken(ctx context.Context, s *Service, provider *catalog.Provider, acct vault.Account, token string) string {
	if provider.APIKey == nil {
		return "no-identity-endpoint"
	}
	checked, cancel := context.WithTimeout(ctx, s.d.VerifyTimeout)
	defer cancel()
	resp, err := sendVerification(checked, s, provider, token)
	if err != nil {
		return liveVerificationReason(err)
	}
	defer resp.Body.Close()
	if reason := liveStatusReason(resp.Status); reason != liveOK || provider.APIKey.Identity == nil {
		return reason
	}
	if _, err := readIdentity(ctx, resp, provider.APIKey.Identity, token); err != nil {
		return liveIdentityReadReason(err)
	}
	return liveOK
}

// liveIdentityReadReason classifies a 2xx identity response that could not be read as the schema says:
// it never counts as live.
func liveIdentityReadReason(err error) string {
	if typed, ok := errors.AsType[*Error](err); ok && typed.Code == "network" {
		return "network"
	}
	if typed, ok := errors.AsType[*Error](err); ok && typed.Code == "interrupted" {
		return "internal"
	}
	return "identity-rejected"
}

func liveStatusReason(status int) string {
	switch {
	case status >= 200 && status <= 299:
		return liveOK
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "token-rejected"
	}
	return "identity-rejected"
}

func liveVerificationReason(err error) string {
	if typed, ok := errors.AsType[*Error](err); ok {
		switch typed.Code {
		case "network":
			return "network"
		case "host-not-allowed", "path-not-allowed":
			return "identity-not-allowed"
		}
	}
	return "internal"
}
