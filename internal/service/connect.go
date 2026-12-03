package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/vault"
)

const pendingAuthTTL = 10 * time.Minute

// ConnectOptions describe one `addition connect` of App under Alias. Method and NoBrowser choose how;
// Token, when set, supplies an API token, and Notices receives JSON notices and the token prompt text.
type ConnectOptions struct {
	App       string
	Alias     string
	Method    string
	NoBrowser bool
	Token     TokenSource
	Notices   io.Writer
	// TokenFlagsConflict is set by the cli when both --token-stdin and --token-env were given.
	TokenFlagsConflict bool
	// RequireRefreshToken refuses a grant without a refresh token: `sync home` asks it, whatever the vault
	// holds when the grant comes back.
	RequireRefreshToken bool
	// RedirectURI, with NoBrowser, is the loopback callback a caller serves itself, http://127.0.0.1:<port>/<path>
	// (or [::1], localhost);
	// empty picks a free port for a redirect the person pastes back.
	RedirectURI string
	// Expect, when set, is the connection this must replace: the account keeps that record and connection
	// until the commit, or nothing is stored (`account-changed`).
	Expect *ExpectedConnection
	// delegate is the broker client this connects for; it then sets Expect itself.
	delegate *delegatedConnect
}

type revokeLocks interface {
	GetAccount(ctx context.Context, provider, alias string) (vault.Account, error)
	RevokeLocked(ctx context.Context, record string) (bool, error)
}

// notRevoking refuses a connect of an account that a `sync rotate` revocation in flight reaches: the new grant
// could be taken down with the old one.
func notRevoking(ctx context.Context, locks revokeLocks, provider, alias string) error {
	acct, err := locks.GetAccount(ctx, provider, alias)
	if errors.Is(err, vault.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	locked, err := locks.RevokeLocked(ctx, acct.RecordID)
	if err != nil {
		return err
	}
	if locked {
		return revocationInProgress(acct)
	}
	return nil
}

// notRevokingIdentity refuses a grant for subject under root while a grant-wide revocation of it is in flight:
// a new alias would get a token the revocation takes down.
func notRevokingIdentity(ctx context.Context, tx *vault.Tx, root, subject string, acct vault.Account) error {
	if locked, err := tx.RevokeLockedIdentity(ctx, root, subject); err != nil || !locked {
		return err
	}
	return revocationInProgress(acct)
}

func revocationInProgress(acct vault.Account) *Error {
	return &Error{Code: "revocation-in-progress", Exit: ExitUsage, Message: fmt.Sprintf(
		"`addition sync rotate` is revoking %s:%s; try again once it finishes, or run `addition sync rotate` again to settle it",
		acct.Provider, acct.Alias)}
}

// ExpectedConnection names one connection of an account, or with Absent an alias that has no account.
type ExpectedConnection struct {
	Record     string
	Connection string
	Absent     bool
}

// check refuses when acct is no longer the expected connection.
func (e *ExpectedConnection) check(acct vault.Account, err error) error {
	if e == nil {
		return nil
	}
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return err
	}
	if e.Absent && errors.Is(err, vault.ErrNotFound) {
		return nil
	}
	if e.Absent || err != nil || acct.RecordID != e.Record || acct.ConnectionID != e.Connection {
		return &Error{Code: "account-changed", Exit: ExitUsage, Message: "the account was reconnected or removed meanwhile, so nothing was changed"}
	}
	return nil
}

// TokenSource yields the API token the caller was given; the service never reads stdin or the environment itself.
type TokenSource func(ctx context.Context) (string, error)

func (f ConnectOptions) tokenFlags() bool { return f.Token != nil }

// ConnectOutcome is a stored account, or with NoBrowser the authorization still to be completed.
type ConnectOutcome struct {
	Result  *ConnectResult
	Pending *PendingAuthorization
}

// PendingAuthorization is the first step of a two-step connect; its fields are in the order the CLI has always printed them.
type PendingAuthorization struct {
	AuthorizeURL string `json:"authorize_url"`
	ExpiresAt    string `json:"expires_at"`
	Next         string `json:"next"`
	// RedirectURI is where the provider sends the browser back; the CLI's output leaves it out.
	RedirectURI string `json:"-"`
}

// connectTarget is everything both flows resolve before talking to the provider.
// accountScopes is what the alias held when the authorization started.
type connectTarget struct {
	provider      *catalog.Provider
	client        oauth.Client
	alias         string
	scopes        []string
	accountScopes []string
	needRefresh   bool
	expect        *ExpectedConnection
	delegate      *delegatedConnect
}

// Connect connects an account of f.App: with a token, through the browser and a loopback listener, or with
// NoBrowser by returning the authorization to complete later. An account saved without every scope it
// asked for comes back with a scopes-not-granted error.
func (s *Service) Connect(ctx context.Context, f ConnectOptions) (ConnectOutcome, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return ConnectOutcome{}, err
	}
	app, err := ResolveApp(c, f.App)
	if err != nil {
		return ConnectOutcome{}, err
	}
	method, err := chooseMethod(app, f)
	if err != nil {
		return ConnectOutcome{}, err
	}
	if err := vault.ValidateAccountName(app.ID, f.Alias); err != nil {
		return ConnectOutcome{}, vaultError(err)
	}
	if method == catalog.MethodAPIKey {
		result, err := s.connectWithToken(ctx, c, app, f)
		return ConnectOutcome{Result: result}, err
	}
	provider, err := oauthApp(app, s.d.LoopbackProviders)
	if err != nil {
		return ConnectOutcome{}, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return ConnectOutcome{}, err
	}
	defer st.Close()
	if err := s.settleTarget(ctx, c, st, provider.ID, &f); err != nil {
		return ConnectOutcome{}, err
	}
	target, err := loadTarget(ctx, st, provider, f.Alias)
	if err != nil {
		return ConnectOutcome{}, err
	}
	target.scopes = unionScopes(target.accountScopes, provider.OAuth2.DefaultScopes)
	target.needRefresh, target.expect, target.delegate = f.RequireRefreshToken, f.Expect, f.delegate
	if err := f.Expect.check(st.GetAccount(ctx, provider.ID, f.Alias)); err != nil {
		return ConnectOutcome{}, err
	}
	if err := notRevoking(ctx, st, provider.ID, f.Alias); err != nil {
		return ConnectOutcome{}, commitError(err)
	}
	if f.NoBrowser {
		pending, err := s.startTwoStep(ctx, st, target, f.RedirectURI)
		return ConnectOutcome{Pending: pending}, err
	}
	result, err := s.connectViaLoopback(ctx, f.Notices, st, target)
	return ConnectOutcome{Result: result}, err
}

// settleTarget brings the alias up to date and refuses what may not be connected before anything is built or
// sent. For a broker client it also pins the connection the flow may replace.
func (s *Service) settleTarget(ctx context.Context, c *catalog.Catalog, st *vault.Store, app string, f *ConnectOptions) error {
	if f.delegate != nil {
		// A refused target causes no sync either.
		if _, err := f.delegate.target(ctx, st, app, f.Alias); err != nil {
			return err
		}
	}
	s.pullBeforeConnect(ctx, c, st, app, f.Alias)
	if f.delegate == nil {
		return refuseReserved(ctx, st, app, f.Alias)
	}
	expect, err := f.delegate.target(ctx, st, app, f.Alias)
	f.Expect = expect
	return err
}

// connectableApp resolves name to an app that signs in with OAuth and whose identity endpoint
// may receive its token, so a connection is refused before any authorization starts or code is redeemed.
func connectableApp(c *catalog.Catalog, name string, allowCleartext bool) (*catalog.Provider, error) {
	p, err := ResolveApp(c, name)
	if err != nil {
		return nil, err
	}
	return oauthApp(p, allowCleartext)
}

func oauthApp(p *catalog.Provider, allowCleartext bool) (*catalog.Provider, error) {
	if !p.Supports(catalog.MethodOAuth2) {
		return nil, methodNotSupported(p, catalog.MethodOAuth2)
	}
	if p.OAuth2.Identity != nil && !identityURLAllowed(p, allowCleartext) {
		return nil, identityNotAllowed(p)
	}
	return p, nil
}

// chooseMethod picks how to connect p: what the flags name, else what they imply, else the app's default.
func chooseMethod(p *catalog.Provider, f ConnectOptions) (string, error) {
	switch {
	case f.Method != "" && f.Method != catalog.MethodOAuth2 && f.Method != catalog.MethodAPIKey:
		return "", usageError("--method must be oauth2 or api_key")
	case f.TokenFlagsConflict:
		return "", usageError("use only one of --token-stdin and --token-env")
	case f.tokenFlags() && f.Method == catalog.MethodOAuth2, f.tokenFlags() && f.NoBrowser:
		return "", usageError("--token-stdin and --token-env give an API token; they do not combine with OAuth (--method oauth2, --no-browser)")
	case f.NoBrowser && f.Method == catalog.MethodAPIKey:
		return "", usageError("--no-browser belongs to OAuth; it does not combine with --method api_key")
	}
	method := f.Method
	switch {
	case method != "":
	case f.tokenFlags():
		method = catalog.MethodAPIKey
	case f.NoBrowser:
		method = catalog.MethodOAuth2
	default:
		method = p.AuthType
	}
	if !p.Supports(method) {
		return "", methodNotSupported(p, method)
	}
	return method, nil
}

func methodNotSupported(p *catalog.Provider, method string) *Error {
	return &Error{Code: "method-not-supported", Exit: ExitUsage, Message: fmt.Sprintf(
		"%s cannot be connected with %s; it supports: %s (see `addition providers`)", p.ID, method, strings.Join(p.AuthMethods(), ", "))}
}

func identityNotAllowed(p *catalog.Provider) *Error {
	return &Error{Code: "identity-not-allowed", Exit: ExitUsage, Message: fmt.Sprintf(
		"the identity URL of %s is not on one of its allowed hosts (api.allowed_hosts), so its access token cannot be sent there; nothing was sent", p.ID)}
}

// loadTarget loads the identity root's OAuth client and the scopes the app's alias already holds. An alias in
// conflict is refused here, before any authorization starts.
func loadTarget(ctx context.Context, st *vault.Store, provider *catalog.Provider, alias string) (connectTarget, error) {
	client, err := st.GetOAuthClient(ctx, provider.IdentityRoot)
	if errors.Is(err, vault.ErrNotFound) {
		return connectTarget{}, &Error{Code: "no-oauth-client", Exit: ExitUsage, Message: fmt.Sprintf(
			"no OAuth client for %s; create a \"Desktop app\" client and run `addition client add %s --file client_secret.json`",
			provider.ID, provider.IdentityRoot)}
	}
	if err != nil {
		return connectTarget{}, vaultError(err)
	}
	t := connectTarget{provider: provider, client: oauth.Client{ID: client.ClientID, Secret: client.ClientSecret}, alias: alias}
	if conflict, err := st.AliasInConflict(ctx, provider.ID, alias); err != nil {
		return connectTarget{}, vaultError(err)
	} else if conflict {
		return connectTarget{}, aliasConflict(provider.ID, alias)
	}
	existing, err := st.GetAccount(ctx, provider.ID, alias)
	if err == nil {
		t.accountScopes = existing.Scopes
	} else if !errors.Is(err, vault.ErrNotFound) {
		return connectTarget{}, vaultError(err)
	}
	return t, nil
}

func (s *Service) connectViaLoopback(ctx context.Context, notices io.Writer, st *vault.Store, t connectTarget) (*ConnectResult, error) {
	auth, err := oauth.NewAuthorization(t.provider.OAuth2, "", t.scopes)
	if err != nil {
		return nil, err
	}
	lb, err := oauth.ListenLoopback(0, auth.State)
	if err != nil {
		return nil, &Error{Code: "loopback", Message: "could not listen on 127.0.0.1", Exit: ExitInternal}
	}
	defer lb.Close()
	auth.RedirectURI = lb.RedirectURI()
	cb, err := s.awaitCallback(ctx, notices, lb, auth.URL(t.provider.OAuth2, t.client))
	if err != nil {
		return nil, err
	}
	_ = lb.Close()
	code, err := cb.Verify(auth.State)
	if err != nil {
		return nil, oauthError(err)
	}
	g, err := redeem(ctx, s, t, auth, code)
	if err != nil {
		return nil, redeemError(err)
	}
	result, err := commitConnect(ctx, s, st, t, auth, g, nil)
	if err != nil {
		return nil, commitError(err)
	}
	return reportConnect(t, auth, result)
}

// awaitCallback opens the browser and waits for the loopback's verified callback. If the
// launcher fails, it writes a notice with the URL to notices, one JSON object per line.
func (s *Service) awaitCallback(ctx context.Context, notices io.Writer, lb *oauth.Loopback, authorizeURL string) (oauth.Callback, error) {
	ctx, cancel := context.WithTimeout(ctx, s.d.LoopbackTimeout)
	defer cancel()
	var launcher <-chan error
	if s.d.OpenBrowser != nil {
		launcher = s.d.OpenBrowser(authorizeURL)
	} else if notices != nil {
		_ = writeJSON(notices, map[string]string{"notice": "open-browser-failed", "authorize_url": authorizeURL})
	}
	for {
		select {
		case cb := <-lb.Received():
			return cb, nil
		case err := <-launcher:
			launcher = nil
			if err != nil && notices != nil {
				_ = writeJSON(notices, map[string]string{"notice": "open-browser-failed", "authorize_url": authorizeURL})
			}
		case <-ctx.Done():
			if rejected := lb.LastRejection(); rejected != nil {
				return oauth.Callback{}, oauthError(rejected)
			}
			if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
				return oauth.Callback{}, ctx.Err()
			}
			return oauth.Callback{}, &Error{Code: "authorization-timeout", Exit: ExitUsage, Message: fmt.Sprintf(
				"no authorization arrived within %s; run connect again, or use --no-browser on a headless machine", s.d.LoopbackTimeout)}
		}
	}
}

func (s *Service) startTwoStep(ctx context.Context, st *vault.Store, t connectTarget, redirectURI string) (*PendingAuthorization, error) {
	if redirectURI == "" {
		port, err := oauth.FreeLoopbackPort()
		if err != nil {
			return nil, &Error{Code: "loopback", Message: "could not pick a port on 127.0.0.1", Exit: ExitInternal}
		}
		redirectURI = fmt.Sprintf("http://127.0.0.1:%d/callback", port)
	} else if redirectURI = oauth.NormalizeRedirectURI(redirectURI); !loopbackRedirect(redirectURI) {
		return nil, usageError("the redirect URI must be http://127.0.0.1:<port>/<path> (or [::1], localhost), the loopback redirect a Desktop app client allows")
	}
	auth, err := oauth.NewAuthorization(t.provider.OAuth2, redirectURI, t.scopes)
	if err != nil {
		return nil, err
	}
	expires := s.now().Add(pendingAuthTTL).UTC().Truncate(time.Second)
	pending := vault.PendingAuth{
		State: auth.State, Provider: t.provider.ID, Alias: t.alias, Scopes: t.scopes, AccountScopes: t.accountScopes,
		RedirectURI: redirectURI, Verifier: auth.Verifier, ExpiresAt: expires, Purpose: purposeOf(t),
	}
	if t.delegate != nil {
		err = t.delegate.keepPending(ctx, st, pending, t.expect)
	} else if err = st.PutPendingAuth(ctx, pending); err != nil {
		err = vaultError(err)
	}
	if err != nil {
		return nil, err
	}
	return &PendingAuthorization{
		AuthorizeURL: auth.URL(t.provider.OAuth2, t.client),
		ExpiresAt:    expires.Format(time.RFC3339),
		Next:         "addition connect --complete '<redirect-url>'",
		RedirectURI:  redirectURI,
	}, nil
}

// loopbackRedirect accepts only http://<loopback>[:<port>]/<path>, the loopback being 127.0.0.1, [::1] or
// localhost, with nothing else in the URL; no port is http's 80.
func loopbackRedirect(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := u.Hostname()
	if u.Scheme != "http" || (host != "127.0.0.1" && host != "::1" && host != "localhost") || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		!strings.HasPrefix(u.Path, "/") || u.String() != raw {
		return false
	}
	if u.Port() == "" {
		return !strings.HasSuffix(u.Host, ":")
	}
	port, err := strconv.Atoi(u.Port())
	return err == nil && port > 0 && port <= 65535
}

// CompleteConnect finishes a two-step connect from the URL the browser landed on. It checks the pasted
// redirect against its pending authorization before claiming it, so a bad paste leaves it usable; the
// claim then keeps a second completion from exchanging.
func (s *Service) CompleteConnect(ctx context.Context, pasted string) (*ConnectResult, error) {
	return s.completeConnect(ctx, pasted, nil)
}

func (s *Service) completeConnect(ctx context.Context, pasted string, delegate *delegatedConnect) (*ConnectResult, error) {
	cb, err := oauth.ParseCallback(pasted)
	if err != nil {
		return nil, oauthError(err)
	}
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	pending, err := st.GetPendingAuth(ctx, cb.State)
	if err != nil {
		return nil, pendingError(err)
	}
	expect, err := delegate.started(pending)
	if err != nil {
		return nil, err
	}
	if cb.RedirectURI != oauth.NormalizeRedirectURI(pending.RedirectURI) {
		return nil, &Error{Code: "redirect-mismatch", Exit: ExitUsage,
			Message: fmt.Sprintf("the URL is not the redirect this authorization expects (%s)", pending.RedirectURI)}
	}
	cleanup := context.WithoutCancel(ctx)
	code, err := cb.Verify(pending.State)
	if errors.As(err, new(*oauth.AuthorizationError)) {
		if err := st.DeleteUnclaimedPendingAuth(cleanup, pending.State); err != nil {
			return nil, pendingError(err)
		}
	}
	if err != nil {
		return nil, oauthError(err)
	}
	provider, err := connectableApp(c, pending.Provider, s.d.LoopbackProviders)
	if err != nil {
		return nil, err
	}
	s.pullBeforeConnect(ctx, c, st, provider.ID, pending.Alias)
	if err := delegate.stillTheTarget(ctx, st, pending, expect); err != nil {
		return nil, err
	}
	t, err := loadTarget(ctx, st, provider, pending.Alias)
	if err != nil {
		return nil, err
	}
	t.scopes, t.accountScopes = pending.Scopes, pending.AccountScopes
	t.needRefresh = pending.Purpose == vault.PurposeHome
	t.expect, t.delegate = expect, delegate
	if _, err := st.ClaimPendingAuth(ctx, pending.State); err != nil {
		return nil, pendingError(err)
	}

	auth := oauth.Authorization{State: pending.State, Verifier: pending.Verifier, RedirectURI: pending.RedirectURI, Scopes: pending.Scopes}
	again := fmt.Sprintf("; this authorization can no longer be used, so run `addition connect %s --as %s --no-browser` again",
		pending.Provider, pending.Alias)
	g, err := redeem(ctx, s, t, auth, code)
	if err != nil {
		if typed, ok := errors.AsType[*Error](err); ok {
			_ = st.DeletePendingAuth(cleanup, pending.State)
			return nil, typed
		}
		var netErr *oauth.NetworkError
		if errors.As(err, &netErr) && netErr.Op == oauth.OpExchange && !netErr.RequestSent {
			_ = st.ReleasePendingAuth(cleanup, pending.State)
			return nil, oauthError(err)
		}
		_ = st.DeletePendingAuth(cleanup, pending.State)
		return nil, withHint(oauthError(err), again)
	}
	result, err := commitConnect(ctx, s, st, t, auth, g, func(tx *vault.Tx) error {
		return tx.DeletePendingAuth(ctx, pending.State)
	})
	if err != nil {
		_ = st.DeletePendingAuth(cleanup, pending.State)
		if typed, ok := errors.AsType[*Error](err); ok {
			return nil, typed
		}
		return nil, withHint(vaultError(err), again)
	}
	return reportConnect(t, auth, result)
}

func pendingError(err error) error {
	switch {
	case errors.Is(err, vault.ErrNotFound):
		return &Error{Code: "unknown-state", Exit: ExitUsage,
			Message: "no pending authorization matches this URL's state; it was already used or never issued. Run `addition connect <provider> --as <alias> --no-browser` again"}
	case errors.Is(err, vault.ErrPendingExpired):
		return &Error{Code: "authorization-expired", Exit: ExitUsage,
			Message: "this authorization expired; run `addition connect <provider> --as <alias> --no-browser` again"}
	case errors.Is(err, vault.ErrPendingClaimed):
		return &Error{Code: "authorization-in-progress", Exit: ExitUsage,
			Message: "another `addition connect --complete` is finishing this authorization; if it was interrupted, run `addition connect <provider> --as <alias> --no-browser` again"}
	}
	return vaultError(err)
}

func withHint(e *Error, hint string) *Error {
	e.Message += hint
	return e
}

// ConnectResult is the account a connect stored.
type ConnectResult struct {
	Provider string   `json:"provider"`
	Alias    string   `json:"alias"`
	Identity string   `json:"identity"`
	Scopes   []string `json:"scopes"`
	Created  bool     `json:"created"`
	Method   string   `json:"method"`
}

// grant is what an authorization code bought: the tokens and who they belong to.
type grant struct {
	tokens   oauth.Tokens
	identity oauth.Identity
}

// redeem exchanges the code and reads who consented. A broker client's grant is checked before each request.
func redeem(ctx context.Context, s *Service, t connectTarget, auth oauth.Authorization, code string) (grant, error) {
	if err := t.delegate.live(ctx); err != nil {
		return grant{}, err
	}
	tokens, err := oauth.Exchange(ctx, s.d.HTTPClient, t.provider, t.client, auth, code)
	if err != nil {
		return grant{}, err
	}
	if err := t.delegate.live(ctx); err != nil {
		return grant{}, err
	}
	identity, err := oauth.FetchIdentity(ctx, s.d.HTTPClient, t.provider, tokens.AccessToken)
	if err != nil {
		return grant{}, err
	}
	return grant{tokens: tokens, identity: identity}, nil
}

// commitConnect stores the account, its credential and an audit row in one transaction, with
// settle's work if given. A typed *Error is a refusal; any other error is the vault failing.
func commitConnect(ctx context.Context, s *Service, st *vault.Store, t connectTarget, auth oauth.Authorization, g grant, settle func(*vault.Tx) error) (ConnectResult, error) {
	granted := g.tokens.Scopes
	if granted == nil {
		granted = auth.Scopes
	}
	// A provider that echoed the grant into the identity or scopes must not leave a token in a stored field,
	// where no later scrub could recognise it once the token is refreshed away.
	secrets := newSecretMatcher([]string{g.tokens.AccessToken, g.tokens.RefreshToken, t.client.Secret})
	if secrets.redact(g.identity.Subject) != g.identity.Subject {
		return ConnectResult{}, identityEcho()
	}
	result := ConnectResult{Provider: t.provider.ID, Alias: t.alias, Identity: secrets.redact(g.identity.Display),
		Scopes: scrubEach(granted, secrets), Method: catalog.MethodOAuth2}
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if _, err := t.delegate.permit(ctx, tx, t.expect); err != nil {
			return err
		}
		if err := sameClient(ctx, tx, t); err != nil {
			return err
		}
		saved, err := saveAccount(ctx, tx, t, auth, result, g.identity.Subject)
		if err != nil {
			return err
		}
		acct := saved.account
		result.Created = saved.created
		cred := vault.Credential{Kind: vault.KindOAuth2, AccessToken: g.tokens.AccessToken, RefreshToken: g.tokens.RefreshToken, TokenType: g.tokens.TokenType,
			IssuerClientID: t.client.ID, RefreshPortable: !t.provider.OAuth2.RotatesRefreshTokens()}
		old, oldErr := tx.GetCredential(ctx, acct.ID)
		homedElsewhere := oldErr == nil && old.RefreshHome != ""
		if (t.needRefresh || homedElsewhere) && g.tokens.RefreshToken == "" {
			return noRefreshToken(t.provider.ID, t.alias) // this grant must bring its own token: none other stands in
		}
		if !t.provider.OAuth2.RefreshSupported {
			cred.RefreshToken = "" // never used, so the access token is the credential and syncs as one
		} else if cred.RefreshToken == "" && saved.sameSubject {
			// The stamp belongs to the refresh token: the one kept keeps the client that issued it.
			if old, err := tx.GetCredential(ctx, acct.ID); err == nil && old.RefreshToken != "" {
				cred.RefreshToken, cred.IssuerClientID = old.RefreshToken, old.IssuerClientID
			}
		}
		if g.tokens.ExpiresIn > 0 {
			cred.ExpiresAt = s.now().Add(g.tokens.ExpiresIn)
		}
		if err := tx.PutCredential(ctx, acct.ID, cred); err != nil {
			return err
		}
		if err := tx.Audit(ctx, vault.ConnectEvent{AccountID: acct.ID, Client: t.delegate.clientID()}); err != nil {
			return err
		}
		if err := t.delegate.adopt(ctx, tx, acct, t.expect); err != nil {
			return err
		}
		if settle != nil {
			return settle(tx)
		}
		return nil
	})
	return result, err
}

// sameClient refuses a grant made with an OAuth client that was replaced while the browser step ran:
// its refresh token would only refresh against the old client.
func sameClient(ctx context.Context, tx *vault.Tx, t connectTarget) error {
	client, err := tx.GetOAuthClient(ctx, t.provider.IdentityRoot)
	if err == nil && client.ClientID == t.client.ID && client.ClientSecret == t.client.Secret {
		return nil
	}
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return err
	}
	return &Error{Code: "client-changed", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
		"the %s OAuth client changed while connecting, so this grant was not stored; run `addition connect %s --as %s` again",
		t.provider.IdentityRoot, t.provider.ID, t.alias)}
}

// redeemError is oauthError for a failure that may already be addition's own.
func redeemError(err error) error {
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	return oauthError(err)
}

func commitError(err error) error {
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	return vaultError(err)
}

// reportConnect returns the stored account, with an error for any requested scope the provider withheld.
func reportConnect(t connectTarget, auth oauth.Authorization, result ConnectResult) (*ConnectResult, error) {
	if missing := missingScopes(auth.Scopes, result.Scopes); len(missing) > 0 {
		return &result, &Error{Code: "scopes-not-granted", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
			"the account was saved, but %s did not grant: %s; connect again and allow them on the consent screen",
			t.provider.ID, strings.Join(missing, " "))}
	}
	return &result, nil
}

// savedAccount is the stored alias. sameSubject is true when it was already bound to the
// consenting subject, the only case where its old credential is the same account's.
type savedAccount struct {
	account     vault.Account
	created     bool
	sameSubject bool
}

// saveAccount creates the alias, or updates it when the same subject re-consents with a fresh
// view of its scopes.
func saveAccount(ctx context.Context, tx *vault.Tx, t connectTarget, auth oauth.Authorization, r ConnectResult, subject string) (savedAccount, error) {
	existing, err := tx.GetAccount(ctx, r.Provider, r.Alias)
	if err := t.expect.check(existing, err); err != nil {
		return savedAccount{}, err
	}
	if err := notRevoking(ctx, tx, r.Provider, r.Alias); err != nil {
		return savedAccount{}, err
	}
	if err := notRevokingIdentity(ctx, tx, t.provider.IdentityRoot, subject, vault.Account{Provider: r.Provider, Alias: r.Alias}); err != nil {
		return savedAccount{}, err
	}
	if errors.Is(err, vault.ErrNotFound) {
		if t.delegate == nil && vault.ReservedAlias(r.Alias) {
			return savedAccount{}, reservedAlias()
		}
		acct, err := tx.CreateAccount(ctx, vault.Account{Provider: r.Provider, Alias: r.Alias, Identity: r.Identity, Subject: subject, Scopes: r.Scopes})
		return savedAccount{account: acct, created: true}, err
	}
	if err != nil {
		return savedAccount{}, err
	}
	if !matchesAccount(existing, subject, r.Identity) {
		return savedAccount{}, &Error{Code: "identity-mismatch", Exit: ExitUsage, Message: fmt.Sprintf(
			"%s:%s is %s, but the consent was given by another account (%s); nothing was changed. Connect that account under another alias",
			r.Provider, r.Alias, existing.Identity, r.Identity)}
	}
	if added := missingScopes(existing.Scopes, t.accountScopes); len(missingScopes(added, auth.Scopes)) > 0 {
		return savedAccount{}, &Error{Code: "stale-authorization", Exit: ExitUsage, Message: fmt.Sprintf(
			"%s:%s gained %s after this authorization started, and it did not ask for them; nothing was changed. Run `%s` again to authorize every scope",
			r.Provider, r.Alias, strings.Join(missingScopes(added, auth.Scopes), " "),
			reconnectCommand(t.provider, vault.Account{Provider: r.Provider, Alias: r.Alias}, vault.KindOAuth2))}
	}
	sameSubject := existing.Subject != "" && existing.Subject == subject
	existing.Identity, existing.Subject, existing.Scopes, existing.Status = r.Identity, subject, r.Scopes, vault.AccountActive
	acct, err := tx.UpdateAccount(ctx, existing)
	return savedAccount{account: acct, sameSubject: sameSubject}, err
}

// matchesAccount matches on the provider's stable subject; an account stored without one falls
// back to its display identity, and is then bound to the subject without keeping its credential.
func matchesAccount(existing vault.Account, subject, display string) bool {
	if existing.Subject != "" {
		return existing.Subject == subject
	}
	return existing.Identity == "" || existing.Identity == display
}

// oauthError maps engine failures to the exit codes: 2 for a bad paste or state, 4 for a provider
// refusal or an unusable 2xx, 5 for the network or a provider 5xx. Every message is addition's own.
func oauthError(err error) *Error {
	var authErr *oauth.AuthorizationError
	var provErr *oauth.ProviderError
	var netErr *oauth.NetworkError
	switch {
	case errors.Is(err, oauth.ErrBadRedirect):
		return &Error{Code: "bad-redirect", Message: err.Error(), Exit: ExitUsage}
	case errors.Is(err, oauth.ErrStateMismatch):
		return &Error{Code: "state-mismatch", Message: err.Error(), Exit: ExitUsage}
	case errors.As(err, &authErr):
		code := "authorization-error"
		if authErr.Code == "access_denied" {
			code = "access-denied"
		}
		return &Error{Code: code, Message: err.Error(), Exit: ExitUpstreamClient}
	case errors.As(err, &provErr):
		exit := ExitUpstreamClient
		if provErr.Status >= 500 {
			exit = ExitUpstreamServer
		}
		return &Error{Code: providerErrorCodes[provErr.Op], Message: err.Error(), Exit: exit}
	case errors.As(err, &netErr):
		return &Error{Code: "network", Message: err.Error(), Exit: ExitUpstreamServer}
	}
	return &Error{Code: "internal", Message: "the OAuth flow failed inside addition", Exit: ExitInternal}
}

var providerErrorCodes = map[string]string{
	oauth.OpExchange: "token-exchange-rejected",
	oauth.OpIdentity: "identity-rejected",
	oauth.OpRevoke:   "revoke-rejected",
}

// identityEcho refuses a grant whose identity repeated a token or the client secret in its stable subject,
// which, unlike a display name, cannot be scrubbed without changing whose account it is.
func identityEcho() *Error {
	return &Error{Code: "credential-echo", Exit: ExitUpstreamServer,
		Message: "the provider's identity response repeated a token or the client secret, so nothing was stored; connect again"}
}

func noRefreshToken(app, alias string) *Error {
	return &Error{Code: "no-refresh-token", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
		"the provider granted no refresh token, so the refresh token of %s:%s stays where it is; revoke the app's access at the provider and run the command again to get a fresh grant", app, alias)}
}

// pullBeforeConnect brings the alias's state up to date before a connect decides between a new account and
// a reconnect: an alias this device does not know always pulls, since another device may have made it.
func (s *Service) pullBeforeConnect(ctx context.Context, c *catalog.Catalog, st *vault.Store, app, alias string) {
	_, err := st.GetAccount(ctx, app, alias)
	s.syncBeforeRead(ctx, c, st, errors.Is(err, vault.ErrNotFound))
}

func purposeOf(t connectTarget) string {
	if t.needRefresh {
		return vault.PurposeHome
	}
	return ""
}
