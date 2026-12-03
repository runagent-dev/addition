package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/vault"
)

type accountRef struct{ provider, alias string }

// parseAccountRef reads <app>:<alias>, where the app is a provider id or toolkit command.
func parseAccountRef(c *catalog.Catalog, ref string) (accountRef, error) {
	name, alias, ok := strings.Cut(ref, ":")
	if !ok || name == "" || alias == "" {
		return accountRef{}, usageError("an account is <app>:<alias>, e.g. gmail:work")
	}
	p, found := lookupProvider(c, name)
	if !found {
		return accountRef{}, &Error{Code: "unknown-provider", Message: "unknown provider (see `addition providers`)", Exit: ExitUsage}
	}
	return accountRef{provider: p.ID, alias: alias}, nil
}

func notConnected(ref accountRef) *Error {
	alias := ref.alias
	if vault.LooksLikeCredential(alias) {
		alias = "<alias>" // a token typed where an alias belongs is never repeated
	}
	return &Error{Code: "not-connected", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
		"no account %s:%s; connect it with `addition connect %s --as %s`", ref.provider, alias, ref.provider, alias)}
}

// accountSession is a loaded catalog and open vault for the account commands.
type accountSession struct {
	catalog *catalog.Catalog
	store   *vault.Store
	// clients caches the stored OAuth clients by identity root, read on first need.
	clients map[string]vault.OAuthClient
	// pullOnce pulls from the sync mailbox, once per session, when an alias is not found; nil without sync.
	pullOnce func(context.Context) bool
}

func (s *Service) openAccountSession(ctx context.Context) (*accountSession, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	s.syncBeforeRead(ctx, c, st, false)
	pulled := false
	pull := func(ctx context.Context) bool {
		if pulled {
			return false
		}
		pulled = true
		return s.syncBeforeRead(ctx, c, st, true)
	}
	return &accountSession{catalog: c, store: st, pullOnce: pull}, nil
}

// openReadingSession is an account session on a read-only vault, which never syncs.
func (s *Service) openReadingSession(ctx context.Context) (*accountSession, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openForReading(ctx)
	if err != nil {
		return nil, err
	}
	return &accountSession{catalog: c, store: st}, nil
}

// getAccount reads provider:alias, pulling from the mailbox once when it is unknown here.
func (a *accountSession) getAccount(ctx context.Context, provider, alias string) (vault.Account, error) {
	acct, err := a.store.GetAccount(ctx, provider, alias)
	if errors.Is(err, vault.ErrNotFound) && a.pullOnce != nil && a.pullOnce(ctx) {
		acct, err = a.store.GetAccount(ctx, provider, alias)
	}
	return acct, err
}

// account loads the app account a reference names. An account stored under an identity root, as
// before apps were separate connections, is a legacy-account error.
func (a *accountSession) account(ctx context.Context, ref string) (vault.Account, error) {
	acct, err := a.storedAccount(ctx, ref)
	if err != nil {
		return vault.Account{}, err
	}
	if !a.catalog.Connectable(acct.Provider) {
		return vault.Account{}, legacyAccountError(a.catalog, acct)
	}
	return acct, nil
}

// storedAccount loads the account a reference names, legacy or not.
func (a *accountSession) storedAccount(ctx context.Context, ref string) (vault.Account, error) {
	r, err := parseAccountRef(a.catalog, ref)
	if err != nil {
		return vault.Account{}, err
	}
	acct, err := a.getAccount(ctx, r.provider, r.alias)
	if errors.Is(err, vault.ErrNotFound) {
		return vault.Account{}, a.missingAccount(r)
	}
	if err != nil {
		return vault.Account{}, vaultError(err)
	}
	return acct, a.refuseConflict(ctx, acct)
}

// inConflict reports whether the account's alias is in conflict; an unreadable conflict list counts as one,
// so a credential is never sent on a guess.
func (a *accountSession) inConflict(ctx context.Context, acct vault.Account) bool {
	conflict, err := a.store.AliasInConflict(ctx, acct.Provider, acct.Alias)
	return err != nil || conflict
}

// refuseConflict refuses an alias that an account from another device also claims (§5.2 of docs/sync-plan.md).
func (a *accountSession) refuseConflict(ctx context.Context, acct vault.Account) error {
	conflict, err := a.store.AliasInConflict(ctx, acct.Provider, acct.Alias)
	if err != nil {
		return vaultError(err)
	}
	if conflict {
		return aliasConflict(acct.Provider, acct.Alias)
	}
	return nil
}

func aliasConflict(provider, alias string) *Error {
	return &Error{Code: "alias-conflict", Exit: ExitUsage, Message: fmt.Sprintf(
		"%s:%s was created on two devices while they were apart, so it names two accounts; nothing was used. Run `addition sync pick` to choose one",
		provider, alias)}
}

func (a *accountSession) missingAccount(r accountRef) *Error {
	if p, ok := a.catalog.Provider(r.provider); ok && !a.catalog.Connectable(p.ID) {
		return notAnApp(a.catalog, p)
	}
	return notConnected(r)
}

// credential returns the account's credential; ok is false when it has none.
func (a *accountSession) credential(ctx context.Context, acct vault.Account) (vault.Credential, bool, error) {
	cred, err := a.store.GetCredential(ctx, acct.ID)
	if errors.Is(err, vault.ErrNotFound) {
		return vault.Credential{}, false, nil
	}
	if err != nil {
		return vault.Credential{}, false, vaultError(err)
	}
	return cred, true, nil
}

// AccountListing is one connected account as `accounts list` and `accounts show` report it.
type AccountListing struct {
	Provider        string     `json:"provider"`
	Alias           string     `json:"alias"`
	Identity        string     `json:"identity"`
	Method          string     `json:"method"`
	Scopes          []string   `json:"scopes"`
	ScopesReady     bool       `json:"scopes_ready"`
	MissingScopes   []string   `json:"missing_scopes"`
	Status          string     `json:"status"`
	ExpiresAt       *time.Time `json:"expires_at"`
	HasRefreshToken bool       `json:"has_refresh_token"`
	Default         bool       `json:"default"`
	CreatedAt       time.Time  `json:"created_at"`
	UpdatedAt       time.Time  `json:"updated_at"`
}

// credentialKind is how the credential was obtained, or "" for an account that has none.
func credentialKind(cred vault.Credential, found bool) string {
	if !found {
		return ""
	}
	return cred.Kind
}

func expiryOf(cred vault.Credential) *time.Time {
	if cred.ExpiresAt.IsZero() {
		return nil
	}
	return &cred.ExpiresAt
}

func (a *accountSession) listing(ctx context.Context, acct vault.Account) (AccountListing, error) {
	cred, found, err := a.credential(ctx, acct)
	if err != nil {
		return AccountListing{}, err
	}
	def, err := a.store.DefaultAccount(ctx, acct.Provider)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return AccountListing{}, vaultError(err)
	}
	ready, missing := readiness(a.catalog, acct, credentialKind(cred, found))
	return AccountListing{
		Provider: acct.Provider, Alias: acct.Alias, Identity: acct.Identity, Method: credentialKind(cred, found),
		Scopes: acct.Scopes, Status: a.statusOf(ctx, acct, cred, found),
		ScopesReady: ready, MissingScopes: missing,
		ExpiresAt: expiryOf(cred), HasRefreshToken: cred.RefreshToken != "", Default: def == acct.Alias,
		CreatedAt: acct.CreatedAt, UpdatedAt: acct.UpdatedAt,
	}, nil
}

// statusOf is the account's stored status, or legacy for one that predates per-app connections. A credential
// whose refresh token was issued by a client the root no longer holds is needs-reauth already: no call can use it.
func (a *accountSession) statusOf(ctx context.Context, acct vault.Account, cred vault.Credential, found bool) string {
	if !a.catalog.Connectable(acct.Provider) {
		return statusLegacy
	}
	if acct.Status == vault.AccountActive && found && a.issuerReplaced(ctx, acct, cred) {
		return vault.AccountNeedsReauth
	}
	return acct.Status
}

// issuerReplaced reports whether cred's stamped refresh token came from a client other than the root's current
// one, or the root has no client at all; an unreadable client list counts as replaced.
func (a *accountSession) issuerReplaced(ctx context.Context, acct vault.Account, cred vault.Credential) bool {
	if cred.Kind == vault.KindAPIKey || cred.RefreshToken == "" || cred.IssuerClientID == "" {
		return false
	}
	if a.clients == nil {
		clients, err := a.store.ListOAuthClients(ctx)
		if err != nil {
			return true
		}
		a.clients = map[string]vault.OAuthClient{}
		for _, c := range clients {
			a.clients[c.Provider] = c
		}
	}
	root := acct.Provider
	if p, ok := a.catalog.Provider(acct.Provider); ok {
		root = p.IdentityRoot
	}
	client, ok := a.clients[root]
	return !ok || client.ClientID != cred.IssuerClientID
}

const statusLegacy = "legacy"

// ListAccounts lists every connected account.
func (s *Service) ListAccounts(ctx context.Context) ([]AccountListing, error) {
	open := s.openAccountSession
	if s.d.ReadOnly {
		open = s.openReadingSession
	}
	a, err := open(ctx)
	if err != nil {
		return nil, err
	}
	defer a.store.Close()
	accts, err := a.store.ListAccounts(ctx, "")
	if err != nil {
		return nil, vaultError(err)
	}
	return a.listings(ctx, accts)
}

func (a *accountSession) listings(ctx context.Context, accts []vault.Account) ([]AccountListing, error) {
	rows := []AccountListing{}
	for _, acct := range accts {
		row, err := a.listing(ctx, acct)
		if err != nil {
			return nil, err
		}
		rows = append(rows, row)
	}
	return rows, nil
}

// ListGranted is ListAccounts over a broker client's grant.
func (s *Service) ListGranted(ctx context.Context, g *Grant) ([]AccountListing, error) {
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return nil, err
	}
	defer a.store.Close()
	accts, err := a.granted(ctx, g)
	if err != nil {
		return nil, err
	}
	return a.listings(ctx, accts)
}

// ShowGranted is ShowAccount within a broker client's grant.
func (s *Service) ShowGranted(ctx context.Context, g *Grant, ref string) (AccountListing, error) {
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return AccountListing{}, err
	}
	defer a.store.Close()
	acct, err := a.grantedRef(ctx, g, ref)
	if err != nil {
		return AccountListing{}, err
	}
	return a.listing(ctx, acct)
}

// ShowAccount reports the account ref names, as <app>:<alias>.
func (s *Service) ShowAccount(ctx context.Context, ref string) (AccountListing, error) {
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return AccountListing{}, err
	}
	defer a.store.Close()
	acct, err := a.account(ctx, ref)
	if err != nil {
		return AccountListing{}, err
	}
	return a.listing(ctx, acct)
}

// DefaultAccount is the account a call uses when it names none for its app.
type DefaultAccount struct {
	Default  string `json:"default"`
	Provider string `json:"provider"`
}

// SetDefaultAccount makes ref the account a call uses when it names none for its app.
func (s *Service) SetDefaultAccount(ctx context.Context, ref string) (DefaultAccount, error) {
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return DefaultAccount{}, err
	}
	defer a.store.Close()
	acct, err := a.account(ctx, ref)
	if err != nil {
		return DefaultAccount{}, err
	}
	if err := a.store.SetDefaultAccount(ctx, acct.Provider, acct.Alias); err != nil {
		return DefaultAccount{}, vaultError(err)
	}
	return DefaultAccount{Provider: acct.Provider, Default: acct.Alias}, nil
}
