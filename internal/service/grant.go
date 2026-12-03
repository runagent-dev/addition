package service

import (
	"context"
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// BrokerReader reads the broker's sealed records, from the store or inside a transaction.
type BrokerReader interface {
	BrokerValue(ctx context.Context, kind vault.BrokerKind, key string) (string, bool, error)
}

// Grant limits a command to what one broker client was granted: only those accounts exist for it.
type Grant struct {
	Client LoggedClient
	// Accounts are account record ids, so an alias removed and reused is not covered.
	Accounts []string
	// Live fails once the client's access has ended.
	Live func(ctx context.Context, r BrokerReader) error
}

func (g *Grant) permitExchange(ctx context.Context, tx *vault.Tx) error { return g.Live(ctx, tx) }

func remoteDenied() *Error {
	return &Error{Code: "remote-denied", Exit: ExitNeedsConnect, Message: "the broker refused this client: it was removed, its identity " +
		"expired or was used up, or the clocks of the two machines differ; ask for a new invite and run `addition remote login`"}
}

// notGranted is one text for every account outside a grant, whether or not it exists.
func notGranted() *Error {
	return &Error{Code: "not-granted", Exit: ExitPolicyDenied,
		Message: "this client's grant has no such account; `addition accounts list` shows what it may use"}
}

// watch ends a client's call, before a retry is sent, once its access has ended.
func (g *Grant) watch(s *Service, st *vault.Store, engine *proxy.Engine, tokens *proxy.TokenManager) {
	engine.Renewer = grantRenewer{TokenManager: tokens, live: func(ctx context.Context) error { return g.Live(ctx, st) }}
	engine.Sleep = func(ctx context.Context, d time.Duration) error {
		if err := s.sleep(ctx, d); err != nil {
			return err
		}
		return g.Live(ctx, st)
	}
}

type grantRenewer struct {
	*proxy.TokenManager
	live func(context.Context) error
}

func (r grantRenewer) Renew(ctx context.Context, rejected string) (string, error) {
	token, err := r.TokenManager.Renew(ctx, rejected)
	if err != nil {
		return "", err
	}
	return token, r.live(ctx)
}

// appFor resolves the app a call names; for a grant from the catalog alone, so the vault is never asked.
func (a *accountSession) appFor(ctx context.Context, f CallOptions) (*catalog.Provider, error) {
	if f.Grant != nil {
		return ResolveApp(a.catalog, f.App)
	}
	return a.app(ctx, f.App, f.Account)
}

func (a *accountSession) accountFor(ctx context.Context, provider *catalog.Provider, f CallOptions) (vault.Account, error) {
	if f.Grant != nil {
		return a.grantedCallAccount(ctx, f.Grant, provider.ID, f.Account)
	}
	return a.callAccount(ctx, provider, f.Account)
}

// granted lists the accounts a grant covers, as they are now.
func (a *accountSession) granted(ctx context.Context, g *Grant) ([]vault.Account, error) {
	accts, err := a.store.AccountsByRecord(ctx, g.Accounts)
	if err != nil {
		return nil, vaultError(err)
	}
	return slices.DeleteFunc(accts, func(acct vault.Account) bool { return !a.catalog.Connectable(acct.Provider) }), nil
}

// grantedCallAccount is callAccount among the granted accounts of app alone.
func (a *accountSession) grantedCallAccount(ctx context.Context, g *Grant, app, alias string) (vault.Account, error) {
	accts, err := a.granted(ctx, g)
	if err != nil {
		return vault.Account{}, err
	}
	accts = slices.DeleteFunc(accts, func(acct vault.Account) bool { return acct.Provider != app || alias != "" && acct.Alias != alias })
	if len(accts) == 0 {
		return vault.Account{}, notGranted()
	}
	if len(accts) > 1 {
		def, err := a.store.DefaultAccount(ctx, app)
		if err != nil && !errors.Is(err, vault.ErrNotFound) {
			return vault.Account{}, vaultError(err)
		}
		at := slices.IndexFunc(accts, func(acct vault.Account) bool { return acct.Alias == def })
		if at < 0 {
			return vault.Account{}, accountRequired(app, accts)
		}
		accts = accts[at : at+1]
	}
	return accts[0], a.refuseConflict(ctx, accts[0])
}

func accountRequired(app string, accts []vault.Account) *Error {
	aliases := make([]string, len(accts))
	for i, acct := range accts {
		aliases[i] = acct.Alias
	}
	return &Error{Code: "account-required", Exit: ExitUsage,
		Message: "several " + app + " accounts are granted (" + strings.Join(aliases, ", ") + "); pass -a <alias>"}
}

// grantedRef is the granted account an <app>:<alias> reference names.
func (a *accountSession) grantedRef(ctx context.Context, g *Grant, ref string) (vault.Account, error) {
	r, err := parseAccountRef(a.catalog, ref)
	if err != nil {
		return vault.Account{}, err
	}
	return a.grantedCallAccount(ctx, g, r.provider, r.alias)
}

// reachesOAuthEndpoint reports a target that is one of the provider's OAuth endpoints however its path is spelled.
func reachesOAuthEndpoint(p *catalog.Provider, target *url.URL) bool {
	if p.OAuth2 == nil {
		return false
	}
	normal := func(path string) string { return strings.TrimRight(strings.ToLower(asRouted(path)), "/") }
	return slices.ContainsFunc([]string{p.OAuth2.TokenURL, p.OAuth2.RevokeURL, p.OAuth2.AuthorizeURL}, func(endpoint string) bool {
		u, err := url.Parse(endpoint)
		return endpoint != "" && err == nil && strings.EqualFold(u.Hostname(), target.Hostname()) &&
			normal(u.EscapedPath()) == normal(target.EscapedPath())
	})
}

// Forward holds a forwarded call's output until it is sealed for the client: nothing is written anywhere.
type Forward struct {
	// Save keeps a 2xx body, of any type, for the client's -o file.
	Save   bool
	File   *brokerchan.File
	stdout boundedBuffer
}

// Stdout is what the call would have printed.
func (f *Forward) Stdout() []byte { return f.stdout.data }

func responseTooLarge() *Error {
	return &Error{Code: "response-too-large", Exit: ExitUsage,
		Message: "the response is over the 16 MiB a broker passes on; ask for less of it, or run the call on the broker"}
}

// boundedBuffer holds at most brokerchan.MaxResponseBody bytes; past that it holds nothing.
type boundedBuffer struct {
	data []byte
	over bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if b.over || len(b.data)+len(p) > brokerchan.MaxResponseBody {
		b.data, b.over = nil, true
		return 0, responseTooLarge()
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func (f *Forward) save(ctx context.Context, resp *proxy.Response, guard *proxy.EchoGuard) (*SavedFile, error) {
	contentType := resp.Header.Get("Content-Type")
	if guard.Leaks(contentType) {
		return nil, credentialEcho()
	}
	var body boundedBuffer
	if err := copyBody(ctx, &body, guard.Reader(resp.Body)); err != nil {
		return nil, err
	}
	f.File = &brokerchan.File{Status: resp.Status, ContentType: contentType, Body: body.data}
	return &SavedFile{Status: resp.Status, ContentType: contentType, Bytes: int64(len(body.data))}, nil
}

func (f *Forward) discard() {}

// withholdSecrets drops a forwarded response holding any credential this vault knows, not only the token sent.
func (l *callLog) withholdSecrets(ctx context.Context, f *Forward, failure *Error) *Error {
	secrets := l.secrets(ctx)
	parts := [][]byte{f.stdout.data}
	if f.File != nil {
		parts = append(parts, f.File.Body, []byte(f.File.ContentType))
	}
	clean := true
	for _, part := range parts {
		found, err := secrets.appearsIn(ctx, part)
		if err != nil {
			f.stdout.data, f.File = nil, nil
			return interrupted() // not checked to the end, so nothing is passed on
		}
		clean = clean && !found
	}
	if clean && !l.unsure {
		return failure
	}
	f.stdout.data, f.File = nil, nil
	if l.unsure {
		return &Error{Code: "vault", Exit: ExitInternal, Message: "the response could not be checked for credentials and was withheld"}
	}
	return credentialEcho()
}
