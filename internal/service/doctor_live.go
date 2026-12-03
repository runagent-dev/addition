package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	probeAPIDisabled = "api-disabled"
	probeForbidden   = "forbidden"
	probeUnavailable = "unavailable"

	reasonServiceDisabled = "SERVICE_DISABLED"
	maxProbeErrorBody     = 64 << 10
)

// DefaultProbeTimeout bounds one probe request and its error body. A token refresh the probe starts is not
// cut short (CLAUDE.md §6.6: once the exchange starts, it and its commit finish), so a probe may take
// up to this plus the token endpoint's own timeout.
const DefaultProbeTimeout = 15 * time.Second

// liveChecks probes each healthy account's app once; the rest are skipped.
func (a *accountSession) liveChecks(ctx context.Context, s *Service, notices io.Writer, accts checkedAccounts) ([]DoctorCheck, error) {
	var checks []DoctorCheck
	for _, acct := range accts.all {
		id := "live:" + acct.Provider + ":" + acct.Alias
		provider, found := a.catalog.Provider(acct.Provider)
		switch {
		case !slices.ContainsFunc(accts.healthy, func(h vault.Account) bool { return h.ID == acct.ID }) || !found:
			checks = append(checks, DoctorCheck{ID: id, Status: checkSkip, Summary: "not probed: the account needs attention first"})
		case a.inConflict(ctx, acct):
			checks = append(checks, DoctorCheck{ID: id, Status: checkFail, Code: "alias-conflict", Fix: "addition sync pick",
				Summary: "not probed: two devices created this alias while apart, so it names two accounts"})
		default:
			check, err := a.probe(ctx, s, notices, provider, acct)
			if err != nil {
				return nil, err
			}
			check.ID = id
			checks = append(checks, check)
		}
	}
	return checks, nil
}

// probe sends the app's probe request through the same path as `addition call` and classifies the answer.
func (a *accountSession) probe(ctx context.Context, s *Service, notices io.Writer, provider *catalog.Provider, acct vault.Account) (DoctorCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, s.d.ProbeTimeout)
	defer cancel()
	held := &heldValues{}
	collect := func() { held.collect(context.WithoutCancel(ctx), a, acct, provider) }
	collect()
	tokens := &proxy.TokenManager{Store: a.store, Client: s.d.HTTPClient, Provider: provider, Account: acct, Now: s.now}
	if s.d.BeforeLiveToken != nil {
		s.d.BeforeLiveToken()
	}
	token, err := tokens.Access(ctx)
	collect()
	kind := tokens.AuthMethod()
	if kind == "" {
		kind = a.kindOf(ctx, acct) // only for the hint: nothing was read
	}
	if err != nil {
		return probeFailure(provider, acct, kind, err)
	}
	path := probePathFor(provider, kind)
	if path == "" {
		return DoctorCheck{Status: checkSkip, Summary: "this app defines no probe request"}, nil
	}
	target, err := proxy.ResolveURL(provider.API, path, nil)
	if err != nil {
		return DoctorCheck{}, callRequestError(err)
	}
	engine := &proxy.Engine{
		Client: s.d.HTTPClient, API: provider.API, AuthMethod: tokens.AuthMethod(), AllowCleartext: s.d.LoopbackProviders,
		Renewer: collectingRenewer{tokens: tokens, collect: collect}, Now: s.now, Sleep: s.d.Sleep,
	}
	header := http.Header{"User-Agent": {s.userAgent()}}
	resp, err := engine.Do(ctx, proxy.Request{Method: http.MethodGet, URL: target, Header: header}, token)
	if err != nil {
		if attempted, sent := errors.AsType[*proxy.Attempted](err); sent {
			s.recordCall(ctx, notices, a.store, acct, http.MethodGet, attempted.Status)
		}
		return probeFailure(provider, acct, kind, err)
	}
	defer resp.Body.Close()
	s.recordCall(ctx, notices, a.store, acct, http.MethodGet, resp.Status)
	verdict := probeVerdict(provider, acct, kind, resp, *held)
	if verdict.Code == probeForbidden && ctx.Err() != nil {
		return unavailableVerdict("the API did not finish answering in time, so the account could not be checked"), nil
	}
	return verdict, nil
}

// probePathFor is the app's probe request; a token account falls back to the identity path it was verified with.
func probePathFor(provider *catalog.Provider, kind string) string {
	if provider.API.ProbePath == "" && kind == vault.KindAPIKey && provider.APIKey != nil && provider.APIKey.Identity != nil {
		return provider.APIKey.Identity.Path
	}
	return provider.API.ProbePath
}

// kindOf is how the account's credential was obtained; an account without one counts as OAuth.
func (a *accountSession) kindOf(ctx context.Context, acct vault.Account) string {
	if cred, found, err := a.credential(ctx, acct); err == nil && found {
		return cred.Kind
	}
	return vault.KindOAuth2
}

// collectingRenewer notes the vault's secrets after every renewal, so each refresh token a probe rotates through is held.
type collectingRenewer struct {
	tokens  *proxy.TokenManager
	collect func()
}

func (r collectingRenewer) AuthMethod() string { return r.tokens.AuthMethod() }

func (r collectingRenewer) Renew(ctx context.Context, rejected string) (string, error) {
	token, err := r.tokens.Renew(ctx, rejected)
	r.collect()
	return token, err
}

// heldValues are what a probe's response must never repeat: every refresh and access token the account
// held at any point of the probe, and the OAuth client secret.
type heldValues struct {
	secrets  []string
	clientID string
}

func (h *heldValues) collect(ctx context.Context, a *accountSession, acct vault.Account, provider *catalog.Provider) {
	if cred, found, err := a.credential(ctx, acct); err == nil && found {
		h.secrets = append(h.secrets, nonEmpty(cred.RefreshToken, cred.AccessToken)...)
	}
	if client, err := a.store.GetOAuthClient(ctx, provider.IdentityRoot); err == nil {
		h.secrets = append(h.secrets, nonEmpty(client.ClientSecret)...)
		h.clientID = client.ClientID
	}
}

func nonEmpty(values ...string) []string {
	return slices.DeleteFunc(slices.Clone(values), func(v string) bool { return v == "" })
}

func probeVerdict(provider *catalog.Provider, acct vault.Account, kind string, resp *proxy.Response, held heldValues) DoctorCheck {
	switch {
	case resp.Status >= 200 && resp.Status <= 299:
		return DoctorCheck{Status: checkOK, Code: checkOK, Summary: fmt.Sprintf("the API accepted the account's token (HTTP %d)", resp.Status)}
	case resp.Status == http.StatusUnauthorized:
		return probeNeedsReauth(provider, acct, kind, "the API rejected the account's token (HTTP 401)")
	case resp.Status == http.StatusForbidden:
		return forbiddenVerdict(provider, acct, kind, resp, held)
	}
	return unavailableVerdict(fmt.Sprintf("the API answered HTTP %d, so the account could not be checked", resp.Status))
}

func probeNeedsReauth(provider *catalog.Provider, acct vault.Account, kind, summary string) DoctorCheck {
	return DoctorCheck{Status: checkFail, Code: codeNeedsReauth, Summary: summary, Fix: reconnectCommand(provider, acct, kind)}
}

func unavailableVerdict(summary string) DoctorCheck {
	return DoctorCheck{Status: checkWarn, Code: probeUnavailable, Summary: summary}
}

func forbiddenVerdict(provider *catalog.Provider, acct vault.Account, kind string, resp *proxy.Response, held heldValues) DoctorCheck {
	api := provider.API
	disabled, err := serviceDisabled(resp, held.secrets)
	if err != nil && !errors.Is(err, proxy.ErrCredentialEcho) {
		return unavailableVerdict("the API did not finish answering, so the account could not be checked")
	}
	if disabled && api.Service != "" {
		return DoctorCheck{
			Status: checkFail, Code: probeAPIDisabled, Fix: "enable " + api.Service + " in the Cloud project", Hint: activationURL(api.Service, held.clientID),
			Summary: "the " + api.Service + " API is not enabled in the OAuth client's Cloud project",
		}
	}
	return DoctorCheck{Status: checkFail, Code: probeForbidden, Fix: reconnectCommand(provider, acct, kind), Summary: "the API refused the account (HTTP 403)"}
}

type errorDetail struct {
	Reason string `json:"reason"`
}

type errorDetails struct {
	Error struct {
		Details []errorDetail `json:"details"`
	} `json:"error"`
}

// serviceDisabled reports only whether a Google error's reason is SERVICE_DISABLED; no other value of
// the body is used or printed. The body is withheld, as if it had no such reason, when it repeats a
// token or secret in any form, raw or JSON-escaped. A non-nil err means the body could not be read.
func serviceDisabled(resp *proxy.Response, secrets []string) (bool, error) {
	if hasContentCoding(resp.Header) {
		return false, nil
	}
	guard := proxy.NewEchoGuard(append(slices.Clone(resp.Tokens), secrets...))
	inspected := io.LimitReader(resp.Body, maxProbeErrorBody+int64(guard.Lookahead()))
	data, err := io.ReadAll(io.LimitReader(guard.Reader(inspected), maxProbeErrorBody))
	if err != nil {
		return false, err
	}
	var body errorDetails
	if !trustedJSON(data, guard) || json.Unmarshal(data, &body) != nil {
		return false, nil
	}
	return slices.ContainsFunc(body.Error.Details, func(detail errorDetail) bool { return detail.Reason == reasonServiceDisabled }), nil
}

// trustedJSON reports whether data is exactly one well-formed JSON value in which no key or string, at
// any depth and including repeated members, repeats a guarded secret, and no object repeats a key
// (a decoder keeps only the last repeat, which would hide the first from every later check).
func trustedJSON(data []byte, guard *proxy.EchoGuard) bool {
	type frame struct {
		object  bool
		keyNext bool
		keys    map[string]bool
	}
	var stack []frame
	finished := false
	valueDone := func() {
		if len(stack) == 0 {
			finished = true
		} else if top := &stack[len(stack)-1]; top.object {
			top.keyNext = true
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return finished && len(stack) == 0
		}
		if err != nil || finished {
			return false
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, frame{object: true, keyNext: true, keys: map[string]bool{}})
			case '[':
				stack = append(stack, frame{})
			default:
				stack = stack[:len(stack)-1]
				valueDone()
			}
		case string:
			if guard.Leaks(t) {
				return false
			}
			if top := len(stack) - 1; top >= 0 && stack[top].object && stack[top].keyNext {
				if stack[top].keys[t] {
					return false
				}
				stack[top].keys[t], stack[top].keyNext = true, false
				continue
			}
			valueDone()
		default:
			valueDone()
		}
	}
}

// probeFailure classifies a failure before or while sending the probe; only addition's own errors and codes leave.
func probeFailure(provider *catalog.Provider, acct vault.Account, kind string, err error) (DoctorCheck, error) {
	var refused *oauth.ProviderError
	var tokenNet *oauth.NetworkError
	var apiNet *proxy.NetworkError
	switch {
	case errors.Is(err, context.Canceled):
		return DoctorCheck{}, interrupted()
	case errors.Is(err, context.DeadlineExceeded):
		return unavailableVerdict("the API did not answer in time, so the account could not be checked"), nil
	case errors.Is(err, proxy.ErrTokenRejected):
		return probeNeedsReauth(provider, acct, vault.KindAPIKey, "the API rejected the account's token; it must be replaced"), nil
	case errors.Is(err, proxy.ErrClientChanged):
		return DoctorCheck{Status: checkFail, Code: "client-changed", Fix: reconnectCommand(provider, acct, kind),
			Summary: "the account was connected with an OAuth client that has since been replaced; it must be reconnected"}, nil
	case errors.Is(err, proxy.ErrNeedsReauth), errors.Is(err, proxy.ErrNoRefreshToken), errors.Is(err, proxy.ErrNoCredential):
		return probeNeedsReauth(provider, acct, kind, "the account's tokens cannot be refreshed; it must be reconnected"), nil
	case errors.Is(err, proxy.ErrNoOAuthClient):
		return DoctorCheck{Status: checkSkip, Summary: "not probed: no OAuth client is stored to refresh the token"}, nil
	case errors.Is(err, proxy.ErrRevocationInProgress):
		return DoctorCheck{Status: checkSkip, Summary: "not probed: `addition sync rotate` is revoking this account"}, nil
	case errors.As(err, &refused) && refused.Status < 500:
		return probeNeedsReauth(provider, acct, kind, "the provider refused to refresh the account's token"), nil
	case errors.As(err, &refused), errors.As(err, &tokenNet), errors.As(err, &apiNet), errors.Is(err, proxy.ErrAccountChanged):
		return unavailableVerdict("the provider could not be reached, so the account could not be checked"), nil
	}
	if reqErr, ok := errors.AsType[*proxy.RequestError](err); ok {
		return DoctorCheck{}, callRequestError(reqErr)
	}
	return DoctorCheck{}, vaultError(err)
}
