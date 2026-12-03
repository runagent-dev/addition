package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/vault"
)

// RevokeOutcome is what asking the provider to revoke a token came to.
type RevokeOutcome struct {
	Attempted bool   `json:"attempted"`
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
}

// RemoveResult reports a removed account and what its revocation reached.
type RemoveResult struct {
	Provider        string        `json:"provider"`
	Alias           string        `json:"alias"`
	Removed         bool          `json:"removed"`
	Revoke          RevokeOutcome `json:"revoke"`
	Revoked         bool          `json:"revoked"`
	AlsoInvalidated []string      `json:"also_invalidated"`
	// UnverifiedIssuer lists the invalidated accounts whose issuing client is not recorded, so the revocation
	// may not have reached them.
	UnverifiedIssuer []string `json:"unverified_issuer"`
}

// RemoveOptions are the flags of `accounts remove`.
type RemoveOptions struct {
	Revoke      bool
	AndSiblings bool
	// RequireRevoke keeps the account when the provider did not confirm the revocation.
	RequireRevoke bool
}

// RemoveAccount deletes the account ref names, revoking its token first when asked.
func (s *Service) RemoveAccount(ctx context.Context, ref string, f RemoveOptions) (RemoveResult, error) {
	if f.AndSiblings && !f.Revoke {
		return RemoveResult{}, usageError("--and-siblings only applies together with --revoke")
	}
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return RemoveResult{}, err
	}
	defer a.store.Close()
	selected, err := a.storedAccount(ctx, ref)
	if err != nil {
		return RemoveResult{}, err
	}
	// The account, its connection and the credential any revocation sends are read together, so a reconnect
	// after this point can only make the commit refuse, never have its new token revoked.
	acct, cred, hasCred, err := a.store.AccountWithCredential(ctx, selected.Provider, selected.Alias)
	if errors.Is(err, vault.ErrNotFound) {
		return RemoveResult{}, a.missingAccount(accountRef{provider: selected.Provider, alias: selected.Alias})
	}
	if err != nil {
		return RemoveResult{}, vaultError(err)
	}
	if s.d.AfterRemoveSelection != nil {
		s.d.AfterRemoveSelection()
	}
	var siblings []vault.Account
	revokedIssuer := ""
	outcome := RevokeOutcome{}
	if f.Revoke {
		// The siblings and the revocation both come from the one read of the credential above.
		revokedIssuer = cred.IssuerClientID
		if siblings, err = a.grantSiblings(ctx, acct, cred, hasCred); err != nil {
			return RemoveResult{}, err
		}
		if len(siblings) > 0 && !f.AndSiblings {
			return RemoveResult{}, a.revokeAffectsOthers(acct, siblings)
		}
		if s.d.AfterSiblingSelection != nil {
			s.d.AfterSiblingSelection()
		}
		outcome = a.revoke(ctx, s, acct, cred, hasCred)
		if f.RequireRevoke && !outcome.OK {
			return RemoveResult{}, &Error{Code: "revoke-failed", Exit: ExitUpstreamServer, Message: fmt.Sprintf(
				"the provider did not confirm revoking %s (%s), so it was kept; try again, or revoke it on the provider's page",
				accountName(acct), outcome.Error)}
		}
	}
	invalidated := []vault.Account{}
	if outcome.OK {
		invalidated = siblings
	}
	var marked []string
	if s.d.BeforeRemoveCommit != nil {
		s.d.BeforeRemoveCommit()
	}
	err = a.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		marked = nil
		if current, err := tx.GetAccount(ctx, acct.Provider, acct.Alias); err != nil || current.RecordID != acct.RecordID || current.ConnectionID != acct.ConnectionID {
			return &Error{Code: "account-changed", Exit: ExitUsage, Message: fmt.Sprintf(
				"%s changed while it was being removed (reconnected or replaced), so nothing was removed; check it and repeat the command", accountName(acct))}
		}
		if err := tx.Audit(ctx, vault.RevokeEvent{AccountID: acct.ID}); err != nil {
			return err
		}
		if err := tx.RemoveAccount(ctx, acct.Provider, acct.Alias); err != nil {
			return err
		}
		for _, sibling := range invalidated {
			if done, err := markNeedsReauth(ctx, tx, sibling); err != nil {
				return err
			} else if done {
				marked = append(marked, accountName(sibling))
			}
		}
		return nil
	})
	if err != nil {
		return RemoveResult{}, commitError(err)
	}
	var unverified []string
	for _, sibling := range invalidated {
		if slices.Contains(marked, accountName(sibling)) && a.issuerUnknown(ctx, sibling, revokedIssuer) {
			unverified = append(unverified, accountName(sibling))
		}
	}
	return RemoveResult{
		Provider: acct.Provider, Alias: acct.Alias, Removed: true, Revoke: outcome, Revoked: outcome.OK, AlsoInvalidated: nonNilStrings(marked),
		UnverifiedIssuer: nonNilStrings(unverified),
	}, nil
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func accountName(acct vault.Account) string { return acct.Provider + ":" + acct.Alias }

// markNeedsReauth records that acct's grant is gone and audits it. It reports false, changing nothing, if the
// account was removed or reconnected since it was chosen: the new connection was not revoked.
func markNeedsReauth(ctx context.Context, tx *vault.Tx, acct vault.Account) (bool, error) {
	if cred, err := tx.GetCredential(ctx, acct.ID); err == nil && cred.Kind == vault.KindAPIKey {
		return false, nil
	} else if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return false, err
	}
	marked, err := tx.MarkNeedsReauth(ctx, acct)
	if err != nil || !marked {
		return false, err
	}
	return true, tx.Audit(ctx, vault.RevokeEvent{AccountID: acct.ID})
}

// grantSiblings lists the other accounts a revocation of acct reaches: where the provider revokes a
// whole grant, those under the same identity root that belong to the same identity.
func (a *accountSession) grantSiblings(ctx context.Context, acct vault.Account, cred vault.Credential, hasCred bool) ([]vault.Account, error) {
	provider, ok := a.catalog.Provider(acct.Provider)
	if !ok || provider.OAuth2 == nil || !provider.OAuth2.RevokesGrant() || hasCred && cred.Kind == vault.KindAPIKey {
		return nil, nil
	}
	all, err := a.store.ListAccounts(ctx, "")
	if err != nil {
		return nil, vaultError(err)
	}
	var siblings []vault.Account
	for _, other := range all {
		otherProvider, known := a.catalog.Provider(other.Provider)
		if other.ID != acct.ID && known && otherProvider.IdentityRoot == provider.IdentityRoot && sameIdentity(acct, other) &&
			a.holdsGrant(ctx, other) {
			siblings = append(siblings, other)
		}
	}
	return siblings, nil
}

// holdsGrant reports whether revoking a grant can reach the account: not if its credential is a token the
// user created, which is a separate credential at the provider.
func (a *accountSession) holdsGrant(ctx context.Context, acct vault.Account) bool {
	cred, found, err := a.credential(ctx, acct)
	return err != nil || !found || cred.Kind != vault.KindAPIKey
}

// issuerUnknown reports whether other's grant is not known to come from the revoked credential's client: either
// lacks a stamp, or they differ. Google revokes across the clients of one Cloud project, so it is still marked.
func (a *accountSession) issuerUnknown(ctx context.Context, other vault.Account, issuer string) bool {
	cred, found, err := a.credential(ctx, other)
	return issuer == "" || err != nil || !found || cred.IssuerClientID != issuer
}

// sameIdentity compares stable subjects; when either account lacks one it falls back to the display identity.
func sameIdentity(a, b vault.Account) bool {
	if a.Subject != "" && b.Subject != "" {
		return a.Subject == b.Subject
	}
	return a.Identity != "" && a.Identity == b.Identity
}

func (a *accountSession) revokeAffectsOthers(acct vault.Account, siblings []vault.Account) error {
	names := make([]string, 0, len(siblings))
	for _, sibling := range siblings {
		names = append(names, accountName(sibling))
	}
	provider, _ := a.catalog.Provider(acct.Provider)
	root, _ := a.catalog.Provider(provider.IdentityRoot)
	return &Error{Code: "revoke-affects-other-apps", Exit: ExitUsage, Message: fmt.Sprintf(
		"revoking %s also revokes every %s token this user got through the same OAuth client, so it would break: %s. "+
			"Nothing was changed. Remove without --revoke to keep them, or add --and-siblings to revoke the grant and mark them needs-reauth",
		accountName(acct), root.Name, strings.Join(names, ", "))}
}

// revoke asks the provider to drop the grant, preferring the refresh token, which revokes the whole grant at Google.
func (a *accountSession) revoke(ctx context.Context, s *Service, acct vault.Account, cred vault.Credential, found bool) RevokeOutcome {
	out := RevokeOutcome{Attempted: true}
	provider, ok := a.catalog.Provider(acct.Provider)
	if !ok {
		out.Error = "the provider is no longer in the catalog"
		return out
	}
	if !found {
		out.Error = "the account has no stored token to revoke"
		return out
	}
	if cred.Kind == vault.KindAPIKey {
		return RevokeOutcome{Error: "addition cannot revoke an API token: revoke it where you created it; nothing was sent"}
	}
	if provider.OAuth2 == nil {
		out.Error = "the provider no longer supports OAuth"
		return out
	}
	token := provider.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken)
	if token == "" {
		out.Error = "the provider's revoke endpoint does not take any token this account holds; revoke it on the provider's page"
		return out
	}
	if err := oauth.Revoke(ctx, s.d.HTTPClient, provider, token); err != nil {
		out.Error = err.Error()
		return out
	}
	out.OK = true
	return out
}
