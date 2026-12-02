package proxy_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

func stamped(issuer string) vault.Credential {
	cred := expiringIn(-time.Minute)
	cred.IssuerClientID = issuer
	cred.RefreshPortable = true
	return cred
}

func TestAStampedCredentialIsNotRefreshedWithAnotherClient(t *testing.T) {
	f := newVaultFixture(t, stamped("old-client.apps.example"))

	_, err := f.manager(f.store).Access(context.Background())

	if !errors.Is(err, proxy.ErrClientChanged) || !errors.Is(err, proxy.ErrNeedsReauth) {
		t.Fatalf("err = %v, want ErrClientChanged, a kind of ErrNeedsReauth", err)
	}
	if hits := f.endpoint.hits.Load(); hits != 0 {
		t.Errorf("the token endpoint saw %d requests; a credential is never refreshed with a client that did not issue it", hits)
	}
	if f.status() != vault.AccountNeedsReauth {
		t.Errorf("status = %q, want needs-reauth", f.status())
	}
	if got := f.auditDetails("refresh"); len(got) != 1 || got[0] != `{"outcome":"needs-reauth"}` {
		t.Errorf("refresh audit rows = %v", got)
	}
	if strings.Contains(err.Error(), oldRefresh) || strings.Contains(err.Error(), clientSecret) {
		t.Errorf("the error repeats a secret: %v", err)
	}
	if _, err := f.manager(f.open()).Access(context.Background()); !errors.Is(err, proxy.ErrClientChanged) {
		t.Errorf("a later Access err = %v, want the same reason", err)
	}
	if f.endpoint.hits.Load() != 0 {
		t.Error("a later Access refreshed")
	}
}

func TestAStampedCredentialRefreshesWithItsOwnClient(t *testing.T) {
	f := newVaultFixture(t, stamped(clientID))

	got, err := f.manager(f.store).Access(context.Background())

	if err != nil || got != newAccess || f.endpoint.hits.Load() != 1 {
		t.Errorf("Access = %q, %v with %d hits; want one refresh", got, err, f.endpoint.hits.Load())
	}
	if cred := f.credential(); cred.IssuerClientID != clientID {
		t.Errorf("stamp = %q, want it kept", cred.IssuerClientID)
	}
}

func TestAnUnstampedCredentialIsStampedByItsNextRefresh(t *testing.T) {
	f := newVaultFixture(t, expiringIn(-time.Minute))
	opsBefore, _ := f.store.Ops(context.Background())

	if _, err := f.manager(f.store).Access(context.Background()); err != nil {
		t.Fatalf("Access: %v", err)
	}

	if f.endpoint.hits.Load() != 1 || f.endpoint.form(0).Get("client_id") != clientID {
		t.Fatal("the unstamped credential was not tried with the current client")
	}
	if cred := f.credential(); cred.IssuerClientID != clientID {
		t.Errorf("stamp = %q, want the client that refreshed it", cred.IssuerClientID)
	}
	ops, _ := f.store.Ops(context.Background())
	if len(ops) != len(opsBefore)+1 || ops[len(ops)-1].Body.Kind != vault.OpConnection {
		t.Errorf("stamping appended %d ops, want one connection op carrying the stamp", len(ops)-len(opsBefore))
	}
}

func TestAnUnstampedCredentialThatFailsStaysUnstamped(t *testing.T) {
	f := newVaultFixture(t, expiringIn(-time.Minute))
	f.endpoint.reply = func(int, url.Values) (int, map[string]any) {
		return 400, map[string]any{"error": "invalid_grant"}
	}

	if _, err := f.manager(f.store).Access(context.Background()); !errors.Is(err, proxy.ErrNeedsReauth) || errors.Is(err, proxy.ErrClientChanged) {
		t.Fatalf("err = %v, want the plain needs-reauth of today", err)
	}
	if cred := f.credential(); cred.IssuerClientID != "" {
		t.Errorf("a failed refresh stamped the credential with %q", cred.IssuerClientID)
	}
}

func TestATokenThatCannotBeRefreshedDoesNotDependOnTheClient(t *testing.T) {
	f := newVaultFixture(t, vault.Credential{AccessToken: oldAccess, IssuerClientID: "old-client.apps.example"})

	got, err := f.manager(f.store).Access(context.Background())

	if err != nil || got != oldAccess || f.endpoint.hits.Load() != 0 {
		t.Errorf("Access = %q, %v; want the stored token, whatever client is current", got, err)
	}
}

func TestARefreshThatOnlyRenewsTheAccessTokenAppendsNoOp(t *testing.T) {
	f := newVaultFixture(t, stamped(clientID))
	before, _ := f.store.Ops(context.Background())

	if _, err := f.manager(f.store).Access(context.Background()); err != nil {
		t.Fatal(err)
	}

	if after, _ := f.store.Ops(context.Background()); len(after) != len(before) {
		t.Errorf("a routine refresh appended %d ops; a refreshable access token is each device's own cache", len(after)-len(before))
	}
}

func TestAnUnexpiredTokenFromAReplacedClientIsNotUsed(t *testing.T) {
	cred := stamped("old-client.apps.example")
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)

	got, err := f.manager(f.store).Access(context.Background())

	if !errors.Is(err, proxy.ErrClientChanged) || got != "" {
		t.Fatalf("Access = %q, %v; want ErrClientChanged before the token is used", got, err)
	}
	if f.status() != vault.AccountNeedsReauth || f.endpoint.hits.Load() != 0 {
		t.Errorf("status %s, %d token requests; want needs-reauth and nothing sent", f.status(), f.endpoint.hits.Load())
	}
}

func TestARefreshClassifiesTheRefreshTokenFromProviderData(t *testing.T) {
	f := newVaultFixture(t, expiringIn(-time.Minute))
	if f.credential().RefreshPortable {
		t.Fatal("setup: the credential starts home-only")
	}

	if _, err := f.manager(f.store).Access(context.Background()); err != nil {
		t.Fatal(err)
	}

	if !f.credential().RefreshPortable {
		t.Error("a Google refresh token does not rotate; the refresh must mark it portable")
	}
}

func TestARenewAfterAnotherProcessRefreshedChecksTheClient(t *testing.T) {
	cred := stamped(clientID)
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)
	m := f.manager(f.store)
	if _, err := m.Access(context.Background()); err != nil {
		t.Fatal(err)
	}
	other := f.open()
	refreshed := f.credential()
	refreshed.AccessToken = newAccess
	if err := other.RefreshCredential(context.Background(), f.account.ID, refreshed); err != nil {
		t.Fatal(err)
	}
	if err := other.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "google", ClientID: "replacement.apps.example", ClientSecret: "s"}); err != nil {
		t.Fatal(err)
	}

	got, err := m.Renew(context.Background(), oldAccess)

	if !errors.Is(err, proxy.ErrClientChanged) || got != "" {
		t.Errorf("Renew = %q, %v; want ErrClientChanged instead of the token another process refreshed", got, err)
	}
}

func TestARefreshWithALongClientIDStampsTheCredential(t *testing.T) {
	f := newVaultFixture(t, expiringIn(-time.Minute))
	long := strings.Repeat("9", 5000) + ".apps.example"
	if err := f.store.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "google", ClientID: long, ClientSecret: clientSecret}); err != nil {
		t.Fatal(err)
	}

	if _, err := f.manager(f.store).Access(context.Background()); err != nil {
		t.Fatalf("Access: %v", err)
	}
	if f.credential().IssuerClientID != long {
		t.Error("the long client id was not recorded as the issuer")
	}
}

func TestAClientRestoredBeforeTheLockLeavesTheAccountActive(t *testing.T) {
	cred := stamped(clientID)
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)
	ctx := context.Background()
	_ = f.store.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "replacement.apps.example", ClientSecret: "s"})
	m := f.manager(f.store)
	m.BeforeWriterLock = func() {
		_ = f.open().PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: clientID, ClientSecret: clientSecret})
	}

	got, err := m.Access(ctx)

	if err != nil || got != oldAccess || f.status() != vault.AccountActive {
		t.Errorf("Access = %q, %v, status %s; the issuing client is current again, so nothing is wrong", got, err, f.status())
	}
}

func TestAMissingClientFailsClosedForAStampedCredential(t *testing.T) {
	cred := stamped(clientID)
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)
	if _, err := f.rawDB().Exec(`DELETE FROM oauth_clients`); err != nil {
		t.Fatal(err)
	}

	got, err := f.manager(f.store).Access(context.Background())

	if err == nil || got != "" || f.status() != vault.AccountNeedsReauth {
		t.Errorf("Access = %q, %v, status %s; with no client the issuer cannot be confirmed, so nothing is sent", got, err, f.status())
	}
}

// noRefreshProvider is the fixture's provider marked as one that never refreshes, as GitHub OAuth is.
func noRefreshProvider(f *vaultFixture) {
	p := *f.provider
	oauth2 := *p.OAuth2
	oauth2.RefreshSupported = false
	p.OAuth2 = &oauth2
	f.provider = &p
}

func TestAProviderThatNeverRefreshesNeverSubmitsARefreshToken(t *testing.T) {
	f := newVaultFixture(t, stamped(clientID))
	noRefreshProvider(f)

	if _, err := f.manager(f.store).Access(context.Background()); err == nil {
		t.Error("an expired token of a provider that cannot refresh was handed out")
	}
	if f.endpoint.hits.Load() != 0 {
		t.Errorf("the token endpoint saw %d requests from a provider with refresh_supported: false", f.endpoint.hits.Load())
	}
}

func TestTheIssuerCheckCoversEveryRefreshTokenWhateverTheProvider(t *testing.T) {
	cred := stamped("old-client.apps.example")
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)
	noRefreshProvider(f)

	if _, err := f.manager(f.store).Access(context.Background()); !errors.Is(err, proxy.ErrClientChanged) {
		t.Errorf("err = %v, want ErrClientChanged for a refresh token from a replaced client", err)
	}
}

func TestAMergedReconnectWithTheSameTokenIsANewRevision(t *testing.T) {
	ctx := context.Background()
	f := newVaultFixture(t, vault.Credential{Kind: vault.KindAPIKey, AccessToken: oldAccess})
	m := f.manager(f.store)
	if _, err := m.Access(ctx); err != nil {
		t.Fatal(err)
	}
	acct, _ := f.store.GetAccount(ctx, "gmail", "work")
	fields, _ := json.Marshal(vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: "00000000-0000-4000-8000-00000000c0de",
		Identity: acct.Identity, Scopes: acct.Scopes, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: oldAccess}})
	reconnect := vault.Op{Author: "00000000-0000-4000-8000-0000000000aa", Seq: 1, Body: vault.OpBody{Version: vault.OpVersion,
		HLC: vault.HLC{Wall: t0.Add(time.Minute).UnixMilli()}, Origin: "00000000-0000-4000-8000-0000000000aa", Record: acct.RecordID,
		Kind: vault.OpConnection, Fields: fields}}
	if err := f.store.MergeOps(ctx, []vault.Op{reconnect}, func(string) bool { return true }); err != nil {
		t.Fatal(err)
	}

	_, _ = m.Renew(ctx, oldAccess)

	if f.status() != vault.AccountActive {
		t.Error("a 401 judged on the old connection marked the new connection needs-reauth")
	}
}

func mergeConnection(t *testing.T, f *vaultFixture, seq int64, fields vault.ConnectionFields, record string) {
	t.Helper()
	data, _ := json.Marshal(fields)
	op := vault.Op{Author: "00000000-0000-4000-8000-0000000000bb", Seq: seq, Body: vault.OpBody{Version: vault.OpVersion,
		HLC: vault.HLC{Wall: t0.Add(time.Duration(seq) * time.Minute).UnixMilli()}, Origin: "00000000-0000-4000-8000-0000000000bb",
		Record: record, Kind: vault.OpConnection, Fields: data}}
	if err := f.open().MergeOps(context.Background(), []vault.Op{op}, func(p string) bool { return p != "gmail" }); err != nil {
		t.Fatal(err)
	}
}

func TestARefreshKeepsHomeATokenTooLargeToSync(t *testing.T) {
	huge := oldRefresh + strings.Repeat("r", 17<<10)
	f := newVaultFixture(t, vault.Credential{AccessToken: oldAccess, RefreshToken: huge, ExpiresAt: t0.Add(-time.Minute)})

	got, err := f.manager(f.store).Access(context.Background())

	if err != nil || got != newAccess {
		t.Fatalf("Access = %q, %v; a refresh that renews only the access token must commit", got, err)
	}
	if cred := f.credential(); cred.RefreshPortable || cred.RefreshToken != huge {
		t.Error("the oversized refresh token was made portable or lost")
	}
}

func TestARenewNeverHandsOutAnEmptyAccessToken(t *testing.T) {
	ctx := context.Background()
	f := newVaultFixture(t, stamped(clientID))
	f.clock.Advance(-2 * time.Hour) // the stored token is fresh
	m := f.manager(f.store)
	if _, err := m.Access(ctx); err != nil {
		t.Fatal(err)
	}
	acct, _ := f.store.GetAccount(ctx, "gmail", "work")
	mergeConnection(t, f, 1, vault.ConnectionFields{Provider: "gmail", Alias: "work", ConnectionID: "00000000-0000-4000-8000-00000000c0de",
		Identity: acct.Identity, Scopes: acct.Scopes, Status: vault.AccountActive,
		Credential: &vault.CredentialFields{Kind: vault.KindOAuth2, TokenType: "Bearer", RefreshToken: newRefresh, IssuerClientID: clientID}}, acct.RecordID)

	got, err := m.Renew(ctx, oldAccess)

	if err == nil && got == "" {
		t.Fatal("Renew returned an empty access token as a success")
	}
	if err != nil && !errors.Is(err, proxy.ErrNeedsReauth) {
		t.Errorf("Renew err = %v, want a refresh or needs-reauth", err)
	}
}

func TestACallNeverHandsOutACredentialOfAnotherProvider(t *testing.T) {
	ctx := context.Background()
	cred := stamped(clientID)
	cred.ExpiresAt = t0.Add(time.Hour)
	f := newVaultFixture(t, cred)
	m := f.manager(f.store)
	m.AfterAccountRead = func() {
		mergeConnection(t, f, 1, vault.ConnectionFields{Provider: "slack", Alias: "moved", ConnectionID: "00000000-0000-4000-8000-00000000d0de",
			Scopes: []string{}, Status: vault.AccountActive,
			Credential: &vault.CredentialFields{Kind: vault.KindAPIKey, TokenType: "Bearer", AccessToken: "xoxb-slack-token"}}, f.account.RecordID)
	}

	got, _ := m.Access(ctx)

	if got == "xoxb-slack-token" {
		t.Error("a Slack credential was handed out for a gmail call")
	}
}

func TestTheIssuerStampCannotBeEditedOutsideTheSeal(t *testing.T) {
	f := newVaultFixture(t, stamped("old-client.apps.example"))
	if _, err := f.rawDB().Exec(`UPDATE credentials SET issuer_client_id = ?`, clientID); err != nil {
		t.Fatal(err)
	}

	_, err := f.manager(f.store).Access(context.Background())

	if !errors.Is(err, proxy.ErrNeedsReauth) || f.endpoint.hits.Load() != 0 {
		t.Errorf("err = %v with %d token requests; an edited stamp must not let another client refresh the token", err, f.endpoint.hits.Load())
	}
}
