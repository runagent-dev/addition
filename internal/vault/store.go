package vault

import (
	"context"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/crypto"
)

type OAuthClient struct {
	// RecordID is the client's stable id; storing a different client for the provider gives it a new one.
	RecordID     string
	Provider     string
	ClientID     string
	ClientSecret string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

const (
	AccountActive      = "active"
	AccountNeedsReauth = "needs-reauth"
)

// Account is one connected identity, addressed by (Provider, Alias). Subject is the provider's
// stable id for it; Identity is a display name, such as an email.
type Account struct {
	ID int64
	// RecordID is the account's stable id across devices; ID is this vault's own.
	RecordID string
	// ConnectionID names the account's current connection, chosen anew each time a credential is stored by a connect.
	ConnectionID string
	Provider     string
	Alias        string
	Identity     string
	Subject      string
	Scopes       []string
	Status       string
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// How a credential was obtained. An empty Kind is KindOAuth2.
const (
	KindOAuth2 = "oauth2"
	KindAPIKey = "api_key"
)

// ErrInvalidCredential rejects a credential before it is stored; it never echoes the bad value.
var ErrInvalidCredential = errors.New("invalid credential")

// Credential is an account's token set. Empty RefreshToken and zero ExpiresAt mean "none".
// An api_key credential is a token the user created: it has no refresh token or expiry and is never refreshed.
type Credential struct {
	Kind         string
	AccessToken  string
	RefreshToken string
	TokenType    string
	ExpiresAt    time.Time
	UpdatedAt    time.Time
	// Revision counts the writes to this credential, so a reader can tell whether it changed whatever its token text.
	Revision int64
	// IssuerClientID is the OAuth client id that issued the refresh token, empty when unknown; such a
	// stamped credential is refreshed only with that client.
	IssuerClientID string
	// RefreshPortable says the refresh token may leave this device: its provider does not rotate it.
	// When false, the token stays on this device and no op carries it.
	RefreshPortable bool
	// RefreshHome is the device that keeps this credential's rotating refresh token when it is another
	// one; this device then holds no refresh token and cannot refresh.
	RefreshHome string
}

// ops holds the store operations shared by Store and Tx.
type ops struct {
	q       querier
	key     crypto.Key
	vaultID string
	now     func() time.Time
	// journal collects the transaction's synced writes; nil outside a transaction, where writes are refused.
	journal *journal
}

func (o ops) timestamp() string { return formatTime(o.now()) }

func formatTime(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

func parseTime(s string) (time.Time, error) { return time.Parse(time.RFC3339Nano, s) }

// slot names where a sealed value lives; its blob opens only in the same slot of the same vault.
type slot struct{ table, row, column string }

func clientSecretSlot(provider string) slot {
	return slot{"oauth_clients", provider, "client_secret_encrypted"}
}

func accessTokenSlot(accountID int64) slot {
	return slot{"credentials", strconv.FormatInt(accountID, 10), "access_token_encrypted"}
}

func refreshTokenSlot(accountID int64) slot {
	return slot{"credentials", strconv.FormatInt(accountID, 10), "refresh_token_encrypted"}
}

// Domain-separation string bound into every sealed value; changing it makes existing vaults unreadable.
const sealContextVersion = "addn-vault-aad/v1"

// sealContext is the AAD for a slot: length-prefixed parts, so no two slots share an encoding.
func sealContext(vaultID, table, row, column string) []byte {
	var aad []byte
	for _, part := range []string{sealContextVersion, vaultID, table, row, column} {
		aad = binary.AppendUvarint(aad, uint64(len(part)))
		aad = append(aad, part...)
	}
	return aad
}

func (o ops) seal(at slot, plaintext string) (string, error) {
	return crypto.EncryptWithAAD(o.key, []byte(plaintext), sealContext(o.vaultID, at.table, at.row, at.column))
}

func (o ops) open(at slot, blob string) (string, error) {
	plaintext, err := crypto.DecryptWithAAD(o.key, blob, sealContext(o.vaultID, at.table, at.row, at.column))
	return string(plaintext), err
}

// PutOAuthClient stores c for its provider. A different client gets a new record id; the same one again changes nothing that syncs.
func (o ops) PutOAuthClient(ctx context.Context, c OAuthClient) error {
	if o.journal == nil {
		return errOutsideTx
	}
	existing, err := o.GetOAuthClient(ctx, c.Provider)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	unchanged := err == nil && existing.ClientID == c.ClientID && existing.ClientSecret == c.ClientSecret
	record := existing.RecordID
	if !unchanged {
		record = newUUID()
		if err := o.noteClient(c.Provider, existing.RecordID); err != nil {
			return err
		}
	}
	secret, err := o.seal(clientSecretSlot(c.Provider), c.ClientSecret)
	if err != nil {
		return err
	}
	now := o.timestamp()
	_, err = o.q.ExecContext(ctx, `
		INSERT INTO oauth_clients (provider, client_id, client_secret_encrypted, created_at, updated_at, record_id)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT (provider) DO UPDATE SET
			client_id = excluded.client_id,
			client_secret_encrypted = excluded.client_secret_encrypted,
			updated_at = excluded.updated_at,
			record_id = excluded.record_id`,
		c.Provider, c.ClientID, secret, now, now, record)
	return err
}

const oauthClientColumns = `provider, client_id, client_secret_encrypted, created_at, updated_at, record_id`

func (o ops) GetOAuthClient(ctx context.Context, provider string) (OAuthClient, error) {
	row := o.q.QueryRowContext(ctx, `SELECT `+oauthClientColumns+` FROM oauth_clients WHERE provider = ?`, provider)
	c, err := o.scanOAuthClient(row)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthClient{}, fmt.Errorf("oauth client for %s: %w", provider, ErrNotFound)
	}
	return c, err
}

func (o ops) ListOAuthClients(ctx context.Context) ([]OAuthClient, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT `+oauthClientColumns+` FROM oauth_clients ORDER BY provider`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OAuthClient
	for rows.Next() {
		c, err := o.scanOAuthClient(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

type scanner interface{ Scan(dest ...any) error }

func (o ops) scanOAuthClient(row scanner) (OAuthClient, error) {
	var c OAuthClient
	var secret, created, updated string
	if err := row.Scan(&c.Provider, &c.ClientID, &secret, &created, &updated, &c.RecordID); err != nil {
		return OAuthClient{}, err
	}
	var err error
	if c.ClientSecret, err = o.open(clientSecretSlot(c.Provider), secret); err != nil {
		return OAuthClient{}, fmt.Errorf("oauth client for %s: %w", c.Provider, err)
	}
	if c.CreatedAt, err = parseTime(created); err != nil {
		return OAuthClient{}, err
	}
	if c.UpdatedAt, err = parseTime(updated); err != nil {
		return OAuthClient{}, err
	}
	return c, nil
}

// ErrInvalidAccount rejects a malformed provider id or alias; it never echoes the bad value.
var ErrInvalidAccount = errors.New("invalid account")

var (
	providerIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
	aliasPattern      = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
)

// credentialPrefixes are the starts of well-known tokens and keys; a name that carries one is taken for a credential.
var credentialPrefixes = []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "xoxb-", "xoxp-", "xoxa-", "xoxs-", "pk_", "sk_", "rk_", "glpat-"}

// LooksLikeCredential reports whether name resembles a token or key: a known credential prefix at its start or
// after a - or _. Such a name is never accepted as an alias or repeated in a message.
func LooksLikeCredential(name string) bool {
	for i := range name {
		if i > 0 && name[i-1] != '-' && name[i-1] != '_' {
			continue
		}
		for _, prefix := range credentialPrefixes {
			if strings.HasPrefix(name[i:], prefix) {
				return true
			}
		}
	}
	return false
}

// reservedSeparator joins a broker client's name to the aliases it adds.
const reservedSeparator = "--"

// ReservedAlias reports an alias only a broker client's connect may create. Existing ones stay valid.
func ReservedAlias(alias string) bool { return strings.Contains(alias, reservedSeparator) }

// ClientNamespace is what the aliases a broker client adds start with.
func ClientNamespace(client string) string { return client + reservedSeparator }

// ValidateAccountName checks a provider id and alias before anything is stored under them.
func ValidateAccountName(provider, alias string) error {
	if !providerIDPattern.MatchString(provider) {
		return fmt.Errorf("%w: provider must match %s", ErrInvalidAccount, providerIDPattern)
	}
	if !aliasPattern.MatchString(alias) {
		return fmt.Errorf("%w: alias must match %s", ErrInvalidAccount, aliasPattern)
	}
	if LooksLikeCredential(alias) {
		return fmt.Errorf("%w: an alias must not look like a credential; use a short name such as work", ErrInvalidAccount)
	}
	return nil
}

// CreateAccount inserts a with new record and connection ids; an empty Status becomes AccountActive.
func (o ops) CreateAccount(ctx context.Context, a Account) (Account, error) {
	if err := ValidateAccountName(a.Provider, a.Alias); err != nil {
		return Account{}, err
	}
	if o.journal == nil {
		return Account{}, errOutsideTx
	}
	if a.Status == "" {
		a.Status = AccountActive
	}
	if a.Scopes == nil {
		a.Scopes = []string{}
	}
	scopes, err := json.Marshal(a.Scopes)
	if err != nil {
		return Account{}, err
	}
	now := o.now().UTC()
	a.RecordID, a.ConnectionID = newUUID(), newUUID()
	res, err := o.q.ExecContext(ctx, `
		INSERT INTO accounts (provider, alias, identity, subject, scopes, status, created_at, updated_at, record_id, connection_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		a.Provider, a.Alias, a.Identity, a.Subject, string(scopes), a.Status, formatTime(now), formatTime(now), a.RecordID, a.ConnectionID)
	if isUniqueViolation(err) {
		return Account{}, fmt.Errorf("%s/%s: %w", a.Provider, a.Alias, ErrAliasTaken)
	}
	if err != nil {
		return Account{}, err
	}
	if a.ID, err = res.LastInsertId(); err != nil {
		return Account{}, err
	}
	entry, err := o.noteAccount(a.ID)
	if err != nil {
		return Account{}, err
	}
	entry.connection = true
	a.CreatedAt, a.UpdatedAt = now, now
	return a, nil
}

const accountColumns = `id, provider, alias, identity, subject, scopes, status, created_at, updated_at, record_id, connection_id`

func (o ops) accountByID(ctx context.Context, id int64) (Account, error) {
	a, err := scanAccount(o.q.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE id = ?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, fmt.Errorf("account %d: %w", id, ErrNotFound)
	}
	return a, err
}

func (o ops) GetAccount(ctx context.Context, provider, alias string) (Account, error) {
	row := o.q.QueryRowContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE provider = ? AND alias = ?`, provider, alias)
	a, err := scanAccount(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, fmt.Errorf("account %s/%s: %w", provider, alias, ErrNotFound)
	}
	return a, err
}

// ErrAccountReplaced is an alias that now names another record than the one asked for.
var ErrAccountReplaced = errors.New("the alias names another account now")

// AccountOfRecord is provider:alias only while it is still that record; no other account's row is read.
// An empty record takes whichever the alias names.
func (o ops) AccountOfRecord(ctx context.Context, provider, alias, record string) (Account, error) {
	var current string
	err := o.q.QueryRowContext(ctx, `SELECT record_id FROM accounts WHERE provider = ? AND alias = ?`, provider, alias).Scan(&current)
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, fmt.Errorf("account %s/%s: %w", provider, alias, ErrNotFound)
	}
	if err != nil {
		return Account{}, err
	}
	if record != "" && current != record {
		return Account{}, ErrAccountReplaced
	}
	return o.GetAccount(ctx, provider, alias)
}

// ListAccounts returns accounts ordered by provider then alias; an empty provider lists all.
func (o ops) ListAccounts(ctx context.Context, provider string) ([]Account, error) {
	return o.accounts(ctx, `? = '' OR provider = ?`, provider, provider)
}

// AccountsByRecord returns the accounts with those record ids, ordered the same; no other account is read.
func (o ops) AccountsByRecord(ctx context.Context, records []string) ([]Account, error) {
	if len(records) == 0 {
		return nil, nil
	}
	args := make([]any, len(records))
	for i, record := range records {
		args[i] = record
	}
	return o.accounts(ctx, `record_id IN (?`+strings.Repeat(`, ?`, len(records)-1)+`)`, args...)
}

func (o ops) accounts(ctx context.Context, where string, args ...any) ([]Account, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT `+accountColumns+` FROM accounts WHERE `+where+` ORDER BY provider, alias`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateAccount stores a's identity, subject, scopes and status on the account named by its provider and alias.
func (o ops) UpdateAccount(ctx context.Context, a Account) (Account, error) {
	old, err := o.GetAccount(ctx, a.Provider, a.Alias)
	if err != nil {
		return Account{}, err
	}
	entry, err := o.noteAccount(old.ID)
	if err != nil {
		return Account{}, err
	}
	scopes, err := json.Marshal(nonNil(a.Scopes))
	if err != nil {
		return Account{}, err
	}
	if old.Identity != a.Identity || old.Subject != a.Subject || !slices.Equal(nonNil(old.Scopes), nonNil(a.Scopes)) {
		entry.connection = true
	}
	if old.Status != a.Status {
		entry.status = true
	}
	now := o.now().UTC()
	res, err := o.q.ExecContext(ctx, `
		UPDATE accounts SET identity = ?, subject = ?, scopes = ?, status = ?, updated_at = ?
		WHERE provider = ? AND alias = ?`,
		a.Identity, a.Subject, string(scopes), a.Status, formatTime(now), a.Provider, a.Alias)
	if err := requireOneRow(res, err, a.Provider, a.Alias); err != nil {
		return Account{}, err
	}
	return o.GetAccount(ctx, a.Provider, a.Alias)
}

// MarkNeedsReauth marks the account judged in acct as needing a reconnect, naming the connection that was
// judged. It changes nothing and reports false when the account was removed or reconnected since.
func (o ops) MarkNeedsReauth(ctx context.Context, judged Account) (bool, error) {
	current, err := o.GetAccount(ctx, judged.Provider, judged.Alias)
	if errors.Is(err, ErrNotFound) || err == nil && (current.ID != judged.ID || current.ConnectionID != judged.ConnectionID) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	current.Status = AccountNeedsReauth
	_, err = o.UpdateAccount(ctx, current)
	return err == nil, err
}

// RemoveAccount deletes the account, by cascade its credential, and its default marker, leaving a tombstone.
func (o ops) RemoveAccount(ctx context.Context, provider, alias string) error {
	acct, err := o.GetAccount(ctx, provider, alias)
	if err != nil {
		return err
	}
	if err := o.noteTombstone(acct.ID, acct.RecordID, TombstoneFields{Provider: provider, Alias: alias}); err != nil {
		return err
	}
	res, err := o.q.ExecContext(ctx, `DELETE FROM accounts WHERE id = ?`, acct.ID)
	if err := requireOneRow(res, err, provider, alias); err != nil {
		return err
	}
	if _, err := o.q.ExecContext(ctx, `DELETE FROM home_refresh_tokens WHERE connection_id = ?`, acct.ConnectionID); err != nil {
		return err
	}
	_, err = o.q.ExecContext(ctx, `DELETE FROM meta WHERE key = ? AND value = ?`, defaultAccountKey(provider), alias)
	return err
}

func requireOneRow(res sql.Result, err error, provider, alias string) error {
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("account %s/%s: %w", provider, alias, ErrNotFound)
	}
	return nil
}

func defaultAccountKey(provider string) string { return "default_account:" + provider }

// SetDefaultAccount makes alias the account used for provider when none is named. One
// statement checks the account exists and sets it, so a concurrent removal cannot leave it stale.
func (o ops) SetDefaultAccount(ctx context.Context, provider, alias string) error {
	if err := o.noteDefault(provider); err != nil {
		return err
	}
	res, err := o.q.ExecContext(ctx, `
		INSERT INTO meta (key, value)
		SELECT ?, alias FROM accounts WHERE provider = ? AND alias = ?
		ON CONFLICT (key) DO UPDATE SET value = excluded.value`,
		defaultAccountKey(provider), provider, alias)
	return requireOneRow(res, err, provider, alias)
}

// DefaultAccount returns provider's default alias, or ErrNotFound.
func (o ops) DefaultAccount(ctx context.Context, provider string) (string, error) {
	alias, err := getMeta(ctx, o.q, defaultAccountKey(provider))
	if errors.Is(err, ErrNotFound) {
		return "", fmt.Errorf("default account for %s: %w", provider, ErrNotFound)
	}
	return alias, err
}

func scanAccount(row scanner) (Account, error) {
	var a Account
	var scopes, created, updated string
	if err := row.Scan(&a.ID, &a.Provider, &a.Alias, &a.Identity, &a.Subject, &scopes, &a.Status, &created, &updated, &a.RecordID, &a.ConnectionID); err != nil {
		return Account{}, err
	}
	if err := json.Unmarshal([]byte(scopes), &a.Scopes); err != nil {
		return Account{}, fmt.Errorf("account %s/%s scopes: %w", a.Provider, a.Alias, err)
	}
	var err error
	if a.CreatedAt, err = parseTime(created); err != nil {
		return Account{}, err
	}
	if a.UpdatedAt, err = parseTime(updated); err != nil {
		return Account{}, err
	}
	return a, nil
}

// PutCredential replaces the account's credential with one from a new connection, which gets a new connection id.
func (o ops) PutCredential(ctx context.Context, accountID int64, c Credential) error {
	return o.putCredential(ctx, accountID, c, true)
}

// RefreshCredential replaces the account's credential within its current connection, as a refresh does.
func (o ops) RefreshCredential(ctx context.Context, accountID int64, c Credential) error {
	return o.putCredential(ctx, accountID, c, false)
}

func (o ops) putCredential(ctx context.Context, accountID int64, c Credential, newConnection bool) error {
	c, err := normalizeCredential(c)
	if err != nil {
		return err
	}
	acct, err := o.accountByID(ctx, accountID)
	if err != nil {
		return err
	}
	if c.RefreshPortable && !connectionFits(acct, c, true) {
		c.RefreshPortable = false // a refresh token too large for an op stays on this device
	}
	entry, err := o.noteAccount(accountID)
	if err != nil {
		return err
	}
	old, err := o.GetCredential(ctx, accountID)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return err
	}
	rotatedHome := err == nil && c.RefreshToken != "" && !c.RefreshPortable && old.RefreshToken != c.RefreshToken
	if newConnection || err != nil || !sameSyncedCredential(old, c) || rotatedHome {
		entry.connection = true // a rotated home refresh token gets a place in the log, though no op carries it
	}
	connection := acct.ConnectionID
	if newConnection {
		connection = newUUID()
		if _, err := o.q.ExecContext(ctx, `UPDATE accounts SET connection_id = ? WHERE id = ?`, connection, accountID); err != nil {
			return err
		}
	}
	if err := o.writeCredentialRow(ctx, accountID, c); err != nil {
		return err
	}
	return o.parkHomeRefreshToken(ctx, acct, connection, c)
}

// tokenTypes are the token types stored, by their lower-case form; providers send these, and any other text
// is provider text that could carry anything. The type is informational: requests use the app's auth prefix.
var tokenTypes = map[string]string{"bearer": "Bearer", "mac": "MAC", "dpop": "DPoP", "n_a": "N_A"}

// canonicalTokenType is the stored form of a token type, Bearer for anything not known.
func canonicalTokenType(t string) string {
	if canonical, ok := tokenTypes[strings.ToLower(t)]; ok {
		return canonical
	}
	return "Bearer"
}

// normalizeCredential checks c's kind and fills the defaults, storing only a known token type.
func normalizeCredential(c Credential) (Credential, error) {
	switch c.Kind {
	case "":
		c.Kind = KindOAuth2
	case KindOAuth2, KindAPIKey:
	default:
		return Credential{}, fmt.Errorf("%w: unknown credential kind", ErrInvalidCredential)
	}
	c.TokenType = canonicalTokenType(c.TokenType)
	if c.RefreshToken == "" {
		c.RefreshPortable = false
	} else {
		c.RefreshHome = ""
	}
	return c, nil
}

// writeCredentialRow stores c as the account's credential row, bumping its revision; it records no op.
func (o ops) writeCredentialRow(ctx context.Context, accountID int64, c Credential) error {
	access, err := o.seal(accessTokenSlot(accountID), c.AccessToken)
	if err != nil {
		return err
	}
	var refresh, expires sql.NullString
	if c.RefreshToken != "" {
		blob, err := o.seal(refreshTokenSlot(accountID), sealedRefresh(c.IssuerClientID, c.RefreshToken))
		if err != nil {
			return err
		}
		refresh = sql.NullString{String: blob, Valid: true}
	}
	if !c.ExpiresAt.IsZero() {
		expires = sql.NullString{String: formatTime(c.ExpiresAt), Valid: true}
	}
	_, err = o.q.ExecContext(ctx, `
		INSERT INTO credentials (account_id, access_token_encrypted, refresh_token_encrypted, token_type, expires_at, updated_at, kind,
			issuer_client_id, refresh_portable, refresh_home)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (account_id) DO UPDATE SET
			access_token_encrypted = excluded.access_token_encrypted,
			refresh_token_encrypted = excluded.refresh_token_encrypted,
			token_type = excluded.token_type,
			expires_at = excluded.expires_at,
			updated_at = excluded.updated_at,
			kind = excluded.kind,
			issuer_client_id = excluded.issuer_client_id,
			refresh_portable = excluded.refresh_portable,
			refresh_home = excluded.refresh_home,
			revision = credentials.revision + 1`,
		accountID, access, refresh, c.TokenType, expires, o.timestamp(), c.Kind, c.IssuerClientID, c.RefreshPortable, c.RefreshHome)
	if isForeignKeyViolation(err) {
		return fmt.Errorf("account %d: %w", accountID, ErrNotFound)
	}
	return err
}

func (o ops) GetCredential(ctx context.Context, accountID int64) (Credential, error) {
	var c Credential
	var access, updated string
	var refresh, expires sql.NullString
	err := o.q.QueryRowContext(ctx, `
		SELECT access_token_encrypted, refresh_token_encrypted, token_type, expires_at, updated_at, revision, kind,
			issuer_client_id, refresh_portable, refresh_home
		FROM credentials WHERE account_id = ?`, accountID).
		Scan(&access, &refresh, &c.TokenType, &expires, &updated, &c.Revision, &c.Kind, &c.IssuerClientID, &c.RefreshPortable, &c.RefreshHome)
	if errors.Is(err, sql.ErrNoRows) {
		return Credential{}, fmt.Errorf("credential for account %d: %w", accountID, ErrNotFound)
	}
	if err != nil {
		return Credential{}, err
	}
	if c.AccessToken, err = o.open(accessTokenSlot(accountID), access); err != nil {
		return Credential{}, fmt.Errorf("credential for account %d: %w", accountID, err)
	}
	if refresh.Valid {
		// The issuer sealed with the refresh token is the stamp; the plain column is only a copy for queries.
		if c.IssuerClientID, c.RefreshToken, err = o.openRefresh(accountID, refresh.String); err != nil {
			return Credential{}, fmt.Errorf("credential for account %d: %w", accountID, err)
		}
	}
	if expires.Valid {
		if c.ExpiresAt, err = parseTime(expires.String); err != nil {
			return Credential{}, err
		}
	}
	if c.UpdatedAt, err = parseTime(updated); err != nil {
		return Credential{}, err
	}
	return c, nil
}

// sealedRefresh is the plaintext a refresh token is sealed as: its issuing client, NUL, the token, so the stamp
// cannot be changed apart from the token. An unstamped token is sealed alone, as before stamps existed.
func sealedRefresh(issuer, token string) string {
	if issuer == "" {
		return token
	}
	return issuer + "\x00" + token
}

// openRefresh opens a sealed refresh token and the issuer sealed with it, "" for an unstamped one.
func (o ops) openRefresh(accountID int64, blob string) (issuer, token string, err error) {
	plain, err := o.open(refreshTokenSlot(accountID), blob)
	if err != nil {
		return "", "", err
	}
	if issuer, token, stamped := strings.Cut(plain, "\x00"); stamped {
		return issuer, token, nil
	}
	return "", plain, nil
}

func isUniqueViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

func isForeignKeyViolation(err error) bool {
	return err != nil && strings.Contains(err.Error(), "FOREIGN KEY constraint failed")
}
