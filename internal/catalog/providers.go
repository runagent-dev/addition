package catalog

import (
	"fmt"
	"io/fs"
	"maps"
	"net/url"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// Provider is a provider config with its extends chain already merged in.
type Provider struct {
	ID   string `yaml:"id"`
	Name string `yaml:"name"`
	// AuthType is the method `addition connect` uses unless told otherwise: MethodOAuth2 or MethodAPIKey.
	AuthType string   `yaml:"auth_type"`
	OAuth2   *OAuth2  `yaml:"oauth2"`
	APIKey   *APIKey  `yaml:"api_key"`
	API      API      `yaml:"api"`
	Doctor   Doctor   `yaml:"doctor"`
	Rotation Rotation `yaml:"rotation"`
	Quirks   []string `yaml:"quirks"`
	// Extends is the direct parent's id, empty for a root provider.
	Extends string `yaml:"-"`
	// IdentityRoot is the top of the extends chain: it owns the OAuth client the app's accounts use.
	IdentityRoot string `yaml:"-"`
}

// The ways an account can be connected, and the values a credential's kind takes in the vault.
const (
	MethodOAuth2 = "oauth2"
	MethodAPIKey = "api_key"
)

// AuthMethods lists the methods the provider supports, sorted.
func (p *Provider) AuthMethods() []string {
	var methods []string
	if p.APIKey != nil {
		methods = append(methods, MethodAPIKey)
	}
	if p.OAuth2 != nil {
		methods = append(methods, MethodOAuth2)
	}
	return methods
}

// Supports reports whether the provider can be connected with method.
func (p *Provider) Supports(method string) bool {
	return slices.Contains(p.AuthMethods(), method)
}

// APIKey describes a provider that can be connected with a token the user creates, such as a
// personal access token. AuthPrefix is a pointer because an explicit empty string means the
// header value is the bare token, while absent means api.auth_prefix applies.
type APIKey struct {
	CreateURL    string          `yaml:"create_url"`
	Instructions []string        `yaml:"instructions"`
	TokenPrefix  string          `yaml:"token_prefix"`
	EnvVar       string          `yaml:"env_var"`
	AuthPrefix   *string         `yaml:"auth_prefix"`
	Identity     *APIKeyIdentity `yaml:"identity"`
}

// APIKeyIdentity names the GET that tells who a token belongs to: Path on the API's own host, and
// dot-paths into the JSON answer for the stable SubjectField and a display Field.
type APIKeyIdentity struct {
	Path         string `yaml:"path"`
	Field        string `yaml:"field"`
	SubjectField string `yaml:"subject_field"`
}

type OAuth2 struct {
	AuthorizeURL string `yaml:"authorize_url"`
	TokenURL     string `yaml:"token_url"`
	RevokeURL    string `yaml:"revoke_url"`
	RevokeScope  string `yaml:"revoke_scope"`
	// RevokeTokenKinds are the tokens the revoke endpoint accepts, preferred first; missing means refresh, then access.
	RevokeTokenKinds     []string              `yaml:"revoke_token_kinds"`
	RefreshSupported     bool                  `yaml:"refresh_supported"`
	RefreshTokenRotates  *bool                 `yaml:"refresh_token_rotates"`
	PKCESupported        bool                  `yaml:"pkce_supported"`
	PKCERequired         bool                  `yaml:"pkce_required"`
	DefaultScopes        []string              `yaml:"default_scopes"`
	ScopesDelimiter      string                `yaml:"scopes_delimiter"`
	AuthorizeParams      map[string]string     `yaml:"authorize_params"`
	TokenParams          map[string]string     `yaml:"token_params"`
	TokenResponseFormat  string                `yaml:"token_response_format"`
	ClientAuthMethod     string                `yaml:"client_auth_method"`
	TokenResponseMapping *TokenResponseMapping `yaml:"token_response_mapping"`
	Identity             *Identity             `yaml:"identity"`
}

// RevokesGrant reports whether revoking a token also invalidates every token the same user got through
// the same OAuth client, as at Google, rather than only that token.
func (o *OAuth2) RevokesGrant() bool { return o.RevokeScope == revokeScopeGrant }

// Token kinds a revoke endpoint may accept.
const (
	TokenKindAccess  = "access"
	TokenKindRefresh = "refresh"
)

// RevocableToken picks the token to send to the revoke endpoint, by the kinds it accepts in their order;
// empty when it accepts none of those held.
func (o *OAuth2) RevocableToken(access, refresh string) string {
	kinds := o.RevokeTokenKinds
	if len(kinds) == 0 {
		kinds = []string{TokenKindRefresh, TokenKindAccess}
	}
	for _, kind := range kinds {
		if kind == TokenKindRefresh && refresh != "" {
			return refresh
		}
		if kind == TokenKindAccess && access != "" {
			return access
		}
	}
	return ""
}

// RevokesRefreshTokenAlone reports whether a refresh token can be revoked by API without touching any other.
func (o *OAuth2) RevokesRefreshTokenAlone() bool {
	return o.RevokeURL != "" && !o.RevokesGrant() && o.RevocableToken("", "x") != ""
}

// RotatesRefreshTokens reports whether a refresh returns a new refresh token that invalidates the old one.
// An unclassified provider counts as rotating, so its refresh token never leaves the device that holds it.
func (o *OAuth2) RotatesRefreshTokens() bool {
	return o.RefreshTokenRotates == nil || *o.RefreshTokenRotates
}

const (
	revokeScopeToken = "token"
	revokeScopeGrant = "grant"
)

// Identity names the endpoint that tells who an access token belongs to. SubjectField is the
// stable account id that aliases match on; Field is a display name, such as an email.
type Identity struct {
	URL          string `yaml:"url"`
	Field        string `yaml:"field"`
	SubjectField string `yaml:"subject_field"`
}

// TokenResponseMapping holds dot-paths into a non-standard token response.
type TokenResponseMapping struct {
	AccessToken  string `yaml:"access_token"`
	RefreshToken string `yaml:"refresh_token"`
	ExpiresIn    string `yaml:"expires_in"`
}

// API describes where and how requests to a provider are made. AllowedHosts are the only hosts
// an access token may be sent to; without them, only the host of BaseURL is. When
// AllowedPathPrefixes is not empty, the path of a request must also start with one of them, on every host.
type API struct {
	BaseURL             string     `yaml:"base_url"`
	AllowedHosts        []string   `yaml:"allowed_hosts"`
	AllowedPathPrefixes []string   `yaml:"allowed_path_prefixes"`
	AuthHeader          string     `yaml:"auth_header"`
	AuthPrefix          string     `yaml:"auth_prefix"`
	RateLimit           *RateLimit `yaml:"rate_limit"`
	// Service names the cloud API that must be enabled for this app, such as gmail.googleapis.com.
	Service string `yaml:"service"`
	// ProbePath is a cheap authenticated GET that `addition doctor --live` sends to check the app works.
	ProbePath string `yaml:"probe_path"`
	// APIKeyAuthPrefix is the provider's api_key.auth_prefix, set when the provider is loaded.
	APIKeyAuthPrefix *string `yaml:"-"`
}

// AuthPrefixFor is the word that precedes the token in the auth header of a credential obtained with
// method: the api_key block's own prefix when it has one, else AuthPrefix. It may be empty.
func (a API) AuthPrefixFor(method string) string {
	if method == MethodAPIKey && a.APIKeyAuthPrefix != nil {
		return *a.APIKeyAuthPrefix
	}
	return a.AuthPrefix
}

// Rotation names the provider's own pages where a person revokes or rotates what a removed device could
// have read (docs/sync-plan.md §5.4); all are optional https URLs.
type Rotation struct {
	// AppAccessURL revokes an OAuth app's access to the account wholesale.
	AppAccessURL string `yaml:"app_access_url"`
	// TokenPageURL lists the tokens the user created, to delete or regenerate them.
	TokenPageURL string `yaml:"token_page_url"`
	// ClientConsoleURL is where the OAuth client's secret is rotated.
	ClientConsoleURL string `yaml:"client_console_url"`
}

// Doctor holds the hints `addition doctor` gives for a provider; all are optional.
type Doctor struct {
	// ClientHint says how to create the OAuth client the provider's apps share.
	ClientHint string `yaml:"client_hint"`
	// TokenAgeWarnDays is the credential age after which TokenAgeHint is shown; 0 disables it.
	TokenAgeWarnDays int    `yaml:"token_age_warn_days"`
	TokenAgeHint     string `yaml:"token_age_hint"`
}

// Hosts lists the hosts, as HostKey spells them, that requests with this API's credentials may reach.
func (a API) Hosts() []string {
	if len(a.AllowedHosts) > 0 {
		return a.AllowedHosts
	}
	base, err := url.Parse(a.BaseURL)
	if err != nil || base.Host == "" {
		return nil
	}
	return []string{HostKey(base)}
}

// HostKey is the lowercase host of u without a trailing dot, with its port unless it is the https default.
func HostKey(u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if port := u.Port(); port != "" && port != "443" {
		return host + ":" + port
	}
	return host
}

type RateLimit struct {
	RequestsPerSecond float64 `yaml:"requests_per_second"`
	RetryAfterHeader  string  `yaml:"retry_after_header"`
}

type rawProvider struct {
	file    string
	extends string
	fields  map[string]any
}

func loadProviders(fsys fs.FS, opts Options) (map[string]*Provider, error) {
	raws, err := readRawProviders(fsys)
	if err != nil {
		return nil, err
	}
	r := &providerResolver{opts: opts, raws: raws, merged: map[string]map[string]any{}, resolved: map[string]*Provider{}}
	for _, id := range slices.Sorted(maps.Keys(raws)) {
		if err := r.resolve(id, nil); err != nil {
			return nil, err
		}
	}
	for _, p := range r.resolved {
		p.IdentityRoot = rootOf(r.resolved, p)
	}
	return r.resolved, nil
}

func rootOf(providers map[string]*Provider, p *Provider) string {
	for p.Extends != "" {
		p = providers[p.Extends]
	}
	return p.ID
}

func readRawProviders(fsys fs.FS) (map[string]*rawProvider, error) {
	files, err := yamlFiles(fsys, "providers")
	if err != nil {
		return nil, err
	}
	raws := map[string]*rawProvider{}
	for _, file := range files {
		doc, err := decodeDocument(fsys, file)
		if err != nil {
			return nil, err
		}
		var fields map[string]any
		if err := doc.Decode(&fields); err != nil {
			return nil, fmt.Errorf("%s: %w", file, err)
		}
		id, _ := fields["id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%s: missing a non-empty 'id'", file)
		}
		if prev, dup := raws[id]; dup {
			return nil, fmt.Errorf("%s: duplicate provider id %q (also in %s)", file, id, prev.file)
		}
		raw := &rawProvider{file: file, fields: fields}
		if v := fields["extends"]; v != nil {
			parent, ok := v.(string)
			if !ok {
				return nil, fmt.Errorf("%s: provider %q: 'extends' must be a provider id", file, id)
			}
			raw.extends = parent
		}
		raws[id] = raw
	}
	return raws, nil
}

type providerResolver struct {
	opts     Options
	raws     map[string]*rawProvider
	merged   map[string]map[string]any
	resolved map[string]*Provider
}

// resolve merges id onto its resolved parent; chain is the ids currently being resolved.
func (r *providerResolver) resolve(id string, chain []string) error {
	if _, done := r.merged[id]; done {
		return nil
	}
	if slices.Contains(chain, id) {
		return fmt.Errorf("%s: extends cycle: %s", r.raws[id].file, strings.Join(append(chain, id), " -> "))
	}
	raw := r.raws[id]
	fail := func(format string, args ...any) error {
		return fmt.Errorf("%s: provider %q: %s", raw.file, id, fmt.Sprintf(format, args...))
	}

	fields := maps.Clone(raw.fields)
	if raw.extends != "" {
		if _, ok := r.raws[raw.extends]; !ok {
			return fail("extends unknown provider %q", raw.extends)
		}
		if name, _ := raw.fields["name"].(string); name == "" {
			return fail("uses 'extends: %s' but does not declare its own 'name'", raw.extends)
		}
		if err := r.resolve(raw.extends, append(chain, id)); err != nil {
			return err
		}
		fields = deepMerge(r.merged[raw.extends], raw.fields)
		fields["id"] = id
		fields["name"] = raw.fields["name"]
	}
	delete(fields, "extends")

	if err := validateProvider(fields, r.opts); err != nil {
		return fail("%v", err)
	}
	p, err := decodeProvider(fields)
	if err != nil {
		return fail("%v", err)
	}
	p.Extends = raw.extends
	r.merged[id] = fields
	r.resolved[id] = p
	return nil
}

// deepMerge overlays child on base: maps merge recursively, everything else (arrays, scalars, null) replaces.
func deepMerge(base, child map[string]any) map[string]any {
	out := maps.Clone(base)
	for key, childVal := range child {
		if key == "extends" {
			continue
		}
		baseMap, baseIsMap := base[key].(map[string]any)
		childMap, childIsMap := childVal.(map[string]any)
		if baseIsMap && childIsMap {
			out[key] = deepMerge(baseMap, childMap)
		} else {
			out[key] = childVal
		}
	}
	return out
}

func decodeProvider(fields map[string]any) (*Provider, error) {
	data, err := yaml.Marshal(fields)
	if err != nil {
		return nil, err
	}
	var p Provider
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	if p.OAuth2 != nil && p.OAuth2.RevokeScope == "" {
		p.OAuth2.RevokeScope = revokeScopeToken
	}
	if p.APIKey != nil {
		p.API.APIKeyAuthPrefix = p.APIKey.AuthPrefix
	}
	return &p, nil
}
