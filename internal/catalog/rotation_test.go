package catalog

import (
	"io/fs"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/runagent-dev/addition/shared"
)

func TestRotationPagesAreDecodedAndInheritedThroughExtends(t *testing.T) {
	c := mustLoad(t, providerFS(map[string]string{
		"base.yaml": baseProvider + `rotation:
  app_access_url: "https://example.com/connections"
  client_console_url: "https://console.example.com/clients"
`,
		"child.yaml": "id: \"child\"\nname: \"Child\"\nextends: \"base\"\n",
	}))
	for _, id := range []string{"base", "child"} {
		p := mustProvider(t, c, id)
		if p.Rotation.AppAccessURL != "https://example.com/connections" || p.Rotation.ClientConsoleURL != "https://console.example.com/clients" {
			t.Errorf("%s rotation = %+v", id, p.Rotation)
		}
	}
}

func TestRotationFieldsAreValidated(t *testing.T) {
	for name, block := range map[string]string{
		"not a mapping":      "rotation: \"https://example.com\"\n",
		"unknown field":      "rotation:\n  revoke_page: \"https://example.com/x\"\n",
		"plain http":         "rotation:\n  app_access_url: \"http://example.com/connections\"\n",
		"credentials in url": "rotation:\n  token_page_url: \"https://user:pw@example.com/tokens\"\n",
		"empty":              "rotation:\n  client_console_url: \"\"\n",
		"whitespace":         "rotation:\n  app_access_url: \"https://example.com/a b\"\n",
	} {
		_, err := Load(providerFS(map[string]string{"base.yaml": baseProvider + block}))
		if err == nil || !strings.Contains(err.Error(), "rotation") {
			t.Errorf("%s: err = %v, want a rotation field error", name, err)
		}
	}
}

func TestEveryShippedProviderNamesItsRotationPages(t *testing.T) {
	c := shipped(t)
	for _, p := range c.Providers() {
		if p.OAuth2 != nil && (p.Rotation.AppAccessURL == "" || p.Rotation.ClientConsoleURL == "") {
			t.Errorf("%s connects with OAuth but lacks rotation.app_access_url or rotation.client_console_url: %+v", p.ID, p.Rotation)
		}
		if p.APIKey != nil && p.Rotation.TokenPageURL == "" {
			t.Errorf("%s takes a token but lacks rotation.token_page_url", p.ID)
		}
	}
}

// Slack's token rotation is opt-in per app and cannot be turned off; a Slack app without it gets no refresh
// token at all, so classifying Slack as rotating costs nothing for those and is the only safe answer for the rest.
func TestSlackIsClassifiedAsRotatingInItsOwnFile(t *testing.T) {
	data, err := fs.ReadFile(shared.FS, "providers/slack.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		OAuth2 map[string]any `yaml:"oauth2"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if v, present := raw.OAuth2["refresh_token_rotates"]; !present || v != true {
		t.Errorf("slack.yaml oauth2.refresh_token_rotates = %#v, want an explicit true", v)
	}
	if !strings.Contains(string(data), "docs.slack.dev/authentication/using-token-rotation") {
		t.Error("slack.yaml does not cite Slack's token rotation documentation")
	}
	p := mustProvider(t, shipped(t), "slack")
	if !p.OAuth2.RotatesRefreshTokens() || p.OAuth2.RevokesGrant() || p.OAuth2.RevokeURL == "" {
		t.Errorf("slack: rotates %v, grant-wide %v, revoke %q; want a rotating, per-token revocable provider",
			p.OAuth2.RotatesRefreshTokens(), p.OAuth2.RevokesGrant(), p.OAuth2.RevokeURL)
	}
}

func TestRotationURLsNeedAHostNameAndErrorsNeverEchoThem(t *testing.T) {
	for _, raw := range []string{"https://:443/x", "https:///path", "https://secret-token@example.com/x"} {
		_, err := Load(providerFS(map[string]string{"base.yaml": baseProvider + "rotation:\n  app_access_url: \"" + raw + "\"\n"}))
		if err == nil {
			t.Errorf("%q was accepted", raw)
			continue
		}
		if strings.Contains(err.Error(), raw) || strings.Contains(err.Error(), "secret-token") {
			t.Errorf("the error echoes the URL: %v", err)
		}
	}
}

func TestRevokeTokenKindsAreDataAndDecideWhatIsSent(t *testing.T) {
	for _, bad := range []string{"[]", "[\"id\"]", "[\"access\", \"access\"]", "\"access\""} {
		block := strings.Replace(baseProvider, "  revoke_url: \"https://example.com/revoke\"\n",
			"  revoke_url: \"https://example.com/revoke\"\n  revoke_token_kinds: "+bad+"\n", 1)
		if _, err := Load(providerFS(map[string]string{"base.yaml": block})); err == nil || !strings.Contains(err.Error(), "revoke_token_kinds") {
			t.Errorf("revoke_token_kinds %s: err = %v", bad, err)
		}
	}
	accessOnly := &OAuth2{RevokeURL: "https://x.example/revoke", RevokeTokenKinds: []string{TokenKindAccess}}
	if got := accessOnly.RevocableToken("a", "r"); got != "a" {
		t.Errorf("an access-only endpoint gets %q", got)
	}
	if got := accessOnly.RevocableToken("", "r"); got != "" || accessOnly.RevokesRefreshTokenAlone() {
		t.Errorf("an access-only endpoint was offered the refresh token: %q", got)
	}
	both := &OAuth2{RevokeURL: "https://x.example/revoke"}
	if got := both.RevocableToken("a", "r"); got != "r" || !both.RevokesRefreshTokenAlone() {
		t.Errorf("the default prefers the refresh token: %q", got)
	}
	slack := mustProvider(t, shipped(t), "slack")
	if slices.Equal(slack.OAuth2.RevokeTokenKinds, []string{TokenKindAccess}) == false {
		t.Errorf("slack revoke_token_kinds = %v, want [access] (auth.revoke revokes access tokens)", slack.OAuth2.RevokeTokenKinds)
	}
}

func TestRotationPagesMustBeOnPublicDNSNames(t *testing.T) {
	for _, raw := range []string{"https://127.0.0.1/x", "https://[::1]/x", "https://localhost/x", "https://app.localhost/x",
		"https://intranet/x", "https://exa_mple.com/x", "https://-bad.example/x", "https://10.0.0.1:8443/x",
		"https://0x7f.1/x", "https://0177.0.0.1/x", "https://2130706433/x", "https://0x7f000001/x", "https://127.1/x", "https://a.0x7f/x"} {
		if _, err := Load(providerFS(map[string]string{"base.yaml": baseProvider + "rotation:\n  app_access_url: \"" + raw + "\"\n"})); err == nil {
			t.Errorf("%q was accepted", raw)
		}
	}
	if _, err := Load(providerFS(map[string]string{"base.yaml": baseProvider + "rotation:\n  app_access_url: \"https://myaccount.google.com/x\"\n"})); err != nil {
		t.Errorf("a public page was refused: %v", err)
	}
}

func TestNestedRevokeTokenKindsAreAValidationError(t *testing.T) {
	for _, bad := range []string{"[[\"access\"]]", "[{\"a\": 1}]", "{\"access\": true}"} {
		block := strings.Replace(baseProvider, "  revoke_url: \"https://example.com/revoke\"\n",
			"  revoke_url: \"https://example.com/revoke\"\n  revoke_token_kinds: "+bad+"\n", 1)
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("revoke_token_kinds %s panicked: %v", bad, r)
				}
			}()
			if _, err := Load(providerFS(map[string]string{"base.yaml": block})); err == nil {
				t.Errorf("revoke_token_kinds %s was accepted", bad)
			}
		}()
	}
}
