package catalog

import (
	"io/fs"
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
