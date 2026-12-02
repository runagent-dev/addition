package catalog

import (
	"strings"
	"testing"
)

func withRotation(value string) string {
	return strings.Replace(baseProvider, "  client_auth_method: \"body\"\n", "  client_auth_method: \"body\"\n  refresh_token_rotates: "+value+"\n", 1)
}

// An unclassified provider is treated as rotating, the safe side: its refresh token then never leaves its device.
func TestRefreshTokenRotationDefaultsToRotating(t *testing.T) {
	c := mustLoad(t, providerFS(map[string]string{"base.yaml": baseProvider}))

	if !mustProvider(t, c, "base").OAuth2.RotatesRefreshTokens() {
		t.Error("a provider without refresh_token_rotates must count as rotating")
	}
}

func TestRefreshTokenRotationIsDataAndInherited(t *testing.T) {
	child := "id: child\nname: Child\nauth_type: oauth2\nextends: base\n"
	c := mustLoad(t, providerFS(map[string]string{"base.yaml": withRotation("false"), "child.yaml": child}))

	for _, id := range []string{"base", "child"} {
		if mustProvider(t, c, id).OAuth2.RotatesRefreshTokens() {
			t.Errorf("%s rotates, want refresh_token_rotates: false inherited", id)
		}
	}
}

func TestRefreshTokenRotationRefusesNonBooleans(t *testing.T) {
	for _, value := range []string{`"no"`, `1`, `"false"`} {
		wantLoadError(t, providerFS(map[string]string{"x.yaml": withRotation(value)}), "x.yaml", "oauth2.refresh_token_rotates")
	}
}

func TestShippedRotationClassification(t *testing.T) {
	c := shipped(t)

	for _, p := range c.Providers() {
		if p.OAuth2 == nil {
			continue
		}
		wantRotates := p.ID == "slack"
		if got := p.OAuth2.RotatesRefreshTokens(); got != wantRotates {
			t.Errorf("%s rotates = %v, want %v", p.ID, got, wantRotates)
		}
	}
}
