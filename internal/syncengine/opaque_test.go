package syncengine

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

// An op that fails validation lends the exposure list nothing it says: no provider, alias or client id.
func TestAnInvalidOpIsAnOpaqueExposure(t *testing.T) {
	fields, _ := json.Marshal(vault.ConnectionFields{Provider: "gmail", Alias: "ghp_0123456789abcdefghijklmnopqrstuvwxyzAB",
		ConnectionID: "00000000-0000-4000-8000-0000000000c1", Credential: &vault.CredentialFields{Kind: "oauth2", AccessToken: "ya29.x"}})
	device := "00000000-0000-4000-8000-0000000000d1"
	body := vault.OpBody{Version: vault.OpVersion, Origin: device, Record: "00000000-0000-4000-8000-0000000000a1", Kind: vault.OpConnection, Fields: fields}
	c := candidateOf(CoreHeader{Device: device, Seq: 3}, body)
	if c.Kind != ExposureOpaque || c.Provider != "" || c.Alias != "" || c.Connection != "" {
		t.Errorf("candidate = %+v, want an opaque exposure", c.Exposure)
	}
	if strings.Contains(c.Record, "ghp_") || strings.Contains(c.Record, body.Record) {
		t.Errorf("the opaque exposure names %q", c.Record)
	}
}
