package service

import (
	"testing"
)

func TestABodyIsKeptAsADigestWhenTheSecretsAreUnknown(t *testing.T) {
	body := recordBytes([]byte(`{"maybe":"a secret"}`), "application/json", nil, false)
	if body == nil || body.Text != "" || body.SHA256 == "" || body.Bytes != 20 {
		t.Errorf("body = %+v, want only its size and sha256", body)
	}
}

func TestASecretIsRedactedInEveryURLEncoding(t *testing.T) {
	for _, spelled := range []string{"1//a b", "1%2F%2Fa+b", "1%2F%2Fa%20b", "1%2f%2fa+b", "1%2f%2fa%20b"} {
		if got := ScrubSecrets("x="+spelled+"&y", "1//a b"); got != "x=[redacted]&y" {
			t.Errorf("%q: scrubbed = %q", spelled, got)
		}
	}
}
