package service

import (
	"strings"
	"testing"
)

func TestABodyIsKeptAsADigestWhenTheSecretsAreUnknown(t *testing.T) {
	body := recordBytes([]byte(`{"maybe":"a secret"}`), "application/json", nil, false)
	if body == nil || body.Text != "" || body.SHA256 == "" || body.Bytes != 20 {
		t.Errorf("body = %+v, want only its size and sha256", body)
	}
}

func TestSecretFormsCoverEveryEncoding(t *testing.T) {
	forms := secretForms([]string{"1//a b"})
	for _, want := range []string{"1//a b", "1%2F%2Fa+b", "1%2F%2Fa%20b", "1%2f%2fa+b", "1%2f%2fa%20b"} {
		found := false
		for _, f := range forms {
			found = found || f == want
		}
		if !found {
			t.Errorf("forms %v lack %q", forms, want)
		}
	}
	if scrubbed := scrub("x=1%2f%2fa+b", forms); strings.Contains(scrubbed, "a+b") {
		t.Errorf("scrub left %q", scrubbed)
	}
}
