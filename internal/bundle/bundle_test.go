package bundle

import (
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

var created = time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

const strongPassphrase = "correct-HORSE-battery-staple-42-violet"

func samplePayload() Payload {
	return Payload{
		Clients: []Client{{Provider: "google", ClientID: "1234.apps.googleusercontent.com", ClientSecret: "GOCSPX-secret"}},
		Accounts: []Account{
			{
				Provider: "gmail", Alias: "work", Identity: "me@work.example", Subject: "1001",
				Scopes: []string{"openid"}, Status: "active",
				Credential: &Credential{
					Kind: "oauth2", AccessToken: "ya29.access", RefreshToken: "1//refresh", TokenType: "Bearer",
					ExpiresAt: time.Date(2026, 12, 2, 11, 0, 0, 0, time.UTC),
				},
			},
			{
				Provider: "clickup", Alias: "main", Identity: "octo", Subject: "42", Scopes: []string{}, Status: "active",
				Credential: &Credential{Kind: "api_key", AccessToken: "pk_live_token", TokenType: "Bearer"},
			},
		},
		Defaults: map[string]string{"gmail": "work"},
	}
}

func TestSealThenOpenRoundTrips(t *testing.T) {
	want := samplePayload()
	data, err := Seal(want, strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}

	got, header, err := Open(data, strongPassphrase)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("opened payload = %+v, want %+v", got, want)
	}
	if header.KDF != KDFArgon2idV1 || header.Version != FormatVersion || !header.CreatedAt.Equal(created) {
		t.Errorf("header = %+v", header)
	}
	if header.Counts != (Counts{Clients: 1, Accounts: 2}) {
		t.Errorf("counts = %+v, want 1 client and 2 accounts", header.Counts)
	}
}

func TestABundleHoldsNoSecretInTheClear(t *testing.T) {
	data, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"GOCSPX-secret", "ya29.access", "1//refresh", "pk_live_token", "me@work.example", "gmail", "work", strongPassphrase} {
		if bytes.Contains(data, []byte(secret)) {
			t.Errorf("the bundle contains %q in the clear", secret)
		}
	}
}

func TestEverySealUsesAFreshSaltAndIV(t *testing.T) {
	a, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Error("two seals of the same payload are identical; salt and IV must be random")
	}
}

func TestAWrongPassphraseIsRefused(t *testing.T) {
	data, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(data, strongPassphrase+"x"); !errors.Is(err, ErrWrongPassphrase) {
		t.Errorf("err = %v, want ErrWrongPassphrase", err)
	}
}

func TestAnyFlippedBitIsRefused(t *testing.T) {
	data, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	header, payload, _ := strings.Cut(string(data), "\n")
	cases := map[string]string{
		// counts are the one header field nothing else checks, so only the AAD can catch the change.
		"header":  strings.Replace(header, `"accounts":2`, `"accounts":3`, 1) + "\n" + payload,
		"payload": header + "\n" + flipBase64Char(payload, len(payload)/2),
	}
	for name, tampered := range cases {
		t.Run(name, func(t *testing.T) {
			if tampered == string(data) {
				t.Fatal("the test did not change the bundle")
			}
			if _, _, err := Open([]byte(tampered), strongPassphrase); err == nil {
				t.Error("a tampered bundle opened")
			}
		})
	}
}

func flipBase64Char(s string, i int) string {
	b := []byte(s)
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}

func TestAnUnknownKDFIsRefusedBeforeAnyKeyDerivation(t *testing.T) {
	data, err := Seal(samplePayload(), strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	derivations := 0
	real := deriveKey
	deriveKey = func(kdf string, passphrase string, salt []byte) ([]byte, error) {
		derivations++
		return real(kdf, passphrase, salt)
	}
	t.Cleanup(func() { deriveKey = real })

	tampered := strings.Replace(string(data), `"kdf":"`+KDFArgon2idV1+`"`, `"kdf":"argon2id-m4194304"`, 1)
	if _, _, err := Open([]byte(tampered), strongPassphrase); !errors.Is(err, ErrUnknownKDF) {
		t.Errorf("err = %v, want ErrUnknownKDF", err)
	}
	if derivations != 0 {
		t.Errorf("ran the KDF %d times for a header with an unknown profile", derivations)
	}
}

func TestMalformedBundlesAreRefused(t *testing.T) {
	cases := map[string]string{
		"empty":         "",
		"not json":      "hello\nAAAA\n",
		"wrong format":  `{"format":"something-else","version":1,"kdf":"argon2id-v1","salt":"AAAAAAAAAAAAAAAAAAAAAA=="}` + "\nAAAA\n",
		"newer version": `{"format":"addition-vault-bundle","version":99,"kdf":"argon2id-v1","salt":"AAAAAAAAAAAAAAAAAAAAAA=="}` + "\nAAAA\n",
		"no payload":    `{"format":"addition-vault-bundle","version":1,"kdf":"argon2id-v1","salt":"AAAAAAAAAAAAAAAAAAAAAA=="}`,
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := Open([]byte(data), strongPassphrase)
			if err == nil {
				t.Fatal("opened")
			}
			if errors.Is(err, ErrWrongPassphrase) {
				t.Errorf("err = %v; a malformed bundle is not a wrong passphrase", err)
			}
		})
	}
}

type bundleFixture struct {
	Passphrase string `yaml:"passphrase"`
	Payload    string `yaml:"payload"`
	Bundle     string `yaml:"bundle"`
	Salt       string `yaml:"salt"`
	IV         string `yaml:"iv"`
	CreatedAt  string `yaml:"created_at"`
}

func loadFixture(t *testing.T) bundleFixture {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "shared", "test-fixtures", "vault_bundle.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var f bundleFixture
	if err := yaml.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

// The fixture pins the wire format: header line, Argon2id profile, AAD and payload encoding.
func TestTheFixtureVectorOpensAndReproduces(t *testing.T) {
	f := loadFixture(t)
	payload, _, err := Open([]byte(f.Bundle), f.Passphrase)
	if err != nil {
		t.Fatalf("the fixture does not open: %v", err)
	}
	plain, err := encodePayload(payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(plain) != f.Payload {
		t.Errorf("payload = %s\nwant      %s", plain, f.Payload)
	}

	at, err := time.Parse(time.RFC3339, f.CreatedAt)
	if err != nil {
		t.Fatal(err)
	}
	again, err := sealWith(payload, f.Passphrase, at, mustBase64(t, f.Salt), mustBase64(t, f.IV))
	if err != nil {
		t.Fatal(err)
	}
	if string(again) != f.Bundle {
		t.Errorf("sealing the fixture payload with its salt and IV gave\n%s\nwant\n%s", again, f.Bundle)
	}
}

func TestGeneratedPassphrasesAreStrongAndDistinct(t *testing.T) {
	a, err := GeneratePassphrase()
	if err != nil {
		t.Fatal(err)
	}
	b, err := GeneratePassphrase()
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Error("two generated passphrases are equal")
	}
	if err := CheckPassphrase(a); err != nil {
		t.Errorf("a generated passphrase fails the strength check: %v", err)
	}
	groups := strings.Split(a, "-")
	if len(groups) < 6 {
		t.Errorf("passphrase %q is not in readable groups", a)
	}
	for _, g := range groups {
		if strings.Trim(g, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") != "" {
			t.Errorf("group %q is not base32", g)
		}
	}
}

func TestWeakPassphrasesAreRefused(t *testing.T) {
	for _, weak := range []string{
		"short",
		"aaaaaaaaaaaaaaaaaaaaaaaa",
		"abcdefghijklmnopqrstuvwxyz",
		"1234567890123456789012",
		"passwordpasswordpassword",
		"qwertyuiopasdfghjklzxcvbnm",
		"Xq7#Xq7#Xq7#Xq7#Xq7#Xq7#!",
		"Tq8#vL2!Tq8#vL2!Tq8#vL2!Tq8#vL2!9",
	} {
		if err := CheckPassphrase(weak); !errors.Is(err, ErrWeakPassphrase) {
			t.Errorf("CheckPassphrase(%q) = %v, want ErrWeakPassphrase", weak, err)
		}
	}
	for _, strong := range []string{strongPassphrase, "Tq8#vL2!pZ9@wN4$kR7&"} {
		if err := CheckPassphrase(strong); err != nil {
			t.Errorf("CheckPassphrase(%q) = %v, want nil", strong, err)
		}
	}
}

func mustBase64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestTheIssuingClientTravelsAndOldBundlesOpenUnstamped(t *testing.T) {
	want := samplePayload()
	want.Accounts[0].Credential.IssuerClientID = "1234.apps.googleusercontent.com"
	data, err := Seal(want, strongPassphrase, created)
	if err != nil {
		t.Fatal(err)
	}
	got, header, err := Open(data, strongPassphrase)
	if err != nil || got.Accounts[0].Credential.IssuerClientID != want.Accounts[0].Credential.IssuerClientID || header.Version != FormatVersion {
		t.Errorf("stamp after a roundtrip = %q, %v; want it kept with the format version unchanged", got.Accounts[0].Credential.IssuerClientID, err)
	}

	f := loadFixture(t)
	old, _, err := Open([]byte(f.Bundle), f.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range old.Accounts {
		if a.Credential != nil && a.Credential.IssuerClientID != "" {
			t.Errorf("an old bundle's %s:%s opened stamped", a.Provider, a.Alias)
		}
	}
}
