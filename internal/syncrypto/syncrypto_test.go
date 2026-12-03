package syncrypto_test

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

type fixture struct {
	Envelope struct {
		RecipientPrivate string `yaml:"recipient_private"`
		RecipientPublic  string `yaml:"recipient_public"`
		EphemeralSeed    string `yaml:"ephemeral_seed"`
		Context          string `yaml:"context"`
		Plaintext        string `yaml:"plaintext"`
		Envelope         string `yaml:"envelope"`
	} `yaml:"envelope"`
	Commitment struct {
		GroupKey   string `yaml:"group_key"`
		Parent     string `yaml:"parent"`
		Epoch      int64  `yaml:"epoch"`
		Commitment string `yaml:"commitment"`
	} `yaml:"commitment"`
	Recovery struct {
		Key           string `yaml:"key"`
		Text          string `yaml:"text"`
		X25519Private string `yaml:"x25519_private"`
		Ed25519Seed   string `yaml:"ed25519_seed"`
		X25519Public  string `yaml:"x25519_public"`
		Ed25519Public string `yaml:"ed25519_public"`
	} `yaml:"recovery"`
	Op struct {
		GroupKey       string `yaml:"group_key"`
		IV             string `yaml:"iv"`
		Body           string `yaml:"body"`
		HeaderUnsealed string `yaml:"header_unsealed"`
		SealedBody     string `yaml:"sealed_body"`
	} `yaml:"op"`
}

func loadFixture(t *testing.T) fixture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "shared", "test-fixtures", "sync_crypto.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var f fixture
	if err := yaml.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func groupKey(t *testing.T, s string) syncrypto.GroupKey {
	t.Helper()
	var gk syncrypto.GroupKey
	copy(gk[:], b64(t, s))
	return gk
}

func TestEnvelopeMatchesTheFixture(t *testing.T) {
	f := loadFixture(t).Envelope
	recipient, err := ecdh.X25519().NewPrivateKey(b64(t, f.RecipientPrivate))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(recipient.PublicKey().Bytes(), b64(t, f.RecipientPublic)) {
		t.Fatal("recipient public key differs from the fixture")
	}
	sealed, err := syncrypto.Seal(bytes.NewReader(b64(t, f.EphemeralSeed)), recipient.PublicKey(), []byte(f.Plaintext), []byte(f.Context))
	if err != nil {
		t.Fatal(err)
	}
	if got := base64.StdEncoding.EncodeToString(sealed); got != f.Envelope {
		t.Errorf("envelope = %s\nwant      %s", got, f.Envelope)
	}
	opened, err := syncrypto.Open(recipient, b64(t, f.Envelope), []byte(f.Context))
	if err != nil || string(opened) != f.Plaintext {
		t.Errorf("Open = %q, %v", opened, err)
	}
}

func TestEnvelopeRefusesAnotherRecipientContextOrAFlippedBit(t *testing.T) {
	alice, _ := ecdh.X25519().GenerateKey(rand.Reader)
	bob, _ := ecdh.X25519().GenerateKey(rand.Reader)
	sealed, err := syncrypto.Seal(rand.Reader, alice.PublicKey(), []byte("group key"), []byte("ctx"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := syncrypto.Open(bob, sealed, []byte("ctx")); err == nil {
		t.Error("another recipient opened the envelope")
	}
	if _, err := syncrypto.Open(alice, sealed, []byte("other")); err == nil {
		t.Error("the envelope opened under another context")
	}
	for i := range sealed {
		flipped := bytes.Clone(sealed)
		flipped[i] ^= 1
		if _, err := syncrypto.Open(alice, flipped, []byte("ctx")); err == nil {
			t.Fatalf("a flipped bit at %d still opened", i)
		}
	}
	if _, err := syncrypto.Open(alice, sealed[:20], []byte("ctx")); err == nil {
		t.Error("a truncated envelope opened")
	}
}

func TestCommitmentMatchesTheFixture(t *testing.T) {
	f := loadFixture(t).Commitment
	gk := groupKey(t, f.GroupKey)
	if got := syncrypto.Commitment(gk, f.Parent, f.Epoch); got != f.Commitment {
		t.Errorf("commitment = %s, want %s", got, f.Commitment)
	}
	if syncrypto.Commitment(gk, f.Parent, f.Epoch+1) == f.Commitment {
		t.Error("the commitment does not bind the epoch")
	}
}

func TestRecoveryKeyMatchesTheFixture(t *testing.T) {
	f := loadFixture(t).Recovery
	var key syncrypto.RecoveryKey
	copy(key[:], b64(t, f.Key))
	if key.Text() != f.Text {
		t.Errorf("text = %s, want %s", key.Text(), f.Text)
	}
	for _, typed := range []string{f.Text, strings.ToLower(f.Text), strings.ReplaceAll(f.Text, "-", " "), " " + f.Text + "\n"} {
		parsed, err := syncrypto.ParseRecoveryKey(typed)
		if err != nil || parsed != key {
			t.Errorf("ParseRecoveryKey(%q) = %v", typed, err)
		}
	}
	if _, err := syncrypto.ParseRecoveryKey(f.Text[:len(f.Text)-1]); err == nil {
		t.Error("a short recovery key parsed")
	}
	if !bytes.Equal(key.Exchange().Bytes(), b64(t, f.X25519Private)) || !bytes.Equal(key.Exchange().PublicKey().Bytes(), b64(t, f.X25519Public)) {
		t.Error("the recovery X25519 key differs from the fixture")
	}
	if !bytes.Equal(key.Signer().Seed(), b64(t, f.Ed25519Seed)) || !bytes.Equal(key.Signer().Public().(ed25519.PublicKey), b64(t, f.Ed25519Public)) {
		t.Error("the recovery Ed25519 key differs from the fixture")
	}
}

func TestGroupKeySealingMatchesTheFixture(t *testing.T) {
	f := loadFixture(t).Op
	gk := groupKey(t, f.GroupKey)
	aad := append([]byte("addition-sync-op/v1\x00"), f.HeaderUnsealed...)
	sealed, err := syncrypto.SealWithGroupKey(bytes.NewReader(b64(t, f.IV)), gk, []byte(f.Body), aad)
	if err != nil {
		t.Fatal(err)
	}
	if sealed != f.SealedBody {
		t.Errorf("sealed = %s\nwant     %s", sealed, f.SealedBody)
	}
	opened, err := syncrypto.OpenWithGroupKey(gk, f.SealedBody, aad)
	if err != nil || string(opened) != f.Body {
		t.Errorf("open = %q, %v", opened, err)
	}
	if _, err := syncrypto.OpenWithGroupKey(gk, f.SealedBody, aad[:len(aad)-1]); err == nil {
		t.Error("the body opened under another header")
	}
}

func TestSignaturesAreDomainSeparated(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := syncrypto.Sign(priv, "addition-sync-change/v1", []byte("msg"))
	if !syncrypto.Verify(pub, "addition-sync-change/v1", []byte("msg"), sig) {
		t.Fatal("a valid signature failed")
	}
	if syncrypto.Verify(pub, "addition-sync-accept/v1", []byte("msg"), sig) {
		t.Error("a signature verified under another domain")
	}
	if syncrypto.Verify(pub[:10], "addition-sync-change/v1", []byte("msg"), sig) || syncrypto.Verify(pub, "addition-sync-change/v1", []byte("msg"), sig[:10]) {
		t.Error("a malformed key or signature verified")
	}
}

func TestWordsAreStableAndDependOnEveryPart(t *testing.T) {
	a := syncrypto.Words([]byte("group"), []byte("enroll"), []byte("keys"))
	if len(a) != 6 {
		t.Fatalf("words = %v", a)
	}
	if strings.Join(a, " ") != strings.Join(syncrypto.Words([]byte("group"), []byte("enroll"), []byte("keys")), " ") {
		t.Error("words are not stable")
	}
	if strings.Join(a, " ") == strings.Join(syncrypto.Words([]byte("group"), []byte("enroll"), []byte("keyz")), " ") {
		t.Error("words ignore a part")
	}
	if strings.Join(a, " ") == strings.Join(syncrypto.Words([]byte("groupe"), []byte("nroll"), []byte("keys")), " ") {
		t.Error("parts are not length-prefixed")
	}
}

func TestGroupKeysFormatRedacted(t *testing.T) {
	gk, err := syncrypto.NewGroupKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{fmtV(gk), fmtV(syncrypto.RecoveryKey(gk))} {
		if !strings.Contains(s, "redacted") {
			t.Errorf("formatted key = %q", s)
		}
	}
}
