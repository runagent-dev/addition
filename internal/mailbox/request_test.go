package mailbox_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/runagent-dev/addition/internal/mailbox"
)

type requestFixture struct {
	Request struct {
		SignerSeed   string `yaml:"signer_seed"`
		SignerPublic string `yaml:"signer_public"`
		Body         string `yaml:"body"`
		Method       string `yaml:"method"`
		Path         string `yaml:"path"`
		Query        string `yaml:"query"`
		Date         int64  `yaml:"date"`
		Nonce        string `yaml:"nonce"`
		Signer       string `yaml:"signer"`
		Message      string `yaml:"message"`
		Signature    string `yaml:"signature"`
	} `yaml:"request"`
	Invite struct {
		Secret    string `yaml:"secret"`
		Token     string `yaml:"token"`
		TokenHash string `yaml:"token_hash"`
	} `yaml:"invite"`
	SigV4 struct {
		AccessKeyID     string `yaml:"access_key_id"`
		SecretAccessKey string `yaml:"secret_access_key"`
		Region          string `yaml:"region"`
		Date            string `yaml:"date"`
		Method          string `yaml:"method"`
		URL             string `yaml:"url"`
		Range           string `yaml:"range"`
		PayloadHash     string `yaml:"payload_hash"`
		Authorization   string `yaml:"authorization"`
	} `yaml:"sigv4"`
}

func loadRequestFixture(t *testing.T) requestFixture {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "shared", "test-fixtures", "mailbox_request.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var f requestFixture
	if err := yaml.Unmarshal(data, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func b64(t *testing.T, s string) []byte {
	t.Helper()
	out, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestTheRequestSignatureMatchesTheFixture(t *testing.T) {
	f := loadRequestFixture(t).Request
	key := ed25519.NewKeyFromSeed(b64(t, f.SignerSeed))
	if !bytes.Equal(key.Public().(ed25519.PublicKey), b64(t, f.SignerPublic)) {
		t.Fatal("the fixture's public key does not follow from its seed")
	}
	r := mailbox.Request{V: 1, Method: f.Method, Path: f.Path, Query: f.Query, Date: f.Date, Nonce: f.Nonce,
		Body: mailbox.BodyHash([]byte(f.Body)), Signer: f.Signer}
	if got := string(r.Message()); got != "addition-mailbox-request/v1\x00"+f.Message {
		t.Fatalf("message =\n%s\nwant\n%s", got, f.Message)
	}
	sig := mailbox.SignRequest(key, r)
	if base64.StdEncoding.EncodeToString(sig) != f.Signature {
		t.Fatalf("signature = %s", base64.StdEncoding.EncodeToString(sig))
	}
	if !mailbox.VerifyRequest(key.Public().(ed25519.PublicKey), r, sig) {
		t.Fatal("the fixture's signature does not verify")
	}
	r.Query = "after=1"
	if mailbox.VerifyRequest(key.Public().(ed25519.PublicKey), r, sig) {
		t.Fatal("a signature verified for another query")
	}
}

func TestTheInviteTokenAndItsHashMatchTheFixture(t *testing.T) {
	f := loadRequestFixture(t).Invite
	secret, _ := hex.DecodeString(f.Secret)
	token := mailbox.InviteToken(secret)
	if hex.EncodeToString(token) != f.Token {
		t.Fatalf("token = %x", token)
	}
	if mailbox.TokenHash(token) != f.TokenHash {
		t.Fatalf("token hash = %s", mailbox.TokenHash(token))
	}
}

func TestSigV4MatchesTheAWSExample(t *testing.T) {
	f := loadRequestFixture(t).SigV4
	req, err := http.NewRequest(f.Method, f.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Range", f.Range)
	at, err := time.Parse("20060102T150405Z", f.Date)
	if err != nil {
		t.Fatal(err)
	}
	creds := mailbox.S3Credentials{AccessKeyID: f.AccessKeyID, SecretAccessKey: f.SecretAccessKey}
	mailbox.SignS3Request(req, f.PayloadHash, creds, f.Region, at)
	if got := req.Header.Get("Authorization"); got != f.Authorization {
		t.Fatalf("Authorization =\n%s\nwant\n%s", got, f.Authorization)
	}
	if req.Header.Get("X-Amz-Date") != f.Date || req.Header.Get("X-Amz-Content-Sha256") != f.PayloadHash {
		t.Fatalf("headers = %v", req.Header)
	}
}
