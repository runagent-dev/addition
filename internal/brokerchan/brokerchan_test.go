package brokerchan_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/runagent-dev/addition/internal/brokerchan"
)

type vectors struct {
	Broker struct {
		SigningSeed  string `yaml:"ed25519_seed"`
		ExchangeSeed string `yaml:"x25519_seed"`
		Signing      string `yaml:"ed25519"`
		Exchange     string `yaml:"x25519"`
		Fingerprint  string `yaml:"fingerprint"`
	} `yaml:"broker"`
	Client struct {
		Seed string `yaml:"seed"`
		Key  string `yaml:"key"`
		ID   string `yaml:"id"`
	} `yaml:"client"`
	Invite struct {
		Secret  string `yaml:"secret"`
		ID      string `yaml:"id"`
		MACKey  string `yaml:"mac_key"`
		URL     string `yaml:"url"`
		Expires int64  `yaml:"expires"`
		Code    string `yaml:"code"`
	} `yaml:"invite"`
	Pair struct {
		Request        string   `yaml:"request"`
		Reply          string   `yaml:"reply"`
		ReplySignature string   `yaml:"reply_signature"`
		Words          []string `yaml:"words"`
	} `yaml:"pair"`
	Request struct {
		Date          int64  `yaml:"date"`
		Nonce         string `yaml:"nonce"`
		ReplySeed     string `yaml:"reply_seed"`
		EphemeralSeed string `yaml:"ephemeral_seed"`
		Plaintext     string `yaml:"plaintext"`
		Sealed        string `yaml:"sealed"`
		Header        string `yaml:"header"`
		Signature     string `yaml:"signature"`
		Hash          string `yaml:"hash"`
	} `yaml:"request"`
	Response struct {
		EphemeralSeed string `yaml:"ephemeral_seed"`
		Plaintext     string `yaml:"plaintext"`
		Sealed        string `yaml:"sealed"`
		Signature     string `yaml:"signature"`
	} `yaml:"response"`
	Unattended struct {
		Value string `yaml:"value"`
	} `yaml:"unattended"`
}

func load(t *testing.T) vectors {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "shared", "test-fixtures", "broker_channel.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := yaml.Unmarshal(data, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func unb64(t *testing.T, s string) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func parties(t *testing.T, v vectors) (brokerchan.Keys, ed25519.PrivateKey) {
	t.Helper()
	keys, err := brokerchan.KeysFromSeeds(unhex(t, v.Broker.SigningSeed), unhex(t, v.Broker.ExchangeSeed))
	if err != nil {
		t.Fatal(err)
	}
	return keys, ed25519.NewKeyFromSeed(unhex(t, v.Client.Seed))
}

func TestFixtureIdentitiesAndInvite(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	identity := keys.Identity()
	if !bytes.Equal(identity.Signing, unb64(t, v.Broker.Signing)) || !bytes.Equal(identity.Exchange, unb64(t, v.Broker.Exchange)) {
		t.Fatal("the broker's public keys differ from the fixture")
	}
	if got := identity.Fingerprint(); got != v.Broker.Fingerprint {
		t.Errorf("fingerprint = %s, want %s", got, v.Broker.Fingerprint)
	}
	public := client.Public().(ed25519.PublicKey)
	if got := brokerchan.ClientID(public); got != v.Client.ID {
		t.Errorf("client id = %s, want %s", got, v.Client.ID)
	}

	invite := brokerchan.Invite{Fingerprint: v.Broker.Fingerprint, Secret: unhex(t, v.Invite.Secret), URL: v.Invite.URL,
		Expires: time.Unix(v.Invite.Expires, 0).UTC()}
	if got := invite.Code(); got != v.Invite.Code {
		t.Errorf("code = %s, want %s", got, v.Invite.Code)
	}
	parsed, err := brokerchan.ParseInvite(" " + strings.ToLower(v.Invite.Code) + "\n")
	if err != nil {
		t.Fatal(err)
	}
	if parsed.URL != v.Invite.URL || parsed.Fingerprint != v.Broker.Fingerprint || !parsed.Expires.Equal(invite.Expires) ||
		!bytes.Equal(parsed.Secret, invite.Secret) {
		t.Errorf("parsed = %+v", parsed)
	}
	if parsed.ID() != v.Invite.ID || hex.EncodeToString(parsed.MACKey()) != v.Invite.MACKey {
		t.Error("the invite id or MAC key differs from the fixture")
	}
	if words := brokerchan.Words(identity, public, v.Invite.ID); !slices.Equal(words, v.Pair.Words) {
		t.Errorf("words = %v, want %v", words, v.Pair.Words)
	}
}

func TestFixturePairing(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	macKey := unhex(t, v.Invite.MACKey)

	body := brokerchan.NewPairRequest(v.Broker.Fingerprint, v.Invite.ID, macKey, client)
	if string(body) != v.Pair.Request {
		t.Fatalf("pair request = %s", body)
	}
	req, err := brokerchan.ParsePairRequest(body)
	if err != nil || !req.Verify(v.Broker.Fingerprint, macKey) {
		t.Fatalf("the pair request does not verify: %v", err)
	}
	if req.Verify(v.Broker.Fingerprint, make([]byte, 32)) || req.Verify(strings.Repeat("0", 64), macKey) {
		t.Error("a pair request verified with another MAC key or broker")
	}

	reply, sig := keys.SignPairReply(body, brokerchan.PairReply{V: 1, State: "pending", Client: v.Client.ID})
	if string(reply) != v.Pair.Reply || base64.StdEncoding.EncodeToString(sig) != v.Pair.ReplySignature {
		t.Fatalf("pair reply = %s", reply)
	}
	opened, err := brokerchan.OpenPairReply(keys.Identity(), body, reply, sig)
	if err != nil || opened.State != "pending" || opened.Client != v.Client.ID {
		t.Fatalf("open reply: %+v %v", opened, err)
	}
	if _, err := brokerchan.OpenPairReply(keys.Identity(), append(body, ' '), reply, sig); err == nil {
		t.Error("a reply was accepted for another request")
	}
}

func TestFixtureChannel(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	var want brokerchan.Request
	if err := json.Unmarshal([]byte(v.Request.Plaintext), &want); err != nil {
		t.Fatal(err)
	}
	random := bytes.NewReader(slices.Concat(unhex(t, v.Request.Nonce), unhex(t, v.Request.ReplySeed), unhex(t, v.Request.EphemeralSeed)))
	sealed, err := brokerchan.SealRequest(random, keys.Identity(), client, time.UnixMilli(v.Request.Date), want)
	if err != nil {
		t.Fatal(err)
	}
	header, _ := json.Marshal(sealed.Header)
	if string(header) != v.Request.Header {
		t.Errorf("header = %s", header)
	}
	if base64.StdEncoding.EncodeToString(sealed.Body) != v.Request.Sealed {
		t.Error("the sealed request differs from the fixture")
	}
	if base64.StdEncoding.EncodeToString(sealed.Signature) != v.Request.Signature || sealed.Header.Hash() != v.Request.Hash {
		t.Error("the signature or request hash differs from the fixture")
	}
	if !sealed.Header.Verify(client.Public().(ed25519.PublicKey), sealed.Signature) {
		t.Error("the header does not verify")
	}
	opened, err := brokerchan.OpenRequest(keys, sealed.Header, sealed.Body)
	if err != nil || opened.Op != want.Op || string(opened.Args) != string(want.Args) || opened.Caller != want.Caller {
		t.Fatalf("open request: %+v %v", opened, err)
	}

	var response brokerchan.Response
	if err := json.Unmarshal([]byte(v.Response.Plaintext), &response); err != nil {
		t.Fatal(err)
	}
	body, sig, err := keys.SealResponse(bytes.NewReader(unhex(t, v.Response.EphemeralSeed)), v.Request.Hash, opened.ReplyKey, response)
	if err != nil {
		t.Fatal(err)
	}
	if base64.StdEncoding.EncodeToString(body) != v.Response.Sealed || base64.StdEncoding.EncodeToString(sig) != v.Response.Signature {
		t.Error("the sealed response differs from the fixture")
	}
	got, err := sealed.OpenResponse(keys.Identity(), body, sig)
	if err != nil || !bytes.Equal(got.Stdout, response.Stdout) {
		t.Fatalf("open response: %v", err)
	}
}

func freshRequest(t *testing.T, keys brokerchan.Keys, client ed25519.PrivateKey) *brokerchan.Sealed {
	t.Helper()
	sealed, err := brokerchan.SealRequest(nil, keys.Identity(), client, time.UnixMilli(1_800_000_000_000),
		brokerchan.Request{Op: "accounts.list"})
	if err != nil {
		t.Fatal(err)
	}
	return sealed
}

func TestAResponseOpensOnlyForItsRequest(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	first, second := freshRequest(t, keys, client), freshRequest(t, keys, client)
	opened, err := brokerchan.OpenRequest(keys, first.Header, first.Body)
	if err != nil {
		t.Fatal(err)
	}
	body, sig, err := keys.SealResponse(nil, first.Header.Hash(), opened.ReplyKey, brokerchan.Response{Stdout: []byte("one")})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := second.OpenResponse(keys.Identity(), body, sig); err == nil {
		t.Error("another request accepted the response")
	}
	other, err := brokerchan.NewKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.OpenResponse(other.Identity(), body, sig); err == nil {
		t.Error("a response signed by another broker was accepted")
	}
	body[len(body)-1] ^= 1
	if _, err := first.OpenResponse(keys.Identity(), body, sig); err == nil {
		t.Error("a changed response was accepted")
	}
}

func TestARequestCannotBeMoved(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	sealed := freshRequest(t, keys, client)
	moved := sealed.Header
	moved.Client = strings.Repeat("a", 32)
	if _, err := brokerchan.OpenRequest(keys, moved, sealed.Body); err == nil {
		t.Error("the sealed body opened under another client id")
	}
	later := sealed.Header
	later.Date++
	if _, err := brokerchan.OpenRequest(keys, later, sealed.Body); err == nil {
		t.Error("the sealed body opened under another date")
	}
	if later.Verify(client.Public().(ed25519.PublicKey), sealed.Signature) {
		t.Error("the signature covered another header")
	}
}

func TestUnattendedValue(t *testing.T) {
	v := load(t)
	keys, client := parties(t, v)
	remote := brokerchan.Remote{URL: v.Invite.URL, Broker: keys.Identity(), Key: client}
	if got := remote.Value(); got != v.Unattended.Value {
		t.Errorf("value = %s", got)
	}
	parsed, err := brokerchan.ParseRemoteValue(v.Unattended.Value)
	if err != nil || parsed.URL != remote.URL || parsed.Broker.Fingerprint() != v.Broker.Fingerprint || !parsed.Key.Equal(client) {
		t.Fatalf("parsed = %+v %v", parsed.URL, err)
	}
	for _, bad := range []string{"", "addn-remote1.", "addn-remote1.e30", v.Invite.Code, v.Unattended.Value + "x"} {
		if _, err := brokerchan.ParseRemoteValue(bad); err == nil {
			t.Errorf("%.20q was accepted", bad)
		}
	}
}

func TestInviteRefusesOtherCodes(t *testing.T) {
	for _, bad := range []string{"", "AAAA-BBBB", strings.Repeat("A", 200), "not a code !"} {
		if _, err := brokerchan.ParseInvite(bad); err == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestBrokerURLRules(t *testing.T) {
	for raw, want := range map[string]string{
		"https://home.tailnet.ts.net":  "https://home.tailnet.ts.net",
		"https://home.tailnet.ts.net/": "https://home.tailnet.ts.net",
		"HTTPS://Home.example:8443":    "https://Home.example:8443",
		"http://127.0.0.1:8788":        "http://127.0.0.1:8788",
		"http://localhost:8788":        "http://localhost:8788",
		"http://[::1]:8788":            "http://[::1]:8788",
	} {
		if got, err := brokerchan.CheckURL(raw); err != nil || got != want {
			t.Errorf("CheckURL(%q) = %q, %v; want %q", raw, got, err, want)
		}
	}
	for _, bad := range []string{"http://home.example", "http://100.64.0.1:8788", "ftp://x", "https://", "https://u:p@x", "https://x/path",
		"https://x?q=1", "https://x#f", "x.example", "https://[fe80::1%25eth0]"} {
		if _, err := brokerchan.CheckURL(bad); err == nil {
			t.Errorf("CheckURL(%q) was accepted", bad)
		}
	}
}
