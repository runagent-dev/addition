// Package brokerchan holds the broker's wire formats and the client side of its channel: identities, invite codes,
// pairing, and requests and responses sealed and signed end to end. docs/sync-plan.md §6.1 and
// shared/test-fixtures/broker_channel.yaml pin every format here.
package brokerchan

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

// The device listener's routes and headers; date, nonce and body hash use the mailbox's header names.
const (
	IdentityPath    = "/broker/v1/identity"
	PairPath        = "/broker/v1/pair"
	RPCPath         = "/broker/v1/rpc"
	HeaderClient    = "Addition-Client"
	HeaderSignature = "Addition-Signature"
)

const (
	// Window is how far a request's date may be from the broker's clock.
	Window = 2 * time.Minute
	// InviteLifetime is how long an invite code works, once.
	InviteLifetime = 15 * time.Minute

	MaxPairRequest = 4 << 10
	// MaxCallBody and MaxResponseBody bound the request body a call forwards and the upstream body it returns.
	MaxCallBody       = 8 << 20
	MaxResponseBody   = 16 << 20
	MaxSealedRequest  = 12 << 20
	MaxSealedResponse = 32 << 20
)

const (
	identityDomain = "addition-broker-identity/v1"
	clientDomain   = "addition-broker-client/v1"
	keySize        = 32
	clientIDLength = 32
)

// Identity is a broker's public keys, which a client pins.
type Identity struct {
	V        int    `json:"v"`
	Signing  []byte `json:"ed25519"`
	Exchange []byte `json:"x25519"`
}

func (i Identity) Fingerprint() string {
	return syncrypto.Hash(identityDomain, slices.Concat(i.Signing, i.Exchange))
}

func (i Identity) Validate() error {
	if i.V != 1 || len(i.Signing) != ed25519.PublicKeySize {
		return errors.New("not a broker identity")
	}
	_, err := ecdh.X25519().NewPublicKey(i.Exchange)
	return err
}

// Keys are a broker's private keys.
type Keys struct {
	Signing  ed25519.PrivateKey
	Exchange *ecdh.PrivateKey
}

// NewKeys makes a broker's keys from random; nil uses the system's.
func NewKeys(random io.Reader) (Keys, error) {
	seeds := make([]byte, 2*keySize)
	if _, err := io.ReadFull(orSystem(random), seeds); err != nil {
		return Keys{}, err
	}
	return KeysFromSeeds(seeds[:keySize], seeds[keySize:])
}

func KeysFromSeeds(signing, exchange []byte) (Keys, error) {
	if len(signing) != keySize {
		return Keys{}, errors.New("a signing seed is 32 bytes")
	}
	private, err := ecdh.X25519().NewPrivateKey(exchange)
	if err != nil {
		return Keys{}, err
	}
	return Keys{Signing: ed25519.NewKeyFromSeed(signing), Exchange: private}, nil
}

func (k Keys) Identity() Identity {
	return Identity{V: 1, Signing: k.Signing.Public().(ed25519.PublicKey), Exchange: k.Exchange.PublicKey().Bytes()}
}

// ClientID names a client by its public key.
func ClientID(key ed25519.PublicKey) string {
	return syncrypto.Hash(clientDomain, key)[:clientIDLength]
}

// Words are what both screens of a pairing show: both sides' keys and the invite.
func Words(broker Identity, client ed25519.PublicKey, inviteID string) []string {
	return syncrypto.Words([]byte("addition-broker-words/v1"), broker.Signing, broker.Exchange, client, []byte(inviteID))
}

// ErrURL is an address a broker cannot be reached at.
var ErrURL = errors.New("a broker address is https://host[:port], or http:// on this machine's loopback, with nothing after it")

// CheckURL accepts the addresses a broker may be reached at and returns the canonical form.
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || strings.Contains(u.Host, "%") || u.User != nil || u.Opaque != "" ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(raw, "#") || u.Path != "" && u.Path != "/" {
		return "", ErrURL
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !loopback(u.Hostname()) {
			return "", ErrURL
		}
	default:
		return "", ErrURL
	}
	return strings.ToLower(u.Scheme) + "://" + u.Host, nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func orSystem(random io.Reader) io.Reader {
	if random == nil {
		return rand.Reader
	}
	return random
}

func encode(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err) // every wire struct marshals
	}
	return data
}

// decodeStrict reads exactly one JSON value of v's fields and nothing else.
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the value")
	}
	return nil
}
