package brokerchan

import (
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"strings"
)

const remotePrefix = "addn-remote1."

// ErrRemoteValue is a value that is not a client identity.
var ErrRemoteValue = errors.New("that is not an addition client identity")

// Remote is a client's login to one broker. Its private key is a secret.
type Remote struct {
	URL    string
	Broker Identity
	Key    ed25519.PrivateKey
}

type remoteValue struct {
	URL      string `json:"url"`
	Signing  []byte `json:"ed25519"`
	Exchange []byte `json:"x25519"`
	Key      []byte `json:"key"`
}

func (r Remote) ClientID() string { return ClientID(r.Key.Public().(ed25519.PublicKey)) }

// Value is the login as one string, for ADDITION_REMOTE and for the vault.
func (r Remote) Value() string {
	return remotePrefix + base64.RawURLEncoding.EncodeToString(encode(remoteValue{r.URL, r.Broker.Signing, r.Broker.Exchange, r.Key.Seed()}))
}

// ParseRemoteValue reads a login; its error never repeats the value.
func ParseRemoteValue(value string) (Remote, error) {
	text, ok := strings.CutPrefix(strings.TrimSpace(value), remotePrefix)
	if !ok {
		return Remote{}, ErrRemoteValue
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(text)
	var v remoteValue
	if err != nil || decodeStrict(data, &v) != nil || len(v.Key) != ed25519.SeedSize {
		return Remote{}, ErrRemoteValue
	}
	identity := Identity{V: 1, Signing: v.Signing, Exchange: v.Exchange}
	if url, err := CheckURL(v.URL); err != nil || url != v.URL || identity.Validate() != nil {
		return Remote{}, ErrRemoteValue
	}
	return Remote{URL: v.URL, Broker: identity, Key: ed25519.NewKeyFromSeed(v.Key)}, nil
}
