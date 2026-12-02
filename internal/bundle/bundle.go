// Package bundle seals a vault export under a passphrase.
//
// A bundle is a JSON header line, a newline, and one AES-256-GCM payload in the vault's wire format
// (base64(iv || tag || ciphertext)), keyed by Argon2id over the passphrase. The header line, byte for byte,
// is the AAD, so no header field can change unnoticed. shared/test-fixtures/vault_bundle.yaml pins it.
package bundle

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/argon2"

	"github.com/runagent-dev/addition/internal/crypto"
)

const (
	Format        = "addition-vault-bundle"
	FormatVersion = 1
	// KDFArgon2idV1 is Argon2id with 3 passes over 64 MiB on 4 lanes; a profile is never changed, only added.
	KDFArgon2idV1 = "argon2id-v1"

	saltBytes = 16
)

var (
	ErrMalformed          = errors.New("not a readable addition vault bundle")
	ErrUnsupportedVersion = errors.New("the bundle was written by a newer addition")
	ErrUnknownKDF         = errors.New("the bundle names a key derivation this addition does not know")
	ErrWrongPassphrase    = errors.New("wrong passphrase, or the bundle was changed")
)

// Payload is everything a bundle carries. Secrets are in the clear here and only here, inside the seal.
type Payload struct {
	Clients  []Client          `json:"clients"`
	Accounts []Account         `json:"accounts"`
	Defaults map[string]string `json:"defaults"`
	// ClientsOnly marks an export of the OAuth clients alone, which may replace a client under existing accounts.
	ClientsOnly bool `json:"clients_only,omitempty"`
}

type Client struct {
	Provider     string `json:"provider"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
}

type Account struct {
	Provider   string      `json:"provider"`
	Alias      string      `json:"alias"`
	Identity   string      `json:"identity"`
	Subject    string      `json:"subject"`
	Scopes     []string    `json:"scopes"`
	Status     string      `json:"status"`
	Credential *Credential `json:"credential,omitempty"`
}

type Credential struct {
	Kind         string    `json:"kind"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	TokenType    string    `json:"token_type"`
	ExpiresAt    time.Time `json:"expires_at"`
	// IssuerClientID is the OAuth client that issued the refresh token; bundles written before it import unstamped.
	IssuerClientID string `json:"issuer_client_id,omitempty"`
}

type Counts struct {
	Clients  int `json:"clients"`
	Accounts int `json:"accounts"`
}

// Header is the bundle's clear first line: it names no account, provider or secret.
type Header struct {
	Format    string    `json:"format"`
	Version   int       `json:"version"`
	KDF       string    `json:"kdf"`
	Salt      []byte    `json:"salt"`
	CreatedAt time.Time `json:"created_at"`
	Counts    Counts    `json:"counts"`
}

// Seal writes p as a bundle that opens only with passphrase.
func Seal(p Payload, passphrase string, now time.Time) ([]byte, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate salt: %w", err)
	}
	return seal(p, passphrase, now, salt, rand.Reader)
}

// sealWith seals with a fixed salt and IV, for the fixture only.
func sealWith(p Payload, passphrase string, now time.Time, salt, iv []byte) ([]byte, error) {
	return seal(p, passphrase, now, salt, bytes.NewReader(iv))
}

func seal(p Payload, passphrase string, now time.Time, salt []byte, ivSource io.Reader) ([]byte, error) {
	header, err := json.Marshal(Header{
		Format: Format, Version: FormatVersion, KDF: KDFArgon2idV1, Salt: salt, CreatedAt: now.UTC(),
		Counts: Counts{Clients: len(p.Clients), Accounts: len(p.Accounts)},
	})
	if err != nil {
		return nil, err
	}
	key, err := passphraseKey(KDFArgon2idV1, passphrase, salt)
	if err != nil {
		return nil, err
	}
	plain, err := encodePayload(p)
	if err != nil {
		return nil, err
	}
	sealed, err := crypto.EncryptWithAADFrom(ivSource, key, plain, header)
	if err != nil {
		return nil, err
	}
	out := append(header, '\n')
	out = append(out, sealed...)
	return append(out, '\n'), nil
}

// Open checks the header before deriving any key, then opens the payload.
func Open(data []byte, passphrase string) (Payload, Header, error) {
	line, rest, found := bytes.Cut(data, []byte("\n"))
	if !found {
		return Payload{}, Header{}, ErrMalformed
	}
	var h Header
	if err := json.Unmarshal(line, &h); err != nil || h.Format != Format {
		return Payload{}, Header{}, ErrMalformed
	}
	if h.Version != FormatVersion {
		return Payload{}, Header{}, ErrUnsupportedVersion
	}
	if !knownKDF(h.KDF) {
		return Payload{}, Header{}, ErrUnknownKDF
	}
	sealed := bytes.TrimSpace(rest)
	if len(h.Salt) != saltBytes || len(sealed) == 0 {
		return Payload{}, Header{}, ErrMalformed
	}
	key, err := passphraseKey(h.KDF, passphrase, h.Salt)
	if err != nil {
		return Payload{}, Header{}, err
	}
	plain, err := crypto.DecryptWithAAD(key, string(sealed), line)
	if errors.Is(err, crypto.ErrMalformed) {
		return Payload{}, Header{}, ErrMalformed
	}
	if err != nil {
		return Payload{}, Header{}, ErrWrongPassphrase
	}
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return Payload{}, Header{}, ErrMalformed
	}
	return p, h, nil
}

func encodePayload(p Payload) ([]byte, error) { return json.Marshal(p) }

func knownKDF(kdf string) bool { return kdf == KDFArgon2idV1 }

// deriveKey is a variable so a test can count derivations.
var deriveKey = func(kdf, passphrase string, salt []byte) ([]byte, error) {
	if kdf != KDFArgon2idV1 {
		return nil, ErrUnknownKDF
	}
	return argon2.IDKey([]byte(passphrase), salt, 3, 64*1024, 4, 32), nil
}

func passphraseKey(kdf, passphrase string, salt []byte) (crypto.Key, error) {
	raw, err := deriveKey(kdf, passphrase, salt)
	if err != nil {
		return crypto.Key{}, err
	}
	var key crypto.Key
	copy(key[:], raw)
	return key, nil
}
