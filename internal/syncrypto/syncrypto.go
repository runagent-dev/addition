// Package syncrypto holds the primitives of encrypted sync: envelopes that seal a group key to one device,
// the group key's commitment and sealing, the recovery key, domain-separated signatures and pairing words.
// docs/sync-plan.md §5.8 and shared/test-fixtures/sync_crypto.yaml pin every format here.
package syncrypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/runagent-dev/addition/internal/crypto"
)

// ErrOpen is any envelope or sealed value that does not open; it never says why.
var ErrOpen = errors.New("the sealed value does not open")

const keySize = 32

// GroupKey is one epoch's group key (GK).
type GroupKey [keySize]byte

func (GroupKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

// NewGroupKey reads a fresh group key from random.
func NewGroupKey(random io.Reader) (GroupKey, error) {
	var gk GroupKey
	_, err := io.ReadFull(random, gk[:])
	return gk, err
}

const envelopeInfo = "addition-sync-envelope/v1\x00"

// Seal seals plaintext to one X25519 public key: an ephemeral key read from random, HKDF-SHA256 over the
// shared secret, AES-256-GCM. context is bound into the key, so an envelope opens only where it was meant.
func Seal(random io.Reader, to *ecdh.PublicKey, plaintext, context []byte) ([]byte, error) {
	var seed [keySize]byte
	if _, err := io.ReadFull(random, seed[:]); err != nil {
		return nil, err
	}
	ephemeral, err := ecdh.X25519().NewPrivateKey(seed[:])
	if err != nil {
		return nil, err
	}
	aead, nonce, err := envelopeCipher(ephemeral, to, concat(ephemeral.PublicKey().Bytes(), to.Bytes()), context)
	if err != nil {
		return nil, err
	}
	return aead.Seal(ephemeral.PublicKey().Bytes(), nonce, plaintext, nil), nil
}

// Open opens an envelope Seal made for private's public key under the same context.
func Open(private *ecdh.PrivateKey, envelope, context []byte) ([]byte, error) {
	if len(envelope) < keySize+16 {
		return nil, ErrOpen
	}
	ephemeral, err := ecdh.X25519().NewPublicKey(envelope[:keySize])
	if err != nil {
		return nil, ErrOpen
	}
	aead, nonce, err := envelopeCipher(private, ephemeral, concat(envelope[:keySize], private.PublicKey().Bytes()), context)
	if err != nil {
		return nil, ErrOpen
	}
	plain, err := aead.Open(nil, nonce, envelope[keySize:], nil)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// envelopeCipher derives the AEAD and nonce from private's exchange with peer; salt is ephemeral then recipient public key.
func envelopeCipher(private *ecdh.PrivateKey, peer *ecdh.PublicKey, salt, context []byte) (cipher.AEAD, []byte, error) {
	shared, err := private.ECDH(peer)
	if err != nil {
		return nil, nil, err
	}
	okm, err := hkdf.Key(sha256.New, shared, salt, envelopeInfo+string(context), keySize+12)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(okm[:keySize])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, okm[keySize:], err
}

func concat(a, b []byte) []byte { return append(append([]byte{}, a...), b...) }

// Commitment is the keyed hash that binds a group key to the epoch that starts after parent.
func Commitment(gk GroupKey, parent string, epoch int64) string {
	mac := hmac.New(sha256.New, gk[:])
	mac.Write([]byte("addition-sync-gk/v1\x00" + Binding(parent, epoch)))
	return hex.EncodeToString(mac.Sum(nil))
}

// Binding names an epoch: the change it starts after, and its number.
func Binding(parent string, epoch int64) string {
	return parent + "\x00" + strconv.FormatInt(epoch, 10)
}

// SealWithGroupKey seals plaintext under gk in the vault wire format, base64(iv[12] || tag[16] || ciphertext).
func SealWithGroupKey(random io.Reader, gk GroupKey, plaintext, aad []byte) (string, error) {
	return crypto.EncryptWithAADFrom(random, crypto.Key(gk), plaintext, aad)
}

func OpenWithGroupKey(gk GroupKey, sealed string, aad []byte) ([]byte, error) {
	plain, err := crypto.DecryptWithAAD(crypto.Key(gk), sealed, aad)
	if err != nil {
		return nil, ErrOpen
	}
	return plain, nil
}

// RecoveryKey is the 256-bit key shown once at `sync init`; it derives an X25519 and an Ed25519 key.
type RecoveryKey [keySize]byte

func (RecoveryKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("[redacted]")) }

func NewRecoveryKey(random io.Reader) (RecoveryKey, error) {
	var k RecoveryKey
	_, err := io.ReadFull(random, k[:])
	return k, err
}

var base32Text = base32.StdEncoding.WithPadding(base32.NoPadding)

// Text is the key as it is written down: unpadded base32 in groups of four.
func (k RecoveryKey) Text() string { return groupsOfFour(base32Text.EncodeToString(k[:])) }

func groupsOfFour(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(s[i:min(i+4, len(s))])
	}
	return b.String()
}

// ParseRecoveryKey reads a typed key, ignoring case, spaces and dashes.
func ParseRecoveryKey(typed string) (RecoveryKey, error) {
	var k RecoveryKey
	raw, err := base32Text.DecodeString(compact(typed))
	if err != nil || len(raw) != keySize {
		return k, errors.New("that is not a recovery key")
	}
	copy(k[:], raw)
	return k, nil
}

// compact upper-cases s and drops the separators people type between groups.
func compact(s string) string {
	return strings.Map(func(r rune) rune {
		switch r {
		case '-', ' ', '\t', '\n', '\r':
			return -1
		}
		if r >= 'a' && r <= 'z' {
			return r - 'a' + 'A'
		}
		return r
	}, s)
}

func (k RecoveryKey) derive(info string) []byte {
	out, err := hkdf.Key(sha256.New, k[:], nil, info, keySize)
	if err != nil {
		panic(err) // a 32-byte output never fails
	}
	return out
}

// Exchange is the recovery key's X25519 key, which opens the recovery envelope of every epoch.
func (k RecoveryKey) Exchange() *ecdh.PrivateKey {
	private, err := ecdh.X25519().NewPrivateKey(k.derive("addition-sync-recovery-x25519/v1"))
	if err != nil {
		panic(err)
	}
	return private
}

// Signer is the recovery key's Ed25519 key, which signs the group's creation and takeovers.
func (k RecoveryKey) Signer() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(k.derive("addition-sync-recovery-ed25519/v1"))
}

// Sign signs domain, NUL, msg, so a signature made for one purpose never verifies for another.
func Sign(private ed25519.PrivateKey, domain string, msg []byte) []byte {
	return ed25519.Sign(private, domainMessage(domain, msg))
}

func Verify(public ed25519.PublicKey, domain string, msg, sig []byte) bool {
	return len(public) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && ed25519.Verify(public, domainMessage(domain, msg), sig)
}

func domainMessage(domain string, msg []byte) []byte {
	return append([]byte(domain+"\x00"), msg...)
}

// Hash is hex(sha256(domain, NUL, msg)).
func Hash(domain string, msg []byte) string {
	sum := sha256.Sum256(domainMessage(domain, msg))
	return hex.EncodeToString(sum[:])
}

// DeriveKey expands secret into n bytes for one purpose.
func DeriveKey(secret []byte, purpose string, n int) []byte {
	out, err := hkdf.Key(sha256.New, secret, nil, purpose, n)
	if err != nil {
		panic(err)
	}
	return out
}

// MAC is HMAC-SHA256 of msg under key.
func MAC(key, msg []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return mac.Sum(nil)
}

// Words are six words both screens of a pairing show, from length-prefixed parts.
func Words(parts ...[]byte) []string {
	h := sha256.New()
	h.Write([]byte("addition-sync-words/v1\x00"))
	for _, p := range parts {
		h.Write(binary.AppendUvarint(nil, uint64(len(p))))
		h.Write(p)
	}
	sum := h.Sum(nil)
	words := make([]string, 6)
	for i := range words {
		words[i] = wordList[sum[i]]
	}
	return words
}
