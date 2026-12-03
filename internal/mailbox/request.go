package mailbox

import (
	"context"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"
)

// Headers of a request to a network mailbox (docs/sync-plan.md §5.10).
const (
	HeaderDate     = "Addition-Date"
	HeaderNonce    = "Addition-Nonce"
	HeaderDevice   = "Addition-Device"
	HeaderRecovery = "Addition-Recovery"
	HeaderInvite   = "Addition-Invite"
	HeaderSetup    = "Addition-Setup"
	// HeaderBodyHash declares the body's hash, which the signatures cover, so a request is judged before its
	// body is read.
	HeaderBodyHash = "Addition-Body-Hash"
)

const (
	requestDomain = "addition-mailbox-request/v1"
	inviteInfo    = "addition-sync-invite-token/v1"
	// SignerRecovery names the recovery key as a request's signer.
	SignerRecovery = "recovery"
)

var (
	// ErrDenied is a request the mailbox refused: not signed by anyone it lets do that.
	ErrDenied = errors.New("the mailbox refused the request: this device may not do that there")
	ErrBusy   = errors.New("the mailbox is limiting this device's requests; try again shortly")
	ErrFull   = errors.New("the mailbox has no room left for this group")
)

// Request is what a device signs: the request's method, API path (from /v1 on), raw query, time, a nonce,
// the hash of its body and who signs. Its encoding is Go's compact JSON of this struct.
type Request struct {
	V      int    `json:"v"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Date   int64  `json:"date"`
	Nonce  string `json:"nonce"`
	Body   string `json:"body"`
	Signer string `json:"signer"`
}

// Message is the signed bytes: the domain, NUL, the request's encoding.
func (r Request) Message() []byte {
	data, err := json.Marshal(r)
	if err != nil {
		panic(err)
	}
	return append([]byte(requestDomain+"\x00"), data...)
}

func SignRequest(key ed25519.PrivateKey, r Request) []byte { return ed25519.Sign(key, r.Message()) }

func VerifyRequest(key ed25519.PublicKey, r Request, sig []byte) bool {
	return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, r.Message(), sig)
}

// BodyHash is hex(sha256(body)).
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// InviteToken is the access token an invite code's secret gives the joining device.
func InviteToken(secret []byte) []byte {
	out, err := hkdf.Key(sha256.New, secret, nil, inviteInfo, 32)
	if err != nil {
		panic(err)
	}
	return out
}

// TokenHash is what a mailbox keeps of an invite token.
func TokenHash(token []byte) string { return BodyHash(token) }

// Credentials are what a request to a network mailbox may carry: the device's signature, the recovery
// key's, an invite's token. The mailbox lets through whatever any of them allows.
type Credentials struct {
	Device    string
	DeviceKey ed25519.PrivateKey
	Recovery  ed25519.PrivateKey
	Invite    []byte
}

// CredentialSource gives the credentials for the next request; the sync engine provides it.
type CredentialSource func(ctx context.Context) (Credentials, error)

// Authenticated is a mailbox whose requests carry credentials.
type Authenticated interface {
	UseCredentials(CredentialSource)
}

// InviteRegistrar is a mailbox that must learn an invite's token before the joining device can reach it.
type InviteRegistrar interface {
	RegisterInvite(ctx context.Context, group, tokenHash string, expires time.Time) error
}

// Deleter is a mailbox that can delete a whole group, for a move abandoned before anyone saw it.
type Deleter interface {
	DeleteGroup(ctx context.Context, group string) error
}
