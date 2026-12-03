package brokerchan

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

const (
	// inviteVersion is unlike a sync invite's, so neither code is taken for the other.
	inviteVersion    = 0xB1
	secretSize       = 16
	inviteHeader     = 1 + sha256.Size + secretSize + 8
	inviteIDInfo     = "addition-broker-invite-id/v1"
	inviteMACInfo    = "addition-broker-invite-mac/v1"
	pairDomain       = "addition-broker-pair/v1"
	pairReplyDomain  = "addition-broker-pair-reply/v1"
	StatePending     = "pending"
	StateActive      = "active"
	inviteGroupWidth = 4
)

var codeText = base32.StdEncoding.WithPadding(base32.NoPadding)

// ErrInvite is a code that is not a broker invite.
var ErrInvite = errors.New("that is not a broker invite code")

// Invite is what a code carries: where the broker is, which keys it must have, and the secret that
// authenticates the one client the code is for.
type Invite struct {
	Fingerprint string
	Secret      []byte
	Expires     time.Time
	URL         string
}

// NewSecret is the size of an invite's secret.
func NewSecret() []byte { return make([]byte, secretSize) }

func (i Invite) Code() string {
	fingerprint, _ := hex.DecodeString(i.Fingerprint)
	raw := slices.Concat([]byte{inviteVersion}, fingerprint, i.Secret)
	raw = binary.BigEndian.AppendUint64(raw, uint64(i.Expires.Unix()))
	text := codeText.EncodeToString(append(raw, i.URL...))
	var b strings.Builder
	for at := 0; at < len(text); at += inviteGroupWidth {
		if at > 0 {
			b.WriteByte('-')
		}
		b.WriteString(text[at:min(at+inviteGroupWidth, len(text))])
	}
	return b.String()
}

// ParseInvite reads a typed code, ignoring case, spaces and dashes.
func ParseInvite(typed string) (Invite, error) {
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "", "\r", "", "\t", "").Replace(typed))
	raw, err := codeText.DecodeString(clean)
	if err != nil || len(raw) <= inviteHeader || raw[0] != inviteVersion {
		return Invite{}, ErrInvite
	}
	url := string(raw[inviteHeader:])
	if canonical, err := CheckURL(url); err != nil || canonical != url {
		return Invite{}, ErrInvite
	}
	secretAt := 1 + sha256.Size
	return Invite{
		Fingerprint: hex.EncodeToString(raw[1:secretAt]), Secret: raw[secretAt : secretAt+secretSize],
		Expires: time.Unix(int64(binary.BigEndian.Uint64(raw[secretAt+secretSize:inviteHeader])), 0).UTC(), URL: url,
	}, nil
}

// ID names the invite to the broker without revealing its secret.
func (i Invite) ID() string {
	return hex.EncodeToString(syncrypto.DeriveKey(i.Secret, inviteIDInfo, 16))
}

// MACKey is what the broker keeps to check the client's request; the secret itself it forgets.
func (i Invite) MACKey() []byte { return syncrypto.DeriveKey(i.Secret, inviteMACInfo, 32) }

// signedPair is what a pairing request's MAC and signature cover.
type signedPair struct {
	V      int    `json:"v"`
	Broker string `json:"broker"`
	Invite string `json:"invite"`
	Key    []byte `json:"key"`
}

// PairRequest asks to pair the client whose public key it holds.
type PairRequest struct {
	V      int    `json:"v"`
	Broker string `json:"broker"`
	Invite string `json:"invite"`
	Key    []byte `json:"key"`
	MAC    []byte `json:"mac"`
	Sig    []byte `json:"sig"`
}

func (r PairRequest) signed() []byte { return encode(signedPair{r.V, r.Broker, r.Invite, r.Key}) }

func pairMAC(macKey, message []byte) []byte {
	return syncrypto.MAC(macKey, slices.Concat([]byte(pairDomain+"\x00"), message))
}

// NewPairRequest is the request body for key, authenticated by the invite's MAC key and by key itself.
func NewPairRequest(fingerprint, inviteID string, macKey []byte, key ed25519.PrivateKey) []byte {
	r := PairRequest{V: 1, Broker: fingerprint, Invite: inviteID, Key: key.Public().(ed25519.PublicKey)}
	r.MAC = pairMAC(macKey, r.signed())
	r.Sig = syncrypto.Sign(key, pairDomain, r.signed())
	return encode(r)
}

func ParsePairRequest(body []byte) (PairRequest, error) {
	var r PairRequest
	if err := decodeStrict(body, &r); err != nil {
		return r, err
	}
	if r.V != 1 || len(r.Key) != ed25519.PublicKeySize || len(r.MAC) != sha256.Size || len(r.Sig) != ed25519.SignatureSize {
		return r, errors.New("not a pairing request")
	}
	return r, nil
}

// Verify reports a request made for this broker by a holder of the invite and of the key it names.
func (r PairRequest) Verify(fingerprint string, macKey []byte) bool {
	return r.Broker == fingerprint && hmac.Equal(r.MAC, pairMAC(macKey, r.signed())) &&
		syncrypto.Verify(r.Key, pairDomain, r.signed(), r.Sig)
}

// PairReply says where a pairing stands.
type PairReply struct {
	V      int    `json:"v"`
	State  string `json:"state"`
	Client string `json:"client"`
}

func pairReplyMessage(request, reply []byte) []byte {
	sum := sha256.Sum256(request)
	return slices.Concat([]byte(hex.EncodeToString(sum[:])+"\x00"), reply)
}

// SignPairReply is the broker's reply body to request and its signature.
func (k Keys) SignPairReply(request []byte, reply PairReply) (body, sig []byte) {
	body = encode(reply)
	return body, syncrypto.Sign(k.Signing, pairReplyDomain, pairReplyMessage(request, body))
}

// OpenPairReply reads a reply the pinned broker made to exactly this request.
func OpenPairReply(broker Identity, request, body, sig []byte) (PairReply, error) {
	var reply PairReply
	if !syncrypto.Verify(broker.Signing, pairReplyDomain, pairReplyMessage(request, body), sig) {
		return reply, ErrResponse
	}
	if err := decodeStrict(body, &reply); err != nil || reply.V != 1 {
		return reply, ErrResponse
	}
	return reply, nil
}
