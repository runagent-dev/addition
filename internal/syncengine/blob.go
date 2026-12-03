package syncengine

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"slices"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

// Every mailbox blob is one JSON object whose "t" says what it holds.
const (
	blobChange = "change"
	blobOp     = "op"
	blobJoin   = "join"
	blobAccept = "accept"
)

const (
	headerDomain = "addition-sync-header/v1"
	opDomain     = "addition-sync-op/v1"
	joinDomain   = "addition-sync-join/v1"
	formerDomain = "addition-sync-former/v1"
)

var errMalformed = errors.New("malformed mailbox blob")

// CoreHeader is an op's header in the clear: who wrote it, where in its chain, under which epoch and
// membership, and the hash of its sealed body. It names no account or provider.
type CoreHeader struct {
	V        int    `json:"v"`
	Group    string `json:"group"`
	Device   string `json:"device"`
	Seq      int64  `json:"seq"`
	Prev     string `json:"prev"`
	Epoch    int64  `json:"epoch"`
	MSeq     int64  `json:"mseq"`
	MHash    string `json:"mhash"`
	BodyHash string `json:"body_hash"`
}

// valid reports whether h is a well-formed header: positive seq, epoch and membership version, and ids
// and hashes of the right shape. Nothing else is stored, compared or taken as proof.
func (h CoreHeader) valid() bool {
	hash := func(s string) bool { return membership.ValidHash(s) }
	return h.V == 1 && h.Seq >= 1 && h.Epoch >= 1 && h.MSeq >= 1 && hash(h.Group) && hash(h.MHash) && hash(h.BodyHash) &&
		membership.ValidDeviceID(h.Device) && (h.Prev == "" && h.Seq == 1 || h.Seq > 1 && hash(h.Prev))
}

// valid reports whether the op and every header it gossips are well formed.
func (b OpBlob) valid() bool {
	return b.T == blobOp && b.Header.Header.valid() && !slices.ContainsFunc(b.Gossip, func(g SignedHeader) bool { return !g.Header.valid() })
}

func (h CoreHeader) marshal() []byte {
	data, err := json.Marshal(h)
	if err != nil {
		panic(err)
	}
	return data
}

// Hash is the op's hash: the core header commits to the body through its hash.
func (h CoreHeader) Hash() string { return syncrypto.Hash(headerDomain, h.marshal()) }

// sealingAAD is what the body is sealed under: the core header without its body hash, filled in after.
func (h CoreHeader) sealingAAD() []byte {
	h.BodyHash = ""
	return append([]byte(opDomain+"\x00"), h.marshal()...)
}

// SignedHeader is a core header with its device's signature over it alone, so it can be gossiped.
type SignedHeader struct {
	Header CoreHeader `json:"header"`
	Sig    []byte     `json:"sig"`
}

func (s SignedHeader) verify(key ed25519.PublicKey) bool {
	return syncrypto.Verify(key, headerDomain, s.Header.marshal(), s.Sig)
}

// OpBlob is an op as the mailbox holds it.
type OpBlob struct {
	T      string         `json:"t"`
	Header SignedHeader   `json:"header"`
	Gossip []SignedHeader `json:"gossip"`
	Sig    []byte         `json:"sig"`
	Body   string         `json:"body"`
}

func (b OpBlob) signedBytes() []byte {
	data, _ := json.Marshal(struct {
		Header CoreHeader     `json:"header"`
		Gossip []SignedHeader `json:"gossip"`
	}{b.Header.Header, b.Gossip})
	return data
}

// verify checks both signatures of the op's device: over its core header, and over the header with the gossip.
func (b OpBlob) verify(key ed25519.PublicKey) bool {
	return b.Header.verify(key) && syncrypto.Verify(key, opDomain, b.signedBytes(), b.Sig)
}

// sealOp seals body under gk for header, fills its body hash and signs it with its gossip.
func sealOp(random io.Reader, header CoreHeader, gossip []SignedHeader, body []byte, gk syncrypto.GroupKey, signer ed25519.PrivateKey) (OpBlob, error) {
	sealed, err := syncrypto.SealWithGroupKey(random, gk, body, header.sealingAAD())
	if err != nil {
		return OpBlob{}, err
	}
	header.BodyHash = bodyHash(sealed)
	b := OpBlob{T: blobOp, Header: SignedHeader{Header: header, Sig: syncrypto.Sign(signer, headerDomain, header.marshal())},
		Gossip: gossip, Body: sealed}
	if b.Gossip == nil {
		b.Gossip = []SignedHeader{}
	}
	b.Sig = syncrypto.Sign(signer, opDomain, b.signedBytes())
	return b, nil
}

func bodyHash(sealed string) string {
	sum := sha256.Sum256([]byte(sealed))
	return hex.EncodeToString(sum[:])
}

// openBody checks the body against the header's hash and opens it.
func (b OpBlob) openBody(gk syncrypto.GroupKey) ([]byte, error) {
	if bodyHash(b.Body) != b.Header.Header.BodyHash {
		return nil, errMalformed
	}
	return syncrypto.OpenWithGroupKey(gk, b.Body, b.Header.Header.sealingAAD())
}

type changeBlob struct {
	T      string          `json:"t"`
	Change json.RawMessage `json:"change"`
}

// JoinRequest is a new device's request to join, authenticated by the invite's MAC key and signed by the
// device; a rejoining device also signs it with its former key.
type JoinRequest struct {
	Group    string                `json:"group"`
	Invite   string                `json:"invite"`
	Device   string                `json:"device"`
	Keys     membership.PublicKeys `json:"keys"`
	Replaces string                `json:"replaces,omitempty"`
}

type joinBlob struct {
	T         string      `json:"t"`
	Request   JoinRequest `json:"request"`
	MAC       []byte      `json:"mac"`
	Sig       []byte      `json:"sig"`
	FormerSig []byte      `json:"former_sig,omitempty"`
}

func (r JoinRequest) marshal() []byte {
	data, _ := json.Marshal(r)
	return data
}

type acceptBlob struct {
	T      string            `json:"t"`
	Accept membership.Accept `json:"accept"`
}

// blobKind reads a blob's "t" with a strict decode into its type.
func blobKind(data []byte) string {
	var probe struct {
		T string `json:"t"`
	}
	if json.Unmarshal(data, &probe) != nil {
		return ""
	}
	return probe.T
}

func decodeStrict(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return errMalformed
	}
	return nil
}

func encode(v any) []byte {
	data, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return data
}

func nameOf(data []byte) string { return mailbox.Name(data) }

// ChangeBlob is a membership change as the mailbox stores it.
func ChangeBlob(c membership.Change) []byte {
	return encode(changeBlob{T: blobChange, Change: c.Marshal()})
}

// AcceptBlob is a pending device's acceptance as the mailbox stores it.
func AcceptBlob(a membership.Accept) []byte { return encode(acceptBlob{T: blobAccept, Accept: a}) }

// NewOpBlob seals body under gk for header and signs it with signer: an op as a device uploads it.
func NewOpBlob(random io.Reader, header CoreHeader, body []byte, gk syncrypto.GroupKey, signer ed25519.PrivateKey) ([]byte, error) {
	b, err := sealOp(random, header, nil, body, gk, signer)
	if err != nil {
		return nil, err
	}
	return encode(b), nil
}
