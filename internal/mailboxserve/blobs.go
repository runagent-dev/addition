package mailboxserve

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

// The sync protocol's blob shapes (docs/sync-plan.md §5.8), checked as far as a server without the group key
// can: structure, ids, hashes, and every signature against the key the winning line lists.
const (
	headerDomain = "addition-sync-header/v1"
	opDomain     = "addition-sync-op/v1"
	joinDomain   = "addition-sync-join/v1"
)

type coreHeader struct {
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

func (h coreHeader) valid() bool {
	hash := membership.ValidHash
	return h.V == 1 && h.Seq >= 1 && h.Epoch >= 1 && h.MSeq >= 1 && hash(h.Group) && hash(h.MHash) && hash(h.BodyHash) &&
		membership.ValidDeviceID(h.Device) && (h.Prev == "" && h.Seq == 1 || h.Seq > 1 && hash(h.Prev))
}

func (h coreHeader) marshal() []byte {
	data, _ := json.Marshal(h)
	return data
}

type signedHeader struct {
	Header coreHeader `json:"header"`
	Sig    []byte     `json:"sig"`
}

type opBlob struct {
	T      string         `json:"t"`
	Header signedHeader   `json:"header"`
	Gossip []signedHeader `json:"gossip"`
	Sig    []byte         `json:"sig"`
	Body   string         `json:"body"`
}

type joinRequest struct {
	Group    string                `json:"group"`
	Invite   string                `json:"invite"`
	Device   string                `json:"device"`
	Keys     membership.PublicKeys `json:"keys"`
	Replaces string                `json:"replaces,omitempty"`
}

type joinBlob struct {
	T         string      `json:"t"`
	Request   joinRequest `json:"request"`
	MAC       []byte      `json:"mac"`
	Sig       []byte      `json:"sig"`
	FormerSig []byte      `json:"former_sig,omitempty"`
}

var errShape = errors.New("not a blob of the sync protocol")

// inviteIDPattern is an invite id: 16 bytes in hex.
var inviteIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// sealedOverhead is the vault wire format's iv and tag around a body: base64(iv[12] || tag[16] || ciphertext).
const sealedOverhead = 12 + 16

func decodeStrict(data []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil || dec.More() {
		return errShape
	}
	return nil
}

// blobInfo is what the server learns of a blob: its kind, its identity (one stored copy per change, op,
// join or acceptance, however it is wrapped), and for a change or an acceptance the parsed value.
type blobInfo struct {
	kind     string
	identity string
	change   membership.Change
	accept   membership.Accept
	op       coreHeader
	join     joinRequest
}

// inspect checks a blob's shape and signatures; a change's place in the chain is checked by the caller.
func inspect(group string, res *membership.Resolution, data []byte) (blobInfo, error) {
	switch blobKind(data) {
	case kindChange:
		var b changeBlob
		if decodeStrict(data, &b) != nil {
			return blobInfo{}, errShape
		}
		c, err := membership.Parse(b.Change)
		if err != nil {
			return blobInfo{}, errShape
		}
		return blobInfo{kind: kindChange, identity: "change " + c.Hash(), change: c}, nil
	case kindOp:
		var b opBlob
		if res == nil || decodeStrict(data, &b) != nil || b.T != kindOp || !b.Header.Header.valid() || b.Header.Header.Group != group {
			return blobInfo{}, errShape
		}
		for _, g := range b.Gossip {
			if !g.Header.valid() {
				return blobInfo{}, errShape
			}
		}
		h := b.Header.Header
		sum := sha256.Sum256([]byte(b.Body))
		key, ok := lineKey(*res, h.Device)
		if !ok || hex.EncodeToString(sum[:]) != h.BodyHash || !syncrypto.Verify(key, headerDomain, h.marshal(), b.Header.Sig) {
			return blobInfo{}, errShape
		}
		if sealed, err := base64.StdEncoding.DecodeString(b.Body); err != nil || len(sealed) < sealedOverhead {
			return blobInfo{}, errShape // the body is sealed in the vault wire format, never plaintext
		}
		if b.Gossip == nil {
			b.Gossip = []signedHeader{}
		}
		signed, _ := json.Marshal(struct {
			Header coreHeader     `json:"header"`
			Gossip []signedHeader `json:"gossip"`
		}{h, b.Gossip})
		if !syncrypto.Verify(key, opDomain, signed, b.Sig) {
			return blobInfo{}, errShape
		}
		return blobInfo{kind: kindOp, identity: "op " + syncrypto.Hash(headerDomain, h.marshal()), op: h}, nil
	case kindJoin:
		var b joinBlob
		if decodeStrict(data, &b) != nil || b.T != kindJoin {
			return blobInfo{}, errShape
		}
		r := b.Request
		if r.Group != group || !membership.ValidDeviceID(r.Device) || len(r.Keys.Exchange) != 32 || len(r.Keys.Signing) != ed25519.PublicKeySize ||
			!inviteIDPattern.MatchString(r.Invite) || len(b.MAC) != 32 || len(b.Sig) != ed25519.SignatureSize ||
			(r.Replaces == "") != (len(b.FormerSig) == 0) || r.Replaces != "" && (!membership.ValidDeviceID(r.Replaces) || len(b.FormerSig) != ed25519.SignatureSize) {
			return blobInfo{}, errShape
		}
		reqJSON, _ := json.Marshal(r)
		if !syncrypto.Verify(r.Keys.Signing, joinDomain, append(reqJSON, b.MAC...), b.Sig) {
			return blobInfo{}, errShape
		}
		return blobInfo{kind: kindJoin, identity: "join " + r.Device + " " + r.Invite, join: r}, nil
	case kindAccept:
		var b acceptBlob
		if res == nil || decodeStrict(data, &b) != nil || b.T != kindAccept {
			return blobInfo{}, errShape
		}
		a := b.Accept
		key, ok := lineKey(*res, a.Device)
		if a.Group != group || !ok || !a.Verify(key) || !membership.ValidHash(a.Enroll) || !enrolls(*res, a.Enroll, a.Device) {
			return blobInfo{}, errShape
		}
		return blobInfo{kind: kindAccept, identity: "accept " + a.Hash(), accept: a}, nil
	}
	return blobInfo{}, errShape
}

// enrolls reports whether the chain holds an enroll of device under that hash: what an acceptance accepts.
func enrolls(res membership.Resolution, hash, device string) bool {
	return slices.ContainsFunc(res.Valid(), func(c membership.Change) bool {
		return c.Kind == membership.Enroll && c.Subject == device && c.Hash() == hash
	})
}

// lineKey is the signing key the winning line lists for a device, never one a losing branch gave it.
func lineKey(res membership.Resolution, id string) (ed25519.PublicKey, bool) {
	if !membership.ValidDeviceID(id) {
		return nil, false
	}
	for i := len(res.Line) - 1; i >= 0; i-- {
		for _, m := range res.Line[i].Members {
			if m.ID == id {
				return ed25519.PublicKey(m.Signing), true
			}
		}
	}
	return nil, false
}
