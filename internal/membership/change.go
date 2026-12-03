// Package membership is the sync group's membership chain: signed changes that only the primary (or, for a
// takeover, the recovery key) may make, resolved into one line with no fork to merge. It is pure: no I/O,
// no clock; docs/sync-plan.md §5.1 and §5.8 describe the rules.
package membership

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

// FormatVersion is the change format this binary writes and reads.
const FormatVersion = 1

// RecoveryID names the recovery key wherever a device id could appear: as a signer or an envelope's recipient.
const RecoveryID = "recovery"

type Kind string

const (
	Create   Kind = "create"
	Enroll   Kind = "enroll"
	Confirm  Kind = "confirm"
	Remove   Kind = "remove"
	Handover Kind = "handover"
	Takeover Kind = "takeover"
	// Move is the last change of a group: it names the group that continues it in another mailbox.
	Move Kind = "move"
)

const (
	Pending   = "pending"
	Confirmed = "confirmed"
)

const (
	changeDomain = "addition-sync-change/v1"
	acceptDomain = "addition-sync-accept/v1"
)

type PublicKeys struct {
	Exchange []byte `json:"x25519"`
	Signing  []byte `json:"ed25519"`
}

func (k PublicKeys) Equal(o PublicKeys) bool { return k.equal(o) }

func (k PublicKeys) equal(o PublicKeys) bool {
	return bytes.Equal(k.Exchange, o.Exchange) && bytes.Equal(k.Signing, o.Signing)
}

func (k PublicKeys) valid() bool {
	return len(k.Exchange) == 32 && len(k.Signing) == ed25519.PublicKeySize
}

type Member struct {
	ID string `json:"id"`
	PublicKeys
	Status string `json:"status"`
	// Replaces is the device id this member had before it rejoined with fresh keys.
	Replaces string `json:"replaces,omitempty"`
}

// Position is a device's place in its own op chain: its last op's seq and hash. Seq 0 means no op.
type Position struct {
	Device string `json:"device"`
	Seq    int64  `json:"seq"`
	Hash   string `json:"hash"`
}

type Envelope struct {
	To     string `json:"to"`
	Sealed []byte `json:"sealed"`
}

// EpochKeys start an epoch: the new group key's commitment, the previous key sealed under the new one,
// and an envelope of the new key for every confirmed member and the recovery key.
type EpochKeys struct {
	Commitment string     `json:"commitment"`
	Previous   string     `json:"previous,omitempty"`
	Envelopes  []Envelope `json:"envelopes"`
}

// Moved is where a group moved: the new group's id and its mailbox location.
type Moved struct {
	Group   string `json:"group"`
	Mailbox string `json:"mailbox"`
}

// AcceptRef is the pending device's acceptance a confirm requires: its hash and signature.
type AcceptRef struct {
	Hash      string `json:"hash"`
	Signature []byte `json:"sig"`
}

// Change is one link of the chain. It states the whole membership after it, so any device can check it
// against its parent alone.
type Change struct {
	V        int        `json:"v"`
	Group    string     `json:"group"`
	Kind     Kind       `json:"kind"`
	Seq      int64      `json:"seq"`
	Parent   string     `json:"parent"`
	Takeover int64      `json:"takeover"`
	Primary  string     `json:"primary"`
	Epoch    int64      `json:"epoch"`
	Mailbox  string     `json:"mailbox"`
	Recovery PublicKeys `json:"recovery"`
	Members  []Member   `json:"members"`
	// Removed is every device ever removed, with the cutoff its ops end at.
	Removed []Position `json:"removed"`
	Subject string     `json:"subject,omitempty"`
	Accept  *AcceptRef `json:"accept,omitempty"`
	// Seen is, for a remove or takeover, the signer's last accepted op of each device: what the group held.
	Seen      []Position `json:"seen,omitempty"`
	Keys      *EpochKeys `json:"keys,omitempty"`
	Envelopes []Envelope `json:"envelopes,omitempty"`
	Moved     *Moved     `json:"moved,omitempty"`
	Signer    string     `json:"signer"`
	Signature []byte     `json:"sig,omitempty"`
	// RecoverySignature is the recovery key's, on the create only.
	RecoverySignature []byte `json:"recovery_sig,omitempty"`
}

var (
	ErrMalformed = errors.New("malformed membership change")
	// ErrNoGroup is a chain with no valid create under the group id.
	ErrNoGroup = errors.New("the mailbox holds no valid chain for this group")
	// ErrUnknownHead is a trusted head missing from the changes given.
	ErrUnknownHead = errors.New("the trusted membership head is not among the changes")
)

var (
	deviceIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hashPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// ValidDeviceID reports whether id is a device id (a UUID), never the recovery key's.
func ValidDeviceID(id string) bool { return deviceIDPattern.MatchString(id) }

// ValidHash reports whether h is a hex SHA-256.
func ValidHash(h string) bool { return hashPattern.MatchString(h) }

// Marshal is the change's one encoding: what is hashed, signed and stored.
func (c Change) Marshal() []byte {
	data, err := json.Marshal(c)
	if err != nil {
		panic(err) // every field marshals
	}
	return data
}

// Hash names the change; the create's hash is the group id.
func (c Change) Hash() string { return syncrypto.Hash(changeDomain, c.Marshal()) }

func (c Change) signedBytes() []byte {
	c.Signature, c.RecoverySignature = nil, nil
	return c.Marshal()
}

// Sign adds signer's signature.
func (c *Change) Sign(signer string, private ed25519.PrivateKey) {
	c.Signer = signer
	c.Signature = syncrypto.Sign(private, changeDomain, c.signedBytes())
}

// SignAsRecovery adds the recovery key's signature to a create.
func (c *Change) SignAsRecovery(private ed25519.PrivateKey) {
	c.RecoverySignature = syncrypto.Sign(private, changeDomain, c.signedBytes())
}

func (c Change) verify(key []byte) bool {
	return syncrypto.Verify(key, changeDomain, c.signedBytes(), c.Signature)
}

// Parse decodes a change strictly; only a change that encodes back to the same bytes is accepted.
func Parse(data []byte) (Change, error) {
	var c Change
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil || dec.More() {
		return Change{}, ErrMalformed
	}
	if !bytes.Equal(c.Marshal(), data) || c.V != FormatVersion {
		return Change{}, ErrMalformed
	}
	return c, nil
}

// Accept is a pending device's signed acceptance of the change that enrolled it.
type Accept struct {
	Group     string `json:"group"`
	Device    string `json:"device"`
	Enroll    string `json:"enroll"`
	Signature []byte `json:"sig,omitempty"`
}

func (a Accept) signedBytes() []byte {
	a.Signature = nil
	data, _ := json.Marshal(a)
	return data
}

func (a *Accept) Sign(private ed25519.PrivateKey) {
	a.Signature = syncrypto.Sign(private, acceptDomain, a.signedBytes())
}

func (a Accept) Verify(key []byte) bool {
	return syncrypto.Verify(key, acceptDomain, a.signedBytes(), a.Signature)
}

func (a Accept) Hash() string {
	data, _ := json.Marshal(a)
	return syncrypto.Hash(acceptDomain, data)
}

func (c Change) String() string { return fmt.Sprintf("%s #%d", c.Kind, c.Seq) }

func envelopeTargets(envs []Envelope) []string {
	out := make([]string, 0, len(envs))
	for _, e := range envs {
		out = append(out, e.To)
	}
	slices.Sort(out)
	return out
}
