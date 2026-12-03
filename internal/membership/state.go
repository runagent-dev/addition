package membership

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

// State is the membership after a change.
type State struct {
	Group    string
	Head     string
	Seq      int64
	Takeover int64
	Primary  string
	Epoch    int64
	// EpochParent is the parent of the change that started the current epoch: with Epoch, its binding.
	EpochParent string
	Mailbox     string
	Recovery    PublicKeys
	Members     []Member
	Removed     []Position
	// Moved is set once the group moved; only a takeover may follow it.
	Moved *Moved
	// enrolledBy maps a pending member to the hash of the change that enrolled it.
	enrolledBy map[string]string
}

func (s State) Member(id string) (Member, bool) {
	i := slices.IndexFunc(s.Members, func(m Member) bool { return m.ID == id })
	if i < 0 {
		return Member{}, false
	}
	return s.Members[i], true
}

func (s State) Confirmed(id string) bool {
	m, ok := s.Member(id)
	return ok && m.Status == Confirmed
}

// Removal is the cutoff of a removed device.
func (s State) Removal(id string) (Position, bool) {
	i := slices.IndexFunc(s.Removed, func(p Position) bool { return p.Device == id })
	if i < 0 {
		return Position{}, false
	}
	return s.Removed[i], true
}

// EnrolledBy is the hash of the change that enrolled a pending member.
func (s State) EnrolledBy(id string) string { return s.enrolledBy[id] }

func (s State) everKnown(id string) bool {
	_, member := s.Member(id)
	_, removed := s.Removal(id)
	return member || removed || id == RecoveryID
}

func (s State) confirmedIDs() []string {
	var ids []string
	for _, m := range s.Members {
		if m.Status == Confirmed {
			ids = append(ids, m.ID)
		}
	}
	return ids
}

// signingKey is the key that must sign a change on s: the primary's, or the recovery key's for a takeover.
func (s State) signingKey(kind Kind) (string, []byte) {
	if kind == Takeover {
		return RecoveryID, s.Recovery.Signing
	}
	m, ok := s.Member(s.Primary)
	if !ok || m.Status != Confirmed {
		return "", nil
	}
	return m.ID, m.Signing
}

// stated is s as a change states it.
func (s State) stated(kind Kind) Change {
	return Change{V: FormatVersion, Group: s.Group, Kind: kind, Seq: s.Seq + 1, Parent: s.Head, Takeover: s.Takeover,
		Primary: s.Primary, Epoch: s.Epoch, Mailbox: s.Mailbox, Recovery: s.Recovery,
		Members: slices.Clone(s.Members), Removed: slices.Clone(s.Removed)}
}

// root is the state a valid create starts.
func root(c Change) State {
	return State{Group: c.Hash(), Head: c.Hash(), Seq: c.Seq, Primary: c.Primary, Epoch: c.Epoch, EpochParent: c.Parent,
		Mailbox: c.Mailbox, Recovery: c.Recovery, Members: c.Members, Removed: c.Removed, enrolledBy: map[string]string{}}
}

// after is the state c leaves, c already checked against s.
func (s State) after(c Change) State {
	next := State{Group: s.Group, Head: c.Hash(), Seq: c.Seq, Takeover: c.Takeover, Primary: c.Primary, Epoch: c.Epoch,
		EpochParent: s.EpochParent, Mailbox: c.Mailbox, Recovery: c.Recovery, Members: c.Members, Removed: c.Removed,
		Moved: c.Moved, enrolledBy: map[string]string{}}
	if c.Keys != nil {
		next.EpochParent = c.Parent
	}
	for id, h := range s.enrolledBy {
		if m, ok := next.Member(id); ok && m.Status == Pending {
			next.enrolledBy[id] = h
		}
	}
	if c.Kind == Enroll {
		next.enrolledBy[c.Subject] = next.Head
	}
	return next
}

var errInvalid = errors.New("invalid change")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{errInvalid}, args...)...)
}

// checkCreate validates a group's first change: one confirmed member who is the primary, epoch 1, signed by
// that member and by the recovery key.
func checkCreate(c Change) error {
	switch {
	case c.V != FormatVersion || c.Kind != Create || c.Seq != 1 || c.Parent != "" || c.Group != "" || c.Takeover != 0:
		return invalid("not a create")
	case len(c.Members) != 1 || c.Members[0].ID != c.Primary || c.Members[0].Status != Confirmed || c.Signer != c.Primary:
		return invalid("a create has its primary as only member")
	case !ValidDeviceID(c.Primary) || !c.Members[0].valid() || !c.Recovery.valid() || c.Members[0].Replaces != "":
		return invalid("malformed keys")
	case c.Epoch != 1 || len(c.Removed) != 0 || c.Subject != "" || c.Accept != nil || len(c.Seen) != 0 || len(c.Envelopes) != 0:
		return invalid("a create starts epoch 1 and nothing else")
	case !checkEpochKeys(c.Keys, []string{c.Primary}, false):
		return invalid("a create seals its key to its member and the recovery key")
	case !c.verify(c.Members[0].Signing):
		return invalid("bad signature")
	case !syncrypto.Verify(c.Recovery.Signing, changeDomain, c.signedBytes(), c.RecoverySignature):
		return invalid("bad recovery signature")
	}
	return nil
}

func checkEpochKeys(k *EpochKeys, members []string, previous bool) bool {
	if k == nil || !ValidHash(k.Commitment) || (k.Previous != "") != previous {
		return false
	}
	want := append(slices.Clone(members), RecoveryID)
	slices.Sort(want)
	if !slices.Equal(envelopeTargets(k.Envelopes), want) {
		return false
	}
	if previous && !wellFormedPrevious(k.Previous) {
		return false
	}
	return !slices.ContainsFunc(k.Envelopes, func(e Envelope) bool { return len(e.Sealed) != EnvelopeSize })
}

// EnvelopeSize is a sealed group key's exact size: ephemeral public key, the key, the GCM tag. Every device
// checks it, the recovery key's envelope included, though only its recipient can open one.
const EnvelopeSize = 32 + 32 + 16

// wellFormedPrevious checks the previous key's shape: the vault wire format around a 32-byte key.
func wellFormedPrevious(sealed string) bool {
	raw, err := base64.StdEncoding.DecodeString(sealed)
	return err == nil && len(raw) == 12+16+32
}

// check validates c as the next change on s: signer, stated membership and keys.
func (s State) check(c Change) error {
	if c.V != FormatVersion || c.Group != s.Group || c.Seq != s.Seq+1 || c.Parent != s.Head || c.Mailbox != s.Mailbox ||
		!c.Recovery.equal(s.Recovery) || c.RecoverySignature != nil {
		return invalid("does not follow its parent")
	}
	if s.Moved != nil && c.Kind != Takeover {
		return invalid("the group moved")
	}
	signer, key := s.signingKey(c.Kind)
	if signer == "" || c.Signer != signer || !c.verify(key) {
		return invalid("not signed by its parent's primary")
	}
	want := s.stated(c.Kind)
	want.Subject = c.Subject
	switch c.Kind {
	case Enroll:
		m := lastMember(c.Members)
		if m == nil || m.ID != c.Subject || m.Status != Pending || !ValidDeviceID(m.ID) || !m.valid() || s.everKnown(m.ID) {
			return invalid("an enroll adds one new pending device")
		}
		if m.Replaces != "" {
			if _, removed := s.Removal(m.Replaces); !removed {
				return invalid("a rejoining device replaces a removed one")
			}
		}
		want.Members = append(want.Members, *m)
	case Confirm:
		m, ok := s.Member(c.Subject)
		if !ok || m.Status != Pending || c.Accept == nil {
			return invalid("a confirm names a pending device and its acceptance")
		}
		accept := Accept{Group: s.Group, Device: m.ID, Enroll: s.enrolledBy[m.ID], Signature: c.Accept.Signature}
		if accept.Enroll == "" || !accept.Verify(m.Signing) || accept.Hash() != c.Accept.Hash {
			return invalid("the acceptance is not the device's")
		}
		if len(c.Envelopes) != 1 || c.Envelopes[0].To != m.ID || len(c.Envelopes[0].Sealed) != EnvelopeSize {
			return invalid("a confirm seals the current key to the device")
		}
		for i := range want.Members {
			if want.Members[i].ID == m.ID {
				want.Members[i].Status = Confirmed
			}
		}
		want.Accept, want.Envelopes = c.Accept, c.Envelopes
	case Remove:
		if _, ok := s.Member(c.Subject); !ok || c.Subject == s.Primary {
			return invalid("a remove names a member other than the primary")
		}
		cut := lastPosition(c.Removed)
		if cut == nil || cut.Device != c.Subject || !validPosition(*cut) {
			return invalid("a remove records the device's cutoff")
		}
		want.Members = slices.DeleteFunc(want.Members, func(m Member) bool { return m.ID == c.Subject })
		want.Removed = append(want.Removed, *cut)
		want.Epoch++
		if !checkEpochKeys(c.Keys, State{Members: want.Members}.confirmedIDs(), true) {
			return invalid("a remove starts an epoch sealed to the remaining members and the recovery key")
		}
		want.Keys, want.Seen = c.Keys, c.Seen
	case Handover:
		if !s.Confirmed(c.Subject) || c.Subject == s.Primary {
			return invalid("a handover names another confirmed member")
		}
		want.Primary = c.Subject
	case Takeover:
		if c.Takeover <= s.Takeover || len(c.Members) != 1 {
			return invalid("a takeover carries the next number and one member")
		}
		taker := c.Members[0]
		if taker.ID != c.Subject || c.Primary != c.Subject || taker.Status != Confirmed || !ValidDeviceID(taker.ID) || !taker.valid() {
			return invalid("the taking device is the only member and the primary")
		}
		if _, removed := s.Removal(taker.ID); removed {
			return invalid("a removed device takes over only with a new id")
		}
		if old, ok := s.Member(taker.ID); ok && !old.PublicKeys.equal(taker.PublicKeys) {
			return invalid("the taking device keeps its keys")
		}
		var cuts []Position
		for _, m := range s.Members {
			if m.ID != taker.ID {
				cuts = append(cuts, Position{Device: m.ID})
			}
		}
		if len(c.Removed) != len(s.Removed)+len(cuts) {
			return invalid("a takeover removes every other member")
		}
		for i, cut := range c.Removed[len(s.Removed):] {
			if cut.Device != cuts[i].Device || !validPosition(cut) {
				return invalid("a takeover records each removed device's cutoff")
			}
		}
		want.Members, want.Primary, want.Takeover = []Member{taker}, taker.ID, c.Takeover
		want.Removed = append(want.Removed, c.Removed[len(s.Removed):]...)
		want.Epoch++
		if !checkEpochKeys(c.Keys, []string{taker.ID}, true) {
			return invalid("a takeover starts an epoch sealed to the taking device and the recovery key")
		}
		want.Keys, want.Seen = c.Keys, c.Seen
	case Move:
		if c.Moved == nil || !ValidHash(c.Moved.Group) || c.Moved.Group == s.Group || c.Moved.Mailbox == "" || len(c.Moved.Mailbox) > maxMailboxLabel ||
			c.Subject != c.Moved.Group {
			return invalid("a move names the new group and its mailbox")
		}
		want.Moved = c.Moved
	default:
		return invalid("unknown kind")
	}
	if c.Subject == "" || !validSeen(c.Seen) {
		return invalid("malformed")
	}
	want.Signer, want.Signature = c.Signer, c.Signature
	if string(want.Marshal()) != string(c.Marshal()) {
		return invalid("the stated membership does not follow from its parent")
	}
	return nil
}

func lastMember(ms []Member) *Member {
	if len(ms) == 0 {
		return nil
	}
	return &ms[len(ms)-1]
}

func lastPosition(ps []Position) *Position {
	if len(ps) == 0 {
		return nil
	}
	return &ps[len(ps)-1]
}

func validPosition(p Position) bool {
	if p.Seq == 0 {
		return p.Hash == ""
	}
	return p.Seq > 0 && ValidHash(p.Hash)
}

func validSeen(seen []Position) bool {
	devices := map[string]bool{}
	for _, p := range seen {
		if !ValidDeviceID(p.Device) || devices[p.Device] || !validPosition(p) {
			return false
		}
		devices[p.Device] = true
	}
	return true
}

// Device is what a change needs to know about a device: its id and public keys.
type Device struct {
	ID string
	PublicKeys
}

// NewCreate starts a group: dev is its only member and primary, epoch 1's key is sealed to it and to the
// recovery key, and both sign. It returns the change and epoch 1's group key.
func NewCreate(random io.Reader, dev Device, signer ed25519.PrivateKey, recovery syncrypto.RecoveryKey, mailbox string) (Change, syncrypto.GroupKey, error) {
	recoveryKeys := PublicKeys{Exchange: recovery.Exchange().PublicKey().Bytes(), Signing: recovery.Signer().Public().(ed25519.PublicKey)}
	c := Change{V: FormatVersion, Kind: Create, Seq: 1, Primary: dev.ID, Epoch: 1, Mailbox: mailbox, Recovery: recoveryKeys,
		Members: []Member{{ID: dev.ID, PublicKeys: dev.PublicKeys, Status: Confirmed}}, Removed: []Position{}}
	gk, keys, err := newEpochKeys(random, nil, "", 1, append(c.Members, Member{ID: RecoveryID, PublicKeys: recoveryKeys}))
	if err != nil {
		return Change{}, gk, err
	}
	c.Keys = keys
	c.Sign(dev.ID, signer)
	c.SignAsRecovery(recovery.Signer())
	return c, gk, nil
}

// newEpochKeys makes a group key for the epoch after parent and seals it to each recipient; prev, when
// set, is the previous epoch's key, sealed under the new one.
func newEpochKeys(random io.Reader, prev *syncrypto.GroupKey, parent string, epoch int64, recipients []Member) (syncrypto.GroupKey, *EpochKeys, error) {
	gk, err := syncrypto.NewGroupKey(random)
	if err != nil {
		return gk, nil, err
	}
	keys := &EpochKeys{Commitment: syncrypto.Commitment(gk, parent, epoch), Envelopes: []Envelope{}}
	if prev != nil {
		if keys.Previous, err = syncrypto.SealWithGroupKey(random, gk, prev[:], previousAAD(parent, epoch)); err != nil {
			return gk, nil, err
		}
	}
	for _, m := range recipients {
		env, err := sealTo(random, gk, m, parent, epoch)
		if err != nil {
			return gk, nil, err
		}
		keys.Envelopes = append(keys.Envelopes, env)
	}
	return gk, keys, nil
}

func sealTo(random io.Reader, gk syncrypto.GroupKey, m Member, parent string, epoch int64) (Envelope, error) {
	pub, err := ecdh.X25519().NewPublicKey(m.Exchange)
	if err != nil {
		return Envelope{}, err
	}
	sealed, err := syncrypto.Seal(random, pub, gk[:], envelopeContext(parent, epoch, m.ID))
	return Envelope{To: m.ID, Sealed: sealed}, err
}

func envelopeContext(parent string, epoch int64, to string) []byte {
	return []byte(syncrypto.Binding(parent, epoch) + "\x00" + to)
}

func previousAAD(parent string, epoch int64) []byte {
	return []byte("addition-sync-previous/v1\x00" + syncrypto.Binding(parent, epoch))
}

// NewEnroll adds dev as a pending member. replaces names its former id when it rejoins.
func (s State) NewEnroll(dev Device, replaces string) Change {
	c := s.stated(Enroll)
	c.Subject = dev.ID
	c.Members = append(c.Members, Member{ID: dev.ID, PublicKeys: dev.PublicKeys, Status: Pending, Replaces: replaces})
	return c
}

// NewConfirm confirms a pending member that accepted, sealing the current key gk to it.
func (s State) NewConfirm(random io.Reader, accept Accept, gk syncrypto.GroupKey) (Change, error) {
	m, ok := s.Member(accept.Device)
	if !ok || m.Status != Pending {
		return Change{}, errors.New("that device is not pending")
	}
	c := s.stated(Confirm)
	c.Subject = m.ID
	for i := range c.Members {
		if c.Members[i].ID == m.ID {
			c.Members[i].Status = Confirmed
		}
	}
	c.Accept = &AcceptRef{Hash: accept.Hash(), Signature: accept.Signature}
	env, err := sealTo(random, gk, m, s.EpochParent, s.Epoch)
	if err != nil {
		return Change{}, err
	}
	c.Envelopes = []Envelope{env}
	return c, nil
}

// NewRemove removes a member, recording its cutoff and the signer's view of every device, and starts an
// epoch sealed to the remaining confirmed members and the recovery key. It returns the new epoch's key.
func (s State) NewRemove(random io.Reader, cutoff Position, seen []Position, current syncrypto.GroupKey) (Change, syncrypto.GroupKey, error) {
	c := s.stated(Remove)
	c.Subject = cutoff.Device
	c.Members = slices.DeleteFunc(c.Members, func(m Member) bool { return m.ID == cutoff.Device })
	c.Removed = append(c.Removed, cutoff)
	c.Epoch++
	c.Seen = seen
	recipients := State{Members: c.Members}.confirmedMembers()
	gk, keys, err := newEpochKeys(random, &current, s.Head, c.Epoch, append(recipients, s.recoveryMember()))
	c.Keys = keys
	return c, gk, err
}

func (s State) confirmedMembers() []Member {
	var out []Member
	for _, m := range s.Members {
		if m.Status == Confirmed {
			out = append(out, m)
		}
	}
	return out
}

func (s State) recoveryMember() Member { return Member{ID: RecoveryID, PublicKeys: s.Recovery} }

// maxMailboxLabel bounds a mailbox location a change names.
const maxMailboxLabel = 2048

// NewMove ends the group: it continues as the group to, in another mailbox.
func (s State) NewMove(to Moved) Change {
	c := s.stated(Move)
	c.Subject = to.Group
	c.Moved = &to
	return c
}

// NewHandover makes a confirmed member the primary.
func (s State) NewHandover(to string) Change {
	c := s.stated(Handover)
	c.Subject, c.Primary = to, to
	return c
}

// NewTakeover makes dev the only member and primary, with number past every takeover known, removing
// every other member at the cutoffs given (a device with none gets seq 0), and starts an epoch sealed to
// dev and the recovery key. current is the epoch's key the takeover continues from.
func (s State) NewTakeover(random io.Reader, dev Device, number int64, cutoffs, seen []Position, current syncrypto.GroupKey) (Change, syncrypto.GroupKey, error) {
	c := s.stated(Takeover)
	c.Subject, c.Primary, c.Takeover = dev.ID, dev.ID, number
	taker := Member{ID: dev.ID, PublicKeys: dev.PublicKeys, Status: Confirmed}
	c.Members = []Member{taker}
	for _, m := range s.Members {
		if m.ID == dev.ID {
			continue
		}
		cut := Position{Device: m.ID}
		if i := slices.IndexFunc(cutoffs, func(p Position) bool { return p.Device == m.ID }); i >= 0 {
			cut = cutoffs[i]
		}
		c.Removed = append(c.Removed, cut)
	}
	c.Epoch++
	c.Seen = seen
	gk, keys, err := newEpochKeys(random, &current, s.Head, c.Epoch, []Member{taker, s.recoveryMember()})
	c.Keys = keys
	return c, gk, err
}
