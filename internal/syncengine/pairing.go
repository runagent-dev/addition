package syncengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// InviteLifetime is how long an invite code works.
const InviteLifetime = 15 * time.Minute

// inviteVersion is the invite code format written; version 1 had no expiry and is still read.
const inviteVersion = 2

// Invite is a one-time code the primary shows only on its terminal.
type Invite struct {
	Code    string    `json:"-"`
	Expires time.Time `json:"expires_at"`
}

type storedInvite struct {
	ID      string    `json:"id"`
	Secret  []byte    `json:"secret"`
	Expires time.Time `json:"expires"`
	UsedBy  string    `json:"used_by,omitempty"`
}

type inviteCode struct {
	group, head string
	secret      []byte
	// expires is when the invite stops working; zero for a version 1 code, which does not say.
	expires  time.Time
	location string
}

var codeText = base32.StdEncoding.WithPadding(base32.NoPadding)

func (c inviteCode) text() string {
	group, _ := hex.DecodeString(c.group)
	head, _ := hex.DecodeString(c.head)
	raw := append([]byte{inviteVersion}, group...)
	raw = append(raw, head...)
	raw = append(raw, c.secret...)
	raw = binary.BigEndian.AppendUint64(raw, uint64(c.expires.Unix()))
	raw = append(raw, c.location...)
	encoded := codeText.EncodeToString(raw)
	var b strings.Builder
	for i := 0; i < len(encoded); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(encoded[i:min(i+4, len(encoded))])
	}
	return b.String()
}

func parseInvite(typed string) (inviteCode, error) {
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "", "\n", "", "\r", "", "\t", "").Replace(typed))
	raw, err := codeText.DecodeString(clean)
	if err != nil || len(raw) < 81 {
		return inviteCode{}, ErrInvite
	}
	code := inviteCode{group: hex.EncodeToString(raw[1:33]), head: hex.EncodeToString(raw[33:65]), secret: raw[65:81]}
	switch raw[0] {
	case 1:
		code.location = string(raw[81:])
	case 2:
		if len(raw) < 89 {
			return inviteCode{}, ErrInvite
		}
		code.expires = time.Unix(int64(binary.BigEndian.Uint64(raw[81:89])), 0).UTC()
		code.location = string(raw[89:])
	default:
		return inviteCode{}, ErrInvite
	}
	return code, nil
}

func inviteID(secret []byte) string {
	return hex.EncodeToString(syncrypto.DeriveKey(secret, "addition-sync-invite-id/v1", 16))
}

func inviteMACKey(secret []byte) []byte {
	return syncrypto.DeriveKey(secret, "addition-sync-invite-mac/v1", 32)
}

func joinMAC(secret []byte, r JoinRequest) []byte {
	return syncrypto.MAC(inviteMACKey(secret), append([]byte(joinDomain+"\x00"), r.marshal()...))
}

// current refreshes the chain from the mailbox and returns the line and this device's identity.
func (e *Engine) current(ctx context.Context) (Config, membership.Resolution, identity, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return cfg, membership.Resolution{}, identity{}, err
	}
	changes, names, err := e.readChanges(ctx, cfg.Group)
	if err != nil {
		return cfg, membership.Resolution{}, identity{}, err
	}
	res, _, err := e.refreshChain(ctx, cfg, changes, nil)
	if err != nil {
		return cfg, res, identity{}, err
	}
	if err := e.publishChanges(ctx, cfg, res, names); err != nil {
		return cfg, res, identity{}, err
	}
	id, err := e.identity(ctx)
	return cfg, res, id, err
}

// asPrimary refreshes and checks this device may change membership now.
func (e *Engine) asPrimary(ctx context.Context) (Config, membership.Resolution, identity, error) {
	cfg, res, id, err := e.current(ctx)
	if err != nil {
		return cfg, res, id, err
	}
	if res.Head().Primary != id.device.ID {
		return cfg, res, id, ErrNotPrimary
	}
	if res.Halt != nil {
		return cfg, res, id, ErrHalted
	}
	if pending, err := movePending(ctx, e.store); err != nil || pending {
		if err == nil {
			err = ErrMoveInProgress
		}
		return cfg, res, id, err
	}
	return cfg, res, id, nil
}

// Invite makes a one-time invite code for a new device.
func (e *Engine) Invite(ctx context.Context) (Invite, error) {
	cfg, res, _, err := e.asPrimary(ctx)
	if err != nil {
		return Invite{}, err
	}
	secret := make([]byte, 16)
	if _, err := io.ReadFull(e.random, secret); err != nil {
		return Invite{}, err
	}
	stored := storedInvite{ID: inviteID(secret), Secret: secret, Expires: e.now().Add(InviteLifetime).UTC()}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var invites []storedInvite
		if _, err := getJSON(ctx, tx, keyInvites, &invites); err != nil {
			return err
		}
		invites = slices.DeleteFunc(invites, func(i storedInvite) bool { return e.now().After(i.Expires) && i.UsedBy == "" })
		return putJSON(ctx, tx, keyInvites, append(invites, stored))
	})
	if err != nil {
		return Invite{}, err
	}
	if r, ok := e.box.(mailbox.InviteRegistrar); ok {
		if err := r.RegisterInvite(ctx, cfg.Group, mailbox.TokenHash(mailbox.InviteToken(secret)), stored.Expires); err != nil {
			return Invite{}, err
		}
	}
	code := inviteCode{group: cfg.Group, head: res.Head().Head, secret: secret, expires: stored.Expires}
	if label := res.Head().Mailbox; label != MailboxFolder {
		code.location = label
	}
	return Invite{Code: code.text(), Expires: stored.Expires}, nil
}

// Pairing is what both screens show: the device being added and the words to compare.
type Pairing struct {
	Device string `json:"device"`
	// Enroll is the hash of the enroll change the words come from; accept and confirm must name it.
	Enroll    string   `json:"-"`
	Replaces  string   `json:"replaces,omitempty"`
	Words     []string `json:"-"`
	Confirmed bool     `json:"confirmed"`
	Accepted  bool     `json:"accepted"`
}

func pairingWords(group, enroll string, m membership.Member) []string {
	return syncrypto.Words([]byte(group), []byte(enroll), m.Exchange, m.Signing)
}

// RequestJoin posts this device's join request for an invite code; location is where this device reaches
// the mailbox. A device the group removed rejoins with a new id, its request also signed by its old key.
func (e *Engine) RequestJoin(ctx context.Context, code, location string) error {
	invite, err := parseInvite(code)
	if err != nil {
		return err
	}
	cfg, found, err := LoadConfig(ctx, e.store)
	if err != nil {
		return err
	}
	stored, _ := loadChain(ctx, e.store)
	if found && cfg.Group != invite.group {
		// A group that moved, once or more since this device last read it, takes it to whichever group a person
		// pairs it with now: the words compared on both screens are what binds the two.
		if moved, err := e.movedTo(ctx, cfg); err != nil || moved == nil {
			return ErrConfigured
		}
	}
	// A chain of another group (one this device moved from, or a join it gave up) says nothing about this one,
	// and the keys it listed this device under stay there: the device joins under a new id.
	otherGroup := len(stored.changes) > 0 && stored.changes[0].Hash() != invite.group
	var past []PastRemoval
	if otherGroup {
		if found { // what the group this device leaves removed, with what its devices could read, stays listed
			if past, err = e.pastRemovals(ctx); err != nil {
				return err
			}
		}
		stored = chain{}
	}
	e.inviteToken = mailbox.InviteToken(invite.secret)
	defer func() { e.inviteToken = nil }()
	changes, _, err := e.readChanges(ctx, invite.group)
	if err != nil {
		return err
	}
	res, err := membership.Resolve(invite.group, append(stored.changes, changes...), stored.head)
	if err != nil {
		return ErrNoChain
	}
	if _, ok := res.At(invite.head); !ok {
		return ErrNoChain
	}
	id, err := e.identity(ctx)
	if err != nil {
		return err
	}
	head := res.Head()
	if head.Confirmed(id.device.ID) {
		return ErrConfigured
	}
	req := JoinRequest{Group: invite.group, Invite: inviteID(invite.secret)}
	var formerKey ed25519.PrivateKey
	var pending pendingJoin
	if found, err := getJSON(ctx, e.store, keyJoinPending, &pending); err != nil {
		return err
	} else if found && pending.Group == invite.group && pending.Invite == req.Invite {
		return e.sendJoin(ctx, invite, location, otherGroup, res, pending.Blob, past) // the very request a lost answer may have spent the invite on
	}
	fresh, err := e.needsNewID(ctx, res, id.device.ID)
	if err != nil {
		return err
	}
	if fresh || otherGroup {
		old, oldKeys, err := e.store.RotateDevice(ctx)
		if err != nil {
			return err
		}
		if _, removed := head.Removal(old.ID); removed {
			req.Replaces, formerKey = old.ID, oldKeys.Ed25519 // the line knows the old id: carry its cutoff and homes over
		}
		if id, err = e.identity(ctx); err != nil {
			return err
		}
	}
	req.Device = id.device.ID
	req.Keys = id.member().PublicKeys
	blob := joinBlob{T: blobJoin, Request: req, MAC: joinMAC(invite.secret, req)}
	blob.Sig = syncrypto.Sign(id.keys.Ed25519, joinDomain, append(req.marshal(), blob.MAC...))
	if formerKey != nil {
		blob.FormerSig = syncrypto.Sign(formerKey, formerDomain, req.marshal())
	}
	data := encode(blob)
	if err := putJSON(ctx, e.store, keyJoinPending, pendingJoin{Group: invite.group, Invite: req.Invite, Blob: data}); err != nil {
		return err
	}
	return e.sendJoin(ctx, invite, location, otherGroup, res, data, past)
}

// pendingJoin is a join request built and kept before it is sent, with the identity it names already this
// device's: a retry sends these same bytes, which the mailbox takes again whatever the invite allows.
type pendingJoin struct {
	Group  string `json:"group"`
	Invite string `json:"invite"`
	Blob   []byte `json:"blob"`
}

func (e *Engine) sendJoin(ctx context.Context, invite inviteCode, location string, otherGroup bool, res membership.Resolution, data []byte, past []PastRemoval) error {
	name, err := e.box.Put(ctx, invite.group, data)
	if err != nil {
		return err
	}
	if e.beforeHeadStore != nil {
		e.beforeHeadStore()
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		joining := Config{Group: invite.group, Location: location, Joining: &Joining{Request: name, RequestedAt: e.now().UTC(),
			InviteExpires: invite.expires, Token: e.inviteToken}}
		if otherGroup {
			if len(past) > 0 {
				var kept []PastRemoval
				if _, err := getJSON(ctx, tx, keyPastRemovals, &kept); err != nil {
					return err
				}
				if err := putJSON(ctx, tx, keyPastRemovals, append(kept, past...)); err != nil {
					return err
				}
			}
			if err := saveChain(ctx, tx, nil, ""); err != nil {
				return err
			}
		}
		if err := putJSON(ctx, tx, keyConfig, joining); err != nil {
			return err
		}
		if err := tx.DeleteSyncValue(ctx, keyJoinPending); err != nil {
			return err
		}
		_, _, err := e.storeHead(ctx, tx, invite.group, res.Valid(), nil)
		return err
	})
}

// JoinRequest as the primary sees it once it checked the request.
type PendingJoin struct {
	Name     string `json:"-"`
	Device   string `json:"device"`
	Replaces string `json:"replaces,omitempty"`
	Enrolled bool   `json:"enrolled"`
	Accepted bool   `json:"accepted"`
}

// JoinRequests lists the join requests that check out: a live invite of this primary (or one already
// used by the same device), its MAC, the device's signature and, for a rejoin, its former key's.
func (e *Engine) JoinRequests(ctx context.Context) ([]PendingJoin, error) {
	cfg, res, _, err := e.asPrimary(ctx)
	if err != nil {
		return nil, err
	}
	var invites []storedInvite
	if _, err := getJSON(ctx, e.store, keyInvites, &invites); err != nil {
		return nil, err
	}
	names, _, err := e.box.List(ctx, cfg.Group, "")
	if err != nil {
		return nil, err
	}
	head := res.Head()
	signers := signingKeys(res)
	var out []PendingJoin
	for _, name := range names {
		if seen, err := e.store.BlobSeen(ctx, name); err != nil || seen {
			continue
		}
		data, err := e.box.Get(ctx, cfg.Group, name)
		if err != nil || blobKind(data) != blobJoin {
			continue
		}
		var b joinBlob
		if decodeStrict(data, &b) != nil {
			continue
		}
		req := b.Request
		i := slices.IndexFunc(invites, func(inv storedInvite) bool { return inv.ID == req.Invite })
		if i < 0 || req.Group != cfg.Group || !membership.ValidDeviceID(req.Device) {
			continue
		}
		inv := invites[i]
		if inv.UsedBy != "" && inv.UsedBy != req.Device || inv.UsedBy == "" && e.now().After(inv.Expires) {
			continue
		}
		if !bytesEqual(b.MAC, joinMAC(inv.Secret, req)) || !syncrypto.Verify(req.Keys.Signing, joinDomain, append(req.marshal(), b.MAC...), b.Sig) {
			continue
		}
		if req.Replaces != "" {
			key, known := signers[req.Replaces]
			if _, removed := head.Removal(req.Replaces); !known || !removed || !syncrypto.Verify(key, formerDomain, req.marshal(), b.FormerSig) {
				continue
			}
		}
		m, member := head.Member(req.Device)
		_, removed := head.Removal(req.Device)
		if removed || member && m.Status == membership.Confirmed || member && !m.PublicKeys.Equal(req.Keys) {
			continue
		}
		p := PendingJoin{Name: name, Device: req.Device, Replaces: req.Replaces, Enrolled: member}
		if member {
			_, p.Accepted, err = e.findAccept(ctx, cfg, res, req.Device)
			if err != nil {
				return nil, err
			}
		}
		if !slices.ContainsFunc(out, func(o PendingJoin) bool { return o.Device == p.Device }) {
			out = append(out, p)
		}
	}
	return out, nil
}

func bytesEqual(a, b []byte) bool { return len(a) > 0 && bytes.Equal(a, b) }

// Enroll publishes the enroll change for a checked join request and returns the words to compare. The
// device is pending: it holds no key and no authority. Enrolling an already pending device only repeats its words.
func (e *Engine) Enroll(ctx context.Context, device string) (Pairing, error) {
	pending, err := e.JoinRequests(ctx)
	if err != nil {
		return Pairing{}, err
	}
	i := slices.IndexFunc(pending, func(p PendingJoin) bool { return p.Device == device })
	if i < 0 {
		return Pairing{}, ErrNotPending
	}
	p := pending[i]
	cfg, res, id, err := e.asPrimary(ctx)
	if err != nil {
		return Pairing{}, err
	}
	if !p.Enrolled {
		req, err := e.joinRequest(ctx, cfg, p.Name)
		if err != nil {
			return Pairing{}, err
		}
		if err := e.useInvite(ctx, req.Invite, req.Device); err != nil {
			return Pairing{}, err
		}
		dev := membership.Device{ID: req.Device, PublicKeys: req.Keys}
		_, err = e.addChange(ctx, cfg, func(res membership.Resolution) (membership.Change, error) {
			c := res.Head().NewEnroll(dev, req.Replaces)
			c.Sign(id.device.ID, id.keys.Ed25519)
			return c, nil
		})
		if err != nil {
			return Pairing{}, err
		}
		if cfg, res, _, err = e.current(ctx); err != nil {
			return Pairing{}, err
		}
	}
	return e.pairingFor(cfg, res, device)
}

func (e *Engine) pairingFor(cfg Config, res membership.Resolution, device string) (Pairing, error) {
	head := res.Head()
	m, ok := head.Member(device)
	if !ok {
		return Pairing{}, ErrNotPending
	}
	if m.Status == membership.Confirmed {
		return Pairing{Device: device, Replaces: m.Replaces, Confirmed: true}, nil
	}
	enroll := head.EnrolledBy(device)
	return Pairing{Device: device, Replaces: m.Replaces, Enroll: enroll, Words: pairingWords(cfg.Group, enroll, m)}, nil
}

func (e *Engine) joinRequest(ctx context.Context, cfg Config, name string) (JoinRequest, error) {
	data, err := e.box.Get(ctx, cfg.Group, name)
	if err != nil {
		return JoinRequest{}, err
	}
	var b joinBlob
	if err := decodeStrict(data, &b); err != nil {
		return JoinRequest{}, err
	}
	return b.Request, nil
}

func (e *Engine) useInvite(ctx context.Context, id, device string) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var invites []storedInvite
		if _, err := getJSON(ctx, tx, keyInvites, &invites); err != nil {
			return err
		}
		i := slices.IndexFunc(invites, func(inv storedInvite) bool { return inv.ID == id })
		if i < 0 || invites[i].UsedBy != "" && invites[i].UsedBy != device {
			return ErrInvite
		}
		invites[i].UsedBy = device
		return putJSON(ctx, tx, keyInvites, invites)
	})
}

// PendingPairing is, on the primary, the words of a device it enrolled and whether it accepted.
func (e *Engine) PendingPairing(ctx context.Context, device string) (Pairing, error) {
	cfg, res, _, err := e.current(ctx)
	if err != nil {
		return Pairing{}, err
	}
	p, err := e.pairingFor(cfg, res, device)
	if err != nil || p.Confirmed {
		return p, err
	}
	_, p.Accepted, err = e.findAccept(ctx, cfg, res, device)
	return p, err
}

// MyPairing is, on a joining device, its own words once the primary enrolled it.
func (e *Engine) MyPairing(ctx context.Context) (Pairing, bool, error) {
	cfg, res, id, err := e.current(ctx)
	if err != nil {
		return Pairing{}, false, err
	}
	if _, ok := res.Head().Member(id.device.ID); !ok {
		return Pairing{}, false, nil
	}
	p, err := e.pairingFor(cfg, res, id.device.ID)
	p.Accepted = cfg.Joining != nil && cfg.Joining.Accepted != ""
	return p, err == nil, err
}

// Accept posts this device's signed acceptance of the enrollment whose words the person confirmed here;
// if the chain now holds another enrollment, nothing is signed.
func (e *Engine) Accept(ctx context.Context, enroll string) error {
	cfg, res, id, err := e.current(ctx)
	if err != nil {
		return err
	}
	head := res.Head()
	m, ok := head.Member(id.device.ID)
	if !ok || m.Status != membership.Pending {
		return ErrNotPending
	}
	if head.EnrolledBy(id.device.ID) != enroll {
		return ErrPairingChanged
	}
	a := membership.Accept{Group: cfg.Group, Device: id.device.ID, Enroll: enroll}
	a.Sign(id.keys.Ed25519)
	name, err := e.box.Put(ctx, cfg.Group, encode(acceptBlob{T: blobAccept, Accept: a}))
	if err != nil {
		return err
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var c Config
		if _, err := getJSON(ctx, tx, keyConfig, &c); err != nil {
			return err
		}
		if c.Joining == nil {
			c.Joining = &Joining{}
		}
		c.Joining.Accepted = name
		return putJSON(ctx, tx, keyConfig, c)
	})
}

func (e *Engine) findAccept(ctx context.Context, cfg Config, res membership.Resolution, device string) (membership.Accept, bool, error) {
	head := res.Head()
	m, ok := head.Member(device)
	if !ok {
		return membership.Accept{}, false, nil
	}
	names, _, err := e.box.List(ctx, cfg.Group, "")
	if err != nil {
		return membership.Accept{}, false, err
	}
	for _, name := range names {
		if seen, err := e.store.BlobSeen(ctx, name); err != nil || seen {
			continue
		}
		data, err := e.box.Get(ctx, cfg.Group, name)
		if err != nil || blobKind(data) != blobAccept {
			continue
		}
		var b acceptBlob
		if decodeStrict(data, &b) != nil {
			continue
		}
		a := b.Accept
		if a.Group == cfg.Group && a.Device == device && a.Enroll == head.EnrolledBy(device) && a.Verify(m.Signing) {
			return a, true, nil
		}
	}
	return membership.Accept{}, false, nil
}

// Confirm publishes the confirm change and the new device's envelope for the enrollment whose words the
// person confirmed. It requires the device's acceptance, so no key is sealed to a device before both sides
// confirmed, and refuses if the chain now holds another enrollment of the device.
func (e *Engine) Confirm(ctx context.Context, device, enroll string) error {
	cfg, res, id, err := e.asPrimary(ctx)
	if err != nil {
		return err
	}
	if m, ok := res.Head().Member(device); !ok || m.Status != membership.Pending {
		return ErrNotPending
	}
	if res.Head().EnrolledBy(device) != enroll {
		return ErrPairingChanged
	}
	accept, found, err := e.findAccept(ctx, cfg, res, device)
	if err != nil {
		return err
	}
	if !found {
		return ErrNotAccepted
	}
	_, err = e.addChange(ctx, cfg, func(res membership.Resolution) (membership.Change, error) {
		head := res.Head()
		if head.EnrolledBy(device) != enroll {
			return membership.Change{}, ErrPairingChanged
		}
		gk, ok := e.groupKeys(res, id)[head.Epoch]
		if !ok {
			return membership.Change{}, ErrNotMember
		}
		c, err := head.NewConfirm(e.random, accept, gk)
		if err != nil {
			return membership.Change{}, err
		}
		c.Sign(id.device.ID, id.keys.Ed25519)
		return c, nil
	})
	if err != nil {
		return err
	}
	_, _, _, err = e.current(ctx)
	return err
}

// StaleJoin reports whether this device's join request can no longer be enrolled: its invite expired, or
// the primary removed the pending device. The device was never enrolled with keys, so a new request is safe.
func (e *Engine) StaleJoin(ctx context.Context) (bool, error) {
	cfg, err := e.config(ctx)
	if err != nil || cfg.Joining == nil {
		return false, err
	}
	expired := e.now().After(cfg.Joining.expires())
	if moved, err := e.movedTo(ctx, cfg); err == nil && moved != nil {
		return true, nil // the group moved: an invite of the new one is needed
	}
	if expired {
		if st, err := e.Status(ctx); err == nil && st.Role == RoleJoining {
			return true, nil // never enrolled and its invite lapsed: settled here, whatever the mailbox says
		}
	}
	pairing, enrolled, err := e.MyPairing(ctx)
	if errors.Is(err, mailbox.ErrDenied) && expired {
		return true, nil // a network mailbox lets an invite go when it expires
	}
	if err != nil {
		return false, err
	}
	if moved, err := e.movedTo(ctx, cfg); err != nil || moved != nil {
		return moved != nil, err
	}
	if enrolled && !pairing.Confirmed {
		return false, nil
	}
	st, err := e.Status(ctx)
	if err != nil {
		return false, err
	}
	return st.Role == RoleRemoved || !enrolled && expired, nil
}

// AbandonJoin forgets this device's join request, keeping the chain it read, so a new invite code can be used.
func (e *Engine) AbandonJoin(ctx context.Context) error {
	if err := e.store.DeleteSyncValue(ctx, keyJoinPending); err != nil {
		return err
	}
	return e.store.DeleteSyncValue(ctx, keyConfig)
}
