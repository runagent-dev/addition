// Package syncengine runs encrypted sync for one device: it keeps the membership chain, seals this device's
// ops for the mailbox and opens everyone else's, enforces cutoffs and equivocation, and pairs devices.
// docs/sync-plan.md §5 is the design; §5.8 pins what this package adds.
package syncengine

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// MailboxFolder is the chain's mailbox label for a folder; each device keeps its own path to it.
const MailboxFolder = "folder"

var (
	// ErrNotConfigured is a vault in no sync group.
	ErrNotConfigured = errors.New("sync is not set up on this device; run `addition sync init` or `addition sync join`")
	ErrConfigured    = errors.New("this device is already in a sync group")
	// ErrNotPrimary is a membership command on a device that is not the primary.
	ErrNotPrimary = errors.New("only the primary device changes membership; run this on the primary, or hand the role over")
	ErrHalted     = errors.New("membership is halted: the primary signed two different changes on one parent; run `addition sync primary --take` from a device you trust")
	ErrNotMember  = errors.New("this device is not a confirmed member of the sync group")
	ErrNoDevice   = errors.New("no such device in the sync group")
	ErrAmbiguous  = errors.New("that names more than one device; give more of its id")
	// ErrWrongRecoveryKey is a recovery key that is not this group's.
	ErrWrongRecoveryKey = errors.New("that recovery key does not belong to this sync group")
	ErrInvite           = errors.New("that is not a valid invite code")
	ErrNoChain          = errors.New("the mailbox does not hold this group's membership chain yet; wait for your folder tool to deliver it, then retry")
	ErrNotPending       = errors.New("no pending join for that device")
	ErrNotAccepted      = errors.New("the new device has not accepted yet; confirm the words there first")
	// ErrPairingChanged is an accept or confirm whose enrollment is no longer the one the words came from.
	ErrPairingChanged = errors.New("the enrollment changed since its words were shown; compare the new words")
	// ErrHeadMoved is a membership change planned on a head that another process moved meanwhile.
	ErrHeadMoved = errors.New("membership changed while this change was being made; run it again")
	// ErrSelf is a membership command naming this device where it cannot.
	ErrSelf = errors.New("that is this device; hand the primary role to another device first")
)

// Engine is sync for one vault and one mailbox.
type Engine struct {
	store   *vault.Store
	box     mailbox.Mailbox
	rotates vault.RotationPolicy
	// identityRoot maps an app to its identity root; nil when the caller has no catalog.
	identityRoot func(provider string) string
	now          func() time.Time
	random       io.Reader
	// beforeMerge and beforeSeal are for tests: they run just before an op is merged and just before this
	// device's ops are sealed, so a test can change the vault from another process in that window.
	beforeMerge, beforeSeal, beforeEnforce, beforeTakeover, beforeHeadStore, beforeInitStore func()
	// afterClaim runs once init or recovery holds this vault's claim to a group, before anything is shown or sent.
	afterClaim func()
	// afterProof runs inside the transaction that stores a new proof, before the drop it causes.
	afterProof func() error
	// afterHead runs inside the transaction that stores a new head, before it is enforced; an error aborts both.
	afterHead func() error
	// recovering lets Recover's own steps use a group whose recovery has not finished.
	recovering bool
	// recoverySigner and inviteToken go with requests to a network mailbox while a recovery or a join needs them.
	recoverySigner ed25519.PrivateKey
	inviteToken    []byte
	// afterMovedPublished runs once a move's moved change is out, before this device switches groups.
	afterMovedPublished func() error
	// pinned is the one reading of the config this engine may act on; nil reads it afresh each time.
	pinned  *Config
	pin     *Pin
	pinHead headMark
	// afterStatusChain runs in Status once the chain is read, before the identity is.
	afterStatusChain func()
}

type Options struct {
	Store   *vault.Store
	Mailbox mailbox.Mailbox
	// Rotates says which providers rotate refresh tokens; such a token never enters an op.
	Rotates vault.RotationPolicy
	// IdentityRoot names the provider whose OAuth client an app uses, for grant-wide revocation locks; nil skips them.
	IdentityRoot func(provider string) string
	Now          func() time.Time
	Random       io.Reader
	// Pinned is the config the caller opened Mailbox for: once the stored config differs (a move, a rejoin),
	// the engine fails with ErrConfigChanged before any request, and checks it again under the writer lock
	// before every upload.
	Pinned *Pin
}

// Pin is one reading of what a step acts on: the config, and whether the group's head is a move.
type Pin struct {
	Config Config
	Moved  bool
}

// PinNow reads the config and membership head as they stand.
func PinNow(ctx context.Context, store *vault.Store) (Pin, error) {
	cfg, found, err := getRawConfig(ctx, store)
	if err == nil && !found {
		err = ErrNotConfigured
	}
	if err != nil {
		return Pin{}, err
	}
	moved, _, err := headMoved(ctx, store, cfg.Group)
	return Pin{Config: cfg, Moved: moved}, err
}

// headMoved is whether the stored membership head of group is a move, and that head.
func headMoved(ctx context.Context, s valueStore, group string) (bool, string, error) {
	c, err := loadChain(ctx, s)
	if err != nil || c.head == "" {
		return false, c.head, err
	}
	res, err := membership.Resolve(group, c.changes, c.head)
	if err != nil {
		return false, c.head, nil // no line to judge yet: not a move
	}
	return res.Head().Moved != nil, c.head, nil
}

// ErrConfigChanged is a pinned engine whose device moved to another group or mailbox meanwhile.
var ErrConfigChanged = errors.New("this device's sync group or mailbox changed while the step ran; it runs again on the new one")

func New(o Options) *Engine {
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Random == nil {
		o.Random = rand.Reader
	}
	e := &Engine{store: o.Store, box: o.Mailbox, rotates: o.Rotates, identityRoot: o.IdentityRoot, now: o.Now, random: o.Random, pin: o.Pinned}
	if o.Pinned != nil {
		e.pinned = &o.Pinned.Config
		e.store = o.Store.Guarded(func(ctx context.Context, tx *vault.Tx) error { return e.checkPinned(ctx, tx) }) // every write of the step, checked under the writer lock
	}
	if a, ok := o.Mailbox.(mailbox.Authenticated); ok {
		a.UseCredentials(e.credentials)
	}
	if o.Pinned != nil && o.Mailbox != nil {
		e.box = pinnedBox{Mailbox: o.Mailbox, e: e}
	}
	return e
}

// Pinned is the pin this engine acts on, or nil.
func (e *Engine) Pinned() *Pin { return e.pin }

// sameConfig is whether two readings of the config name the same group, mailbox and join.
func sameConfig(a, b Config) bool {
	return a.Group == b.Group && a.Location == b.Location && a.Recovering == b.Recovering && (a.Joining == nil) == (b.Joining == nil)
}

// checkPinned fails when the stored config is no longer the pinned one, or the group's head became a move
// (recorded by any process, this step included): the step then neither sends nor applies anything more.
func (e *Engine) checkPinned(ctx context.Context, s valueStore) error {
	stored, found, err := getRawConfig(ctx, s)
	if err != nil {
		return err
	}
	if !found || !sameConfig(stored, *e.pinned) {
		return ErrConfigChanged
	}
	moved, err := e.pinnedHeadMoved(ctx, s)
	if err != nil {
		return err
	}
	if moved != e.pin.Moved {
		return ErrConfigChanged
	}
	return nil
}

// pinnedHeadMoved is headMoved for the pinned group, resolved again only when the stored head changed.
func (e *Engine) pinnedHeadMoved(ctx context.Context, s valueStore) (bool, error) {
	head, _, err := s.SyncValue(ctx, keyHead)
	if err != nil {
		return false, err
	}
	_, locked := s.(*vault.Tx)
	if locked && e.pinHead.known && e.pinHead.head == head {
		return e.pinHead.moved, nil
	}
	moved, head, err := headMoved(ctx, s, e.pinned.Group)
	if err == nil && locked { // only a read under the writer lock sees the head and the chain together
		e.pinHead = headMark{known: true, head: head, moved: moved}
	}
	return moved, err
}

type headMark struct {
	known bool
	head  string
	moved bool
}

// pinnedBox lets a request through only while the config is still the one the mailbox was opened for; an
// upload checks it under the writer lock.
type pinnedBox struct {
	mailbox.Mailbox
	e *Engine
}

func (p pinnedBox) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	if err := p.e.checkPinned(ctx, p.e.store); err != nil {
		return nil, "", err
	}
	return p.Mailbox.List(ctx, group, cursor)
}

func (p pinnedBox) Get(ctx context.Context, group, name string) ([]byte, error) {
	if err := p.e.checkPinned(ctx, p.e.store); err != nil {
		return nil, err
	}
	return p.Mailbox.Get(ctx, group, name)
}

// ListedFresh is the mailbox's own answer; one that cannot go on from a cut-short listing always starts fresh.
func (p pinnedBox) ListedFresh() bool {
	if fresh, ok := p.Mailbox.(mailbox.FreshLister); ok {
		return fresh.ListedFresh()
	}
	return true
}

func (p pinnedBox) ListFresh(ctx context.Context, group string) ([]string, error) {
	if err := p.e.checkPinned(ctx, p.e.store); err != nil {
		return nil, err
	}
	if fresh, ok := p.Mailbox.(mailbox.FreshLister); ok {
		return fresh.ListFresh(ctx, group)
	}
	names, _, err := p.Mailbox.List(ctx, group, "")
	return names, err
}

func (p pinnedBox) Put(ctx context.Context, group string, blob []byte) (string, error) {
	check := func(ctx context.Context) error {
		return p.e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error { return p.e.checkPinned(ctx, tx) })
	}
	if checked, ok := p.Mailbox.(mailbox.CheckedPutter); ok { // asked again right before the write request
		return checked.PutChecked(ctx, group, blob, check)
	}
	if err := check(ctx); err != nil {
		return "", err
	}
	return p.Mailbox.Put(ctx, group, blob)
}

// Config is the device-local sync setup: the group and where this device reaches its mailbox.
type Config struct {
	Group    string    `json:"group"`
	Location string    `json:"location"`
	LastPull time.Time `json:"last_pull,omitzero"`
	// Joining is set from a join request until the device is confirmed.
	Joining *Joining `json:"joining,omitempty"`
	// Recovering is set while `sync join --recovery` runs: the group counts as configured only once its
	// history is read and the takeover is published, and running the recovery again resumes it.
	Recovering bool `json:"recovering,omitempty"`
}

type Joining struct {
	Request     string    `json:"request"`
	RequestedAt time.Time `json:"requested_at"`
	Accepted    string    `json:"accepted,omitempty"`
	// Token is the invite's access token, which a network mailbox asks for until the device is enrolled.
	Token []byte `json:"token,omitempty"`
	// InviteExpires is when the invite stops working, as its code says.
	InviteExpires time.Time `json:"invite_expires,omitzero"`
}

// expires is when the join's invite stops working: as its code said, or, for a code that did not say, the
// longest an invite lives from the request.
func (j Joining) expires() time.Time {
	if !j.InviteExpires.IsZero() {
		return j.InviteExpires
	}
	return j.RequestedAt.Add(InviteLifetime)
}

// ConfigKey is the sync-state row that holds the group this vault is in.
const ConfigKey = "config"

const (
	keyConfig       = ConfigKey
	keyChanges      = "changes"
	keyHead         = "head"
	keyInvites      = "invites"
	keyProofs       = "proofs"
	keyExposed      = "exposed"
	keyHeard        = "heard"
	keyObserved     = "observed"
	keyRepublish    = "republished"
	keyRefused      = "refused"
	keyClaim        = "claim"
	keyMove         = "move"
	keyMoveLock     = "move-lock"
	keyLeftBehind   = "left-behind"
	keyJoinPending  = "join-pending"
	keyPastRemovals = "past-removals"
	// keyFetched and keyFetchedIndex keep the blobs a rate-limited watch step fetched, by name, and their list.
	keyFetched      = "fetched/"
	keyFetchedIndex = "fetched-index/"
)

// LoadConfig reads the device's sync setup; found is false when sync is not set up.
func LoadConfig(ctx context.Context, store *vault.Store) (Config, bool, error) {
	c, found, err := loadRawConfig(ctx, store)
	return c, found && !c.Recovering, err
}

func loadRawConfig(ctx context.Context, store *vault.Store) (Config, bool, error) {
	return getRawConfig(ctx, store)
}

func getRawConfig(ctx context.Context, s valueStore) (Config, bool, error) {
	var c Config
	found, err := getJSON(ctx, s, keyConfig, &c)
	return c, found, err
}

type valueStore interface {
	SyncValue(ctx context.Context, key string) (string, bool, error)
	SetSyncValue(ctx context.Context, key, value string) error
}

func getJSON(ctx context.Context, s valueStore, key string, into any) (bool, error) {
	raw, found, err := s.SyncValue(ctx, key)
	if err != nil || !found {
		return false, err
	}
	if err := json.Unmarshal([]byte(raw), into); err != nil {
		return false, fmt.Errorf("%w: sync state %s is malformed", vault.ErrCorrupt, key)
	}
	return true, nil
}

func putJSON(ctx context.Context, s valueStore, key string, v any) error {
	return s.SetSyncValue(ctx, key, string(encode(v)))
}

func (e *Engine) config(ctx context.Context) (Config, error) {
	if e.pinned != nil {
		if err := e.checkPinned(ctx, e.store); err != nil {
			return Config{}, err
		}
	}
	c, found, err := loadRawConfig(ctx, e.store)
	if c.Recovering && !e.recovering {
		found = false
	}
	if err == nil && !found {
		err = ErrNotConfigured
	}
	return c, err
}

// chain is the membership this device keeps: every valid change it has seen and the head it follows.
type chain struct {
	changes []membership.Change
	head    string
}

func loadChain(ctx context.Context, s valueStore) (chain, error) {
	var raw [][]byte
	if _, err := getJSON(ctx, s, keyChanges, &raw); err != nil {
		return chain{}, err
	}
	var c chain
	for _, data := range raw {
		change, err := membership.Parse(data)
		if err != nil {
			return chain{}, fmt.Errorf("%w: a stored membership change is malformed", vault.ErrCorrupt)
		}
		c.changes = append(c.changes, change)
	}
	head, _, err := s.SyncValue(ctx, keyHead)
	c.head = head
	return c, err
}

func saveChain(ctx context.Context, s valueStore, changes []membership.Change, head string) error {
	raw := make([][]byte, 0, len(changes))
	for _, c := range changes {
		raw = append(raw, c.Marshal())
	}
	if err := putJSON(ctx, s, keyChanges, raw); err != nil {
		return err
	}
	return s.SetSyncValue(ctx, keyHead, head)
}

// resolution resolves the stored chain.
func (e *Engine) resolution(ctx context.Context, cfg Config) (membership.Resolution, error) {
	c, err := loadChain(ctx, e.store)
	if err != nil {
		return membership.Resolution{}, err
	}
	return membership.Resolve(cfg.Group, c.changes, c.head)
}

// identity is this device's id and keys.
type identity struct {
	device vault.Device
	keys   vault.DeviceKeys
}

func (e *Engine) identity(ctx context.Context) (identity, error) {
	dev, err := e.store.Device(ctx)
	if err != nil {
		return identity{}, err
	}
	keys, err := e.store.DeviceKeys(ctx)
	return identity{device: dev, keys: keys}, err
}

func (id identity) member() membership.Device {
	return membership.Device{ID: id.device.ID, PublicKeys: membership.PublicKeys{Exchange: id.device.X25519Public, Signing: id.device.Ed25519Public}}
}

// groupKeys opens every epoch key this device can reach on the line.
func (e *Engine) groupKeys(res membership.Resolution, id identity) map[int64]syncrypto.GroupKey {
	keys, _ := res.GroupKeys(id.device.ID, id.keys.X25519)
	return keys
}

// readChanges reads every membership change in the mailbox.
func (e *Engine) readChanges(ctx context.Context, group string) ([]membership.Change, []string, error) {
	var out []membership.Change
	stored := e.storedResolution(ctx, group)
	names, err := e.readListed(ctx, group, func(name string, data []byte) error {
		if err := e.markIfSettled(ctx, stored, name, data); err != nil {
			return err
		}
		if blobKind(data) != blobChange {
			return nil
		}
		var b changeBlob
		if decodeStrict(data, &b) != nil {
			return nil
		}
		if c, err := membership.Parse(b.Change); err == nil {
			out = append(out, c)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, names, nil
}

// ErrIncomplete is a read of the mailbox that left out blobs it listed: nothing is judged on a partial view.
var ErrIncomplete = errors.New("the mailbox listed blobs it did not hand over; run `addition sync` again")

// fetch gets a listed blob. One that fails to arrive counts in incomplete, never silently away; one whose
// content does not match its name is bad in itself and skipped.
func (e *Engine) fetch(ctx context.Context, group, name string, incomplete *int) ([]byte, bool, error) {
	data, err := e.box.Get(ctx, group, name)
	switch {
	case err == nil:
		return data, true, nil
	case ctx.Err() != nil:
		return nil, false, ctx.Err()
	case errors.Is(err, mailbox.ErrCorrupt):
		return nil, false, nil
	case errors.Is(err, ErrConfigChanged):
		return nil, false, err
	case e.pin != nil && (isRateLimit(err) || errors.Is(err, mailbox.ErrDenied)):
		return nil, false, err // a watch step waits as asked, or tries its own credentials
	}
	*incomplete++
	return nil, false, nil
}

// refreshChain merges the mailbox's changes into the stored chain, follows the resolved line and enforces
// it, in one writer transaction. It returns the resolution and the head it moved from.
func (e *Engine) refreshChain(ctx context.Context, cfg Config, incoming []membership.Change, ops []incomingOp) (membership.Resolution, string, error) {
	var res membership.Resolution
	var before string
	err := e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var err error
		res, before, err = e.storeHead(ctx, tx, cfg.Group, incoming, ops)
		return err
	})
	return res, before, err
}

// storeHead is the one way a head is stored: under the writer lock, it merges incoming with the chain as
// stored now, follows the resolved line, and enforces that line before the transaction commits.
func (e *Engine) storeHead(ctx context.Context, tx *vault.Tx, group string, incoming []membership.Change, ops []incomingOp) (membership.Resolution, string, error) {
	c, err := loadChain(ctx, tx)
	if err != nil {
		return membership.Resolution{}, "", err
	}
	res, err := membership.Resolve(group, append(slices.Clone(c.changes), incoming...), c.head)
	if errors.Is(err, membership.ErrNoGroup) {
		return res, c.head, ErrNoChain
	}
	if err != nil {
		return res, c.head, err
	}
	if valid := res.Valid(); res.Head().Head != c.head || !sameChanges(valid, c.changes) { // unchanged: nothing written
		if err := saveChain(ctx, tx, valid, res.Head().Head); err != nil {
			return res, c.head, err
		}
	}
	if e.afterHead != nil {
		if err := e.afterHead(); err != nil {
			return res, c.head, err
		}
	}
	_, err = e.enforceTx(ctx, tx, res, ops)
	return res, c.head, err
}

// publishChanges uploads every change on the line the mailbox lacks; anyone may, the bytes are signed.
func (e *Engine) publishChanges(ctx context.Context, cfg Config, res membership.Resolution, present []string) error {
	for _, c := range res.Line {
		blob := encode(changeBlob{T: blobChange, Change: c.Marshal()})
		if slices.Contains(present, mailbox.Name(blob)) {
			continue
		}
		if _, err := e.box.Put(ctx, cfg.Group, blob); err != nil {
			return err
		}
	}
	return nil
}

// addChange stores c, made on the head this device follows, under the writer lock: one change per parent.
func (e *Engine) addChange(ctx context.Context, cfg Config, build func(res membership.Resolution) (membership.Change, error)) (membership.Change, error) {
	var made membership.Change
	err := e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if pending, err := movePending(ctx, tx); err != nil || pending {
			if err == nil {
				err = ErrMoveInProgress
			}
			return err
		}
		c, err := loadChain(ctx, tx)
		if err != nil {
			return err
		}
		res, err := membership.Resolve(cfg.Group, c.changes, c.head)
		if err != nil {
			return err
		}
		if made, err = build(res); err != nil {
			return err
		}
		next, err := membership.Resolve(cfg.Group, append(c.changes, made), c.head)
		if err != nil {
			return err
		}
		if next.Head().Head != made.Hash() {
			return fmt.Errorf("%w: the new membership change does not follow the head", vault.ErrCorrupt)
		}
		if err := saveChain(ctx, tx, next.Valid(), made.Hash()); err != nil {
			return err
		}
		_, err = e.enforceTx(ctx, tx, next, nil)
		return err
	})
	return made, err
}

// isRateLimit is a mailbox's 429; a store that kept answering 503 is not one, and stays an incomplete read.
func isRateLimit(err error) bool {
	var busy *mailbox.BusyError
	return errors.As(err, &busy)
}

// fetchKept is fetch for a watch step that a rate limit may cut short: a blob it fetched before is read from
// this device's keeping, and one it fetches now is kept, so the next step resumes where this one stopped,
// whatever order the mailbox lists in. A foreground read fetches as always.
func (e *Engine) fetchKept(ctx context.Context, group, name string, incomplete *int, listing map[string]bool) ([]byte, bool, error) {
	if e.pin == nil {
		return e.fetch(ctx, group, name, incomplete)
	}
	if kept, found, err := e.store.SyncValue(ctx, keyFetched+name); err != nil || found {
		return []byte(kept), found, err
	}
	data, ok, err := e.fetch(ctx, group, name, incomplete)
	if err != nil || !ok {
		return data, ok, err
	}
	return data, true, e.keep(ctx, group, name, data, listing)
}

// keptBlob is one entry of a group's kept-blob index, oldest first.
type keptBlob struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
}

// keep stores a fetched blob and its index entry in one transaction. Past the caps it drops the oldest kept
// blobs the current listing does not name (they are fetched again when needed), so a backlog larger than the
// caps still arrives; only past the hard byte cap does it drop what the listing names too.
func (e *Engine) keep(ctx context.Context, group, name string, data []byte, listing map[string]bool) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var index []keptBlob
		if _, err := getJSON(ctx, tx, keyFetchedIndex+group, &index); err != nil {
			return err
		}
		if err := tx.SetSyncValue(ctx, keyFetched+name, string(data)); err != nil {
			return err
		}
		index = append(index, keptBlob{Name: name, Size: int64(len(data))})
		var total int64
		for _, k := range index {
			total += k.Size
		}
		drop := func(i int) error {
			if err := tx.DeleteSyncValue(ctx, keyFetched+index[i].Name); err != nil {
				return err
			}
			total -= index[i].Size
			index = slices.Delete(index, i, i+1)
			return nil
		}
		for i := 0; i < len(index) && (len(index) > maxKeptBlobs || total > maxKeptBytes); {
			if listing[index[i].Name] {
				i++
				continue
			}
			if err := drop(i); err != nil {
				return err
			}
		}
		for total > maxKeptHardBytes && len(index) > 1 {
			if err := drop(0); err != nil {
				return err
			}
		}
		return putJSON(ctx, tx, keyFetchedIndex+group, index)
	})
}

// sweepKept drops kept blobs no index names, such as one a crash left between its two writes.
func (e *Engine) sweepKept(ctx context.Context) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		indexes, err := tx.SyncKeys(ctx, keyFetchedIndex)
		if err != nil {
			return err
		}
		indexed := map[string]bool{}
		for _, key := range indexes {
			var index []keptBlob
			if _, err := getJSON(ctx, tx, key, &index); err != nil {
				return err
			}
			for _, k := range index {
				indexed[keyFetched+k.Name] = true
			}
		}
		kept, err := tx.SyncKeys(ctx, keyFetched)
		if err != nil {
			return err
		}
		for _, key := range kept {
			if !indexed[key] {
				if err := tx.DeleteSyncValue(ctx, key); err != nil {
					return err
				}
			}
		}
		return nil
	})
}

// storedResolution is the chain this device keeps for group, if it resolves.
func (e *Engine) storedResolution(ctx context.Context, group string) *membership.Resolution {
	c, err := loadChain(ctx, e.store)
	if err != nil {
		return nil
	}
	res, err := membership.Resolve(group, c.changes, c.head)
	if err != nil {
		return nil
	}
	return &res
}

// markIfSettled marks a join request or acceptance seen once its device is past it on the stored head
// (confirmed or removed), so every later read stops fetching it; pairing still finds a live one.
func (e *Engine) markIfSettled(ctx context.Context, res *membership.Resolution, name string, data []byte) error {
	if res == nil {
		return nil
	}
	head := res.Head()
	settled := false
	switch blobKind(data) {
	case blobJoin:
		var b joinBlob
		if decodeStrict(data, &b) == nil {
			_, removed := head.Removal(b.Request.Device)
			settled = head.Confirmed(b.Request.Device) || removed // approve reads it again while the device is pending
		}
	case blobAccept:
		var b acceptBlob
		if decodeStrict(data, &b) == nil {
			_, removed := head.Removal(b.Accept.Device)
			settled = head.Confirmed(b.Accept.Device) || removed
		}
	}
	if !settled {
		return nil
	}
	return e.store.MarkBlobSeen(ctx, name)
}

// forgetFetched drops what a watch step kept for group once a whole read went through.
func (e *Engine) forgetFetched(ctx context.Context, group string) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var index []keptBlob
		found, err := getJSON(ctx, tx, keyFetchedIndex+group, &index)
		if err != nil || !found {
			return err
		}
		for _, k := range index {
			if err := tx.DeleteSyncValue(ctx, keyFetched+k.Name); err != nil {
				return err
			}
		}
		return tx.DeleteSyncValue(ctx, keyFetchedIndex+group)
	})
}

// The most a watch keeps of what rate-limited reads fetched; past it the oldest are dropped, to be fetched again.
var (
	maxKeptBlobs           = 4096
	maxKeptBytes     int64 = 64 << 20
	maxKeptHardBytes int64 = 256 << 20
)

func sameChanges(a, b []membership.Change) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Hash() != b[i].Hash() {
			return false
		}
	}
	return true
}
