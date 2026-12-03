package syncengine

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/hex"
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

var (
	ErrMoveInProgress = errors.New("a mailbox move is unfinished on this device; finish it with `addition sync move --resume` or undo it with `addition sync move --abandon`")
	ErrNoMove         = errors.New("no mailbox move is waiting on this device")
	ErrMovePublished  = errors.New("the move is already published on the old mailbox; finish it with `addition sync move --resume`")
	// ErrMoveSuperseded is a move whose moved change the old group's line no longer holds (a takeover won).
	ErrMoveSuperseded = errors.New("the old group changed under the move (a takeover?); undo it with `addition sync move --abandon`")
	ErrMoved          = errors.New("this group moved to another mailbox; rejoin it: `addition sync invite` and `addition sync approve` on the primary, `addition sync join` here")
	// ErrMoveTakenOver is a move whose new group a takeover went on with before the seed was in: the old group
	// points there and the new one is live under another primary, so the plan is cleared and nothing deleted.
	ErrMoveTakenOver = errors.New("the new group was taken over before this device finished seeding it; it is live under its new primary: ask it for an invite and run `addition sync join`")
	// ErrMoveOverruled is a move whose moved change the old group carries, with a takeover of the old group
	// after it: the plan is cleared and nothing deleted.
	ErrMoveOverruled = errors.New("the move was published, then the old group was taken over; nothing was deleted: the new group stays where the old one points")
	// ErrMoveBusy is a second `sync move` on this device while one runs.
	ErrMoveBusy = errors.New("another `addition sync move` is running on this device; wait for it, then run this again")
)

// Moved is a finished move: the new group and where it lives.
type Moved struct {
	Group   string `json:"group"`
	Mailbox string `json:"mailbox"`
	Device  string `json:"device"`
	Pushed  int    `json:"pushed"`
}

// movePlan is a move this device prepared: the new group's create and the old group's moved change, both
// signed, and the identity this device takes in the new group. It is kept sealed until the move finishes.
type movePlan struct {
	OldGroup  string `json:"old_group"`
	Group     string `json:"group"`
	Location  string `json:"location"`
	Create    []byte `json:"create"`
	Moved     []byte `json:"moved"`
	Device    string `json:"device"`
	Exchange  []byte `json:"x25519"`
	Seed      []byte `json:"ed25519_seed"`
	Published bool   `json:"published"`
	// Switched is set once this vault follows the new group; the plan stays until its seed is uploaded.
	Switched bool `json:"switched,omitempty"`
}

func (p movePlan) identity() (vault.Device, vault.DeviceKeys, error) {
	x, err := ecdh.X25519().NewPrivateKey(p.Exchange)
	if err != nil || len(p.Seed) != ed25519.SeedSize {
		return vault.Device{}, vault.DeviceKeys{}, errors.New("the stored move plan is malformed")
	}
	sign := ed25519.NewKeyFromSeed(p.Seed)
	return vault.Device{ID: p.Device, X25519Public: x.PublicKey().Bytes(), Ed25519Public: sign.Public().(ed25519.PublicKey)},
		vault.DeviceKeys{X25519: x, Ed25519: sign}, nil
}

// credentials are what requests to the new mailbox carry before this device switches to it.
func (p movePlan) credentials(context.Context) (mailbox.Credentials, error) {
	return mailbox.Credentials{Device: p.Device, DeviceKey: ed25519.NewKeyFromSeed(p.Seed)}, nil
}

func movePending(ctx context.Context, s valueStore) (bool, error) {
	_, found, err := s.SyncValue(ctx, keyMove)
	return found, err
}

func loadMovePlan(ctx context.Context, s valueStore) (movePlan, bool, error) {
	var p movePlan
	found, err := getJSON(ctx, s, keyMove, &p)
	return p, found, err
}

type moveLock struct {
	Nonce string    `json:"nonce"`
	At    time.Time `json:"at"`
}

// lockMove takes this vault's one move lock under the writer lock, so a resume and an abandon of one move
// never run at once; it lapses after claimLifetime, should a run die holding it.
func (e *Engine) lockMove(ctx context.Context) (func(), error) {
	raw := make([]byte, 16)
	if _, err := io.ReadFull(e.random, raw); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(raw)
	err := e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var held moveLock
		if ok, err := getJSON(ctx, tx, keyMoveLock, &held); err != nil {
			return err
		} else if ok && e.now().Sub(held.At) < claimLifetime {
			return ErrMoveBusy
		}
		return putJSON(ctx, tx, keyMoveLock, moveLock{Nonce: nonce, At: e.now().UTC()})
	})
	if err != nil {
		return nil, err
	}
	return func() {
		_ = e.store.WithImmediateTx(context.WithoutCancel(ctx), func(tx *vault.Tx) error {
			var held moveLock
			if ok, err := getJSON(ctx, tx, keyMoveLock, &held); err != nil || !ok || held.Nonce != nonce {
				return err
			}
			return tx.DeleteSyncValue(ctx, keyMoveLock)
		})
	}, nil
}

// PendingMove is the destination of a move this device left unfinished.
func (e *Engine) PendingMove(ctx context.Context) (string, bool, error) {
	p, found, err := loadMovePlan(ctx, e.store)
	return p.Location, found, err
}

// movedTo is where the group cfg names moved, from the chain this device holds; nil if it did not.
func (e *Engine) movedTo(ctx context.Context, cfg Config) (*membership.Moved, error) {
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return nil, err
	}
	return res.Head().Moved, nil
}

// Move moves the group to the mailbox to at location: it pulls the old mailbox, makes a new group there with
// this device as primary and only member and rk as its recovery key (show runs first, before anything is
// written), seeds it with everything this vault holds, and ends the old group with a signed moved change.
// Until that change is out the old group stays the live one, and ResumeMove or AbandonMove finishes it.
func (e *Engine) Move(ctx context.Context, to mailbox.Mailbox, location string, rk syncrypto.RecoveryKey, show func(group string) error) (Moved, error) {
	if pending, err := movePending(ctx, e.store); err != nil || pending {
		if err == nil {
			err = ErrMoveInProgress
		}
		return Moved{}, err
	}
	if _, _, _, err := e.asPrimary(ctx); err != nil {
		return Moved{}, err
	}
	unlock, err := e.lockMove(ctx)
	if err != nil {
		return Moved{}, err
	}
	defer unlock()
	if _, err := e.Sync(ctx); err != nil {
		return Moved{}, err
	}
	cfg, res, old, err := e.asPrimary(ctx)
	if err != nil {
		return Moved{}, err
	}
	dev, keys, err := vault.NewDeviceIdentity()
	if err != nil {
		return Moved{}, err
	}
	member := membership.Device{ID: dev.ID, PublicKeys: membership.PublicKeys{Exchange: dev.X25519Public, Signing: dev.Ed25519Public}}
	create, _, err := membership.NewCreate(e.random, member, keys.Ed25519, rk, Label(location))
	if err != nil {
		return Moved{}, err
	}
	if err := show(create.Hash()); err != nil {
		return Moved{}, err
	}
	planned := res.Head().Head
	plan := movePlan{OldGroup: cfg.Group, Group: create.Hash(), Location: location, Create: create.Marshal(),
		Device: dev.ID, Exchange: keys.X25519.Bytes(), Seed: keys.Ed25519.Seed()}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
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
		if res.Head().Head != planned {
			return ErrHeadMoved
		}
		moved := res.Head().NewMove(membership.Moved{Group: plan.Group, Mailbox: Label(location)})
		moved.Sign(old.device.ID, old.keys.Ed25519)
		next, err := membership.Resolve(cfg.Group, append(c.changes, moved), c.head)
		if err != nil || next.Head().Head != moved.Hash() {
			return errors.New("the moved change does not follow the head")
		}
		plan.Moved = moved.Marshal()
		return putJSON(ctx, tx, keyMove, plan)
	})
	if err != nil {
		return Moved{}, err
	}
	return e.finishMove(ctx, to, plan)
}

// ResumeMove finishes a move an earlier run left unfinished.
func (e *Engine) ResumeMove(ctx context.Context, to mailbox.Mailbox) (Moved, error) {
	unlock, err := e.lockMove(ctx)
	if err != nil {
		return Moved{}, err
	}
	defer unlock()
	plan, found, err := loadMovePlan(ctx, e.store)
	if err != nil {
		return Moved{}, err
	}
	if !found {
		return Moved{}, ErrNoMove
	}
	if !plan.Published && !plan.Switched {
		if _, err := e.Pull(ctx); err != nil { // what the old group took meanwhile goes into the seed
			return Moved{}, err
		}
		if superseded, err := e.moveSuperseded(ctx, plan); err != nil || superseded {
			if err == nil {
				err = e.dropSupersededMove(ctx, to, plan)
			}
			return Moved{}, err
		}
	}
	moved, err := e.finishMove(ctx, to, plan)
	if errors.Is(err, ErrMoveSuperseded) {
		err = e.dropSupersededMove(ctx, to, plan)
	}
	return moved, err
}

// AbandonMove undoes a move whose moved change is not out: the new group is deleted from its mailbox and
// the old group stays as it was.
func (e *Engine) AbandonMove(ctx context.Context, to mailbox.Mailbox) error {
	unlock, err := e.lockMove(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	plan, found, err := loadMovePlan(ctx, e.store)
	if err != nil {
		return err
	}
	if !found {
		return ErrNoMove
	}
	if plan.Published || plan.Switched {
		return ErrMovePublished
	}
	if published, err := e.moveIsOut(ctx, plan); err != nil || published {
		if err == nil {
			err = ErrMovePublished
			if overruled, _ := e.moveSuperseded(ctx, plan); overruled {
				if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
					return err
				}
				err = ErrMoveOverruled
			}
		}
		return err
	}
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(plan.credentials)
	}
	var remains error
	if d, ok := to.(mailbox.Deleter); ok {
		err := d.DeleteGroup(ctx, plan.Group)
		switch {
		case errors.Is(err, mailbox.ErrOldVersionsRemain):
			remains = err // the group is gone; the bucket keeps old versions it would not let this device delete
		case err != nil && !errors.Is(err, mailbox.ErrNotFound):
			return err
		}
	}
	if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
		return err
	}
	return remains
}

// pastRemovals is every removal of the group this vault is leaving, with what its devices could read, taken
// while the group's chain and ops are still here.
func (e *Engine) pastRemovals(ctx context.Context) ([]PastRemoval, error) {
	st, err := e.Status(ctx)
	if err != nil {
		return nil, err
	}
	var out []PastRemoval
	for _, r := range st.Removals {
		readable, err := e.Readable(ctx, r)
		if err != nil {
			return nil, err
		}
		out = append(out, PastRemoval{Group: st.Group, Change: r.Change, Devices: r.Devices, Readable: readable})
	}
	return out, nil
}

// moveSuperseded reports whether the old group's line, as this device holds it, went on without the move:
// a takeover won over the head the moved change was signed on.
func (e *Engine) moveSuperseded(ctx context.Context, plan movePlan) (bool, error) {
	moved, err := membership.Parse(plan.Moved)
	if err != nil {
		return false, err
	}
	cfg, err := e.config(ctx)
	if err != nil {
		return false, err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return false, err
	}
	head := res.Head().Head
	_, published := res.At(moved.Hash())
	return published && head != moved.Hash() || !published && head != moved.Parent, nil
}

// movePublished reports whether the old group's line, as this device holds it, carries the moved change: then
// the new group is where the old one points, whatever came after, and is never deleted.
func (e *Engine) movePublished(ctx context.Context, plan movePlan) (bool, error) {
	moved, err := membership.Parse(plan.Moved)
	if err != nil {
		return false, err
	}
	cfg, err := e.config(ctx)
	if err != nil {
		return false, err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return false, err
	}
	_, onLine := res.At(moved.Hash())
	return onLine, nil
}

// dropSupersededMove clears a move the old group's line went on without: the new group, never announced,
// is deleted where it can be, and membership is no longer held back for it.
func (e *Engine) dropSupersededMove(ctx context.Context, to mailbox.Mailbox, plan movePlan) error {
	if published, err := e.movePublished(ctx, plan); err != nil || published {
		if err != nil {
			return err
		}
		if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
			return err
		}
		return ErrMoveOverruled // the old group points to the new one: it stays
	}
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(plan.credentials)
	}
	if d, ok := to.(mailbox.Deleter); ok {
		_ = d.DeleteGroup(ctx, plan.Group)
	}
	if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
		return err
	}
	return ErrMoveSuperseded
}

// moveIsOut reads the old mailbox for the moved change: published only once a fetch of it succeeded, unknown
// (an error, never a "no") when the mailbox could not be read.
func (e *Engine) moveIsOut(ctx context.Context, plan movePlan) (bool, error) {
	moved, err := membership.Parse(plan.Moved)
	if err != nil {
		return false, err
	}
	names, _, err := e.box.List(ctx, plan.OldGroup, "")
	if err != nil {
		return false, err
	}
	if len(names) == 0 { // a group always holds its create: an empty answer is no answer
		return false, ErrNoChain
	}
	if slices.Contains(names, mailbox.Name(ChangeBlob(moved))) {
		if _, err := e.box.Get(ctx, plan.OldGroup, mailbox.Name(ChangeBlob(moved))); err != nil {
			return false, err
		}
		return true, nil
	}
	_, res, _, err := e.current(ctx)
	if err != nil {
		return false, err
	}
	m := res.Head().Moved
	return m != nil && m.Group == plan.Group, nil
}

func (e *Engine) finishMove(ctx context.Context, to mailbox.Mailbox, plan movePlan) (Moved, error) {
	if a, ok := to.(mailbox.Authenticated); ok && !plan.Switched {
		a.UseCredentials(plan.credentials)
	}
	if !plan.Published && !plan.Switched {
		if err := e.publishMove(ctx, to, plan); err != nil {
			return Moved{}, err
		}
		plan.Published = true
		if err := putJSON(ctx, e.store, keyMove, plan); err != nil {
			return Moved{}, err
		}
	}
	if !plan.Switched {
		if err := e.switchToMoved(ctx, plan); err != nil {
			return Moved{}, err
		}
	}
	e.box = to
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(e.credentials)
	}
	pushed, err := e.Push(ctx)
	if err != nil {
		return Moved{}, err // the plan stays: --resume uploads the rest of the seed
	}
	if left, err := e.Unpushed(ctx); err != nil || left > 0 {
		if err != nil {
			return Moved{}, err
		}
		st, err := e.Status(ctx)
		if err != nil {
			return Moved{}, err
		}
		if st.Role == RoleRemoved { // a takeover of the new group went ahead of its seed: it is live under its new primary
			if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
				return Moved{}, err
			}
			return Moved{}, ErrMoveTakenOver
		}
		return Moved{}, fmt.Errorf("%w: %d of the seed's changes are not in the new mailbox yet", ErrIncomplete, left)
	}
	if err := e.store.DeleteSyncValue(ctx, keyMove); err != nil {
		return Moved{}, err
	}
	return Moved{Group: plan.Group, Mailbox: plan.Location, Device: plan.Device, Pushed: pushed}, nil
}

// publishMove puts the new group's create in its mailbox, then the moved change in the old one.
func (e *Engine) publishMove(ctx context.Context, to mailbox.Mailbox, plan movePlan) error {
	create, err := membership.Parse(plan.Create)
	if err != nil {
		return err
	}
	if _, err := to.Put(ctx, plan.Group, ChangeBlob(create)); err != nil {
		return err
	}
	moved, err := membership.Parse(plan.Moved)
	if err != nil {
		return err
	}
	if _, err := e.box.Put(ctx, plan.OldGroup, ChangeBlob(moved)); err != nil {
		return err
	}
	if e.afterMovedPublished != nil {
		if err := e.afterMovedPublished(); err != nil {
			return err
		}
	}
	_, res, _, err := e.current(ctx)
	if err != nil {
		return err
	}
	if m := res.Head().Moved; m == nil || m.Group != plan.Group {
		return ErrMoveSuperseded
	}
	return nil
}

// switchToMoved makes this vault a member of the new group, in one transaction: it takes the new identity,
// re-publishes every op it holds (its own and everyone's, tombstones included, deduplicated) as its own,
// and follows the new chain.
func (e *Engine) switchToMoved(ctx context.Context, plan movePlan) error {
	dev, keys, err := plan.identity()
	if err != nil {
		return err
	}
	create, err := membership.Parse(plan.Create)
	if err != nil {
		return err
	}
	past, err := e.pastRemovals(ctx)
	if err != nil {
		return err
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var kept []PastRemoval
		if _, err := getJSON(ctx, tx, keyPastRemovals, &kept); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, keyPastRemovals, append(kept, past...)); err != nil {
			return err
		}
		var cfg Config
		if _, err := getJSON(ctx, tx, keyConfig, &cfg); err != nil {
			return err
		}
		ops, err := tx.Ops(ctx)
		if err != nil {
			return err
		}
		if err := tx.AdoptDevice(ctx, dev, keys); err != nil {
			return err
		}
		own, err := ownIDs(ctx, tx)
		if err != nil {
			return err
		}
		done := map[string][]int64{}
		if _, err := getJSON(ctx, tx, keyRepublish, &done); err != nil {
			return err
		}
		seen := map[string]bool{}
		var bodies []vault.OpBody
		for _, op := range ops {
			if own[op.Author] && !slices.Contains(done[op.Author], op.Seq) {
				done[op.Author] = append(done[op.Author], op.Seq)
			}
			key, err := json.Marshal(op.Body)
			if err != nil {
				return err
			}
			if seen[string(key)] {
				continue
			}
			seen[string(key)] = true
			bodies = append(bodies, op.Body)
		}
		if len(bodies) > 0 {
			if _, err := tx.Republish(ctx, bodies); err != nil {
				return err
			}
		}
		if err := putJSON(ctx, tx, keyRepublish, done); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, keyConfig, Config{Group: plan.Group, Location: plan.Location, LastPull: cfg.LastPull}); err != nil {
			return err
		}
		if err := saveChain(ctx, tx, []membership.Change{create}, plan.Group); err != nil {
			return err
		}
		plan.Switched, plan.Published = true, true
		return putJSON(ctx, tx, keyMove, plan)
	})
}

// ReadyToRejoin reports whether this device may ask to join again: its group moved or removed it. What
// this device already knows settles it without the mailbox, which a join that rotated this device's keys
// halfway may no longer let it read.
func (e *Engine) ReadyToRejoin(ctx context.Context) (bool, error) {
	if st, err := e.Status(ctx); err != nil || st.Role == RoleRemoved || st.Role == RoleMoved {
		return err == nil, err
	}
	if _, err := e.Pull(ctx); err != nil { // the mailbox, not the cached chain, says whether this device was removed
		return false, err
	}
	st, err := e.Status(ctx)
	return st.Role == RoleRemoved || st.Role == RoleMoved, err
}

// leftBehind is an op another device wrote in a group this vault moved from that the new group does not
// carry: kept sealed on this device, no longer applied. Its writer re-publishes it when it rejoins.
type leftBehind struct {
	Group  string       `json:"group"`
	Device string       `json:"device"`
	Seq    int64        `json:"seq"`
	Body   vault.OpBody `json:"body"`
}

// reconcileLeftBehind forgets every left-behind op the log now carries: its writer rejoined and re-published it.
func reconcileLeftBehind(ctx context.Context, tx *vault.Tx) error {
	var left []leftBehind
	if found, err := getJSON(ctx, tx, keyLeftBehind, &left); err != nil || !found || len(left) == 0 {
		return err
	}
	ops, err := tx.Ops(ctx)
	if err != nil {
		return err
	}
	carried := map[string]bool{}
	for _, op := range ops {
		key, _ := json.Marshal(op.Body)
		carried[string(key)] = true
	}
	kept := slices.DeleteFunc(slices.Clone(left), func(l leftBehind) bool {
		key, _ := json.Marshal(l.Body)
		return carried[string(key)]
	})
	if len(kept) == len(left) {
		return nil
	}
	return putJSON(ctx, tx, keyLeftBehind, kept)
}

// retireLeftGroups, once this device is a confirmed member, takes out of the log every op other devices
// wrote in a group it moved from: the new group's own ops (the seed included) are what counts now. Those
// the new group does not carry are kept aside, and status counts them.
func (e *Engine) retireLeftGroups(ctx context.Context, res membership.Resolution) error {
	head := res.Head()
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		own, err := ownIDs(ctx, tx)
		if err != nil {
			return err
		}
		me, err := tx.DeviceID(ctx)
		if err != nil || !head.Confirmed(me) {
			return err
		}
		if err := reconcileLeftBehind(ctx, tx); err != nil {
			return err
		}
		latest, err := tx.LatestSyncHeaders(ctx)
		if err != nil {
			return err
		}
		retiring := map[string]string{}
		for _, l := range latest {
			if own[l.Device] {
				continue
			}
			if h, err := parseStoredHeader(l); err == nil && h.Header.Group != head.Group {
				retiring[l.Device] = h.Header.Group
			}
		}
		if len(retiring) == 0 {
			return nil
		}
		ops, err := tx.Ops(ctx)
		if err != nil {
			return err
		}
		carried := map[string]bool{}
		for _, op := range ops {
			if _, gone := retiring[op.Author]; !gone {
				key, _ := json.Marshal(op.Body)
				carried[string(key)] = true
			}
		}
		var left []leftBehind
		if _, err := getJSON(ctx, tx, keyLeftBehind, &left); err != nil {
			return err
		}
		for _, op := range ops {
			group, gone := retiring[op.Author]
			if !gone {
				continue
			}
			if key, _ := json.Marshal(op.Body); !carried[string(key)] {
				left = append(left, leftBehind{Group: group, Device: op.Author, Seq: op.Seq, Body: op.Body})
			}
		}
		for device := range retiring {
			if _, err := tx.DropOps(ctx, device, func(int64) bool { return true }); err != nil {
				return err
			}
			if err := tx.DropSyncHeaders(ctx, device, 1); err != nil {
				return err
			}
		}
		if err := putJSON(ctx, tx, keyLeftBehind, left); err != nil {
			return err
		}
		return tx.Rebuild(ctx)
	})
}
