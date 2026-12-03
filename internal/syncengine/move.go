package syncengine

import (
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"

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
	plan, found, err := loadMovePlan(ctx, e.store)
	if err != nil {
		return Moved{}, err
	}
	if !found {
		return Moved{}, ErrNoMove
	}
	if !plan.Published {
		if _, err := e.Pull(ctx); err != nil { // what the old group took meanwhile goes into the seed
			return Moved{}, err
		}
	}
	return e.finishMove(ctx, to, plan)
}

// AbandonMove undoes a move whose moved change is not out: the new group is deleted from its mailbox and
// the old group stays as it was.
func (e *Engine) AbandonMove(ctx context.Context, to mailbox.Mailbox) error {
	plan, found, err := loadMovePlan(ctx, e.store)
	if err != nil {
		return err
	}
	if !found {
		return ErrNoMove
	}
	if plan.Published {
		return ErrMovePublished
	}
	_, res, _, err := e.current(ctx)
	if err != nil {
		return err
	}
	if m := res.Head().Moved; m != nil && m.Group == plan.Group {
		return ErrMovePublished
	}
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(plan.credentials)
	}
	if d, ok := to.(mailbox.Deleter); ok {
		if err := d.DeleteGroup(ctx, plan.Group); err != nil && !errors.Is(err, mailbox.ErrNotFound) {
			return err
		}
	}
	return e.store.DeleteSyncValue(ctx, keyMove)
}

func (e *Engine) finishMove(ctx context.Context, to mailbox.Mailbox, plan movePlan) (Moved, error) {
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(plan.credentials)
	}
	if !plan.Published {
		if err := e.publishMove(ctx, to, plan); err != nil {
			return Moved{}, err
		}
		plan.Published = true
		if err := putJSON(ctx, e.store, keyMove, plan); err != nil {
			return Moved{}, err
		}
	}
	if err := e.switchToMoved(ctx, plan); err != nil {
		return Moved{}, err
	}
	e.box = to
	if a, ok := to.(mailbox.Authenticated); ok {
		a.UseCredentials(e.credentials)
	}
	pushed, err := e.Push(ctx)
	return Moved{Group: plan.Group, Mailbox: plan.Location, Device: plan.Device, Pushed: pushed}, err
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
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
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
		return tx.DeleteSyncValue(ctx, keyMove)
	})
}
