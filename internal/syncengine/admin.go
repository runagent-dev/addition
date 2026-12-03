package syncengine

import (
	"bytes"
	"context"
	"crypto/ed25519"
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

// Created is a new sync group: its id and this device.
type Created struct {
	Group  string
	Device string
	Pushed int
}

// Init creates a sync group with this device as its only member and primary and rk as its recovery key,
// publishes the create to the mailbox at location, and uploads this device's ops. show runs first, with the
// group id, and nothing is written if it fails: the recovery kit is shown before the group exists.
func (e *Engine) Init(ctx context.Context, location string, rk syncrypto.RecoveryKey, show func(group string) error) (Created, error) {
	claim, err := e.claimGroup(ctx, nil)
	if err != nil {
		return Created{}, err
	}
	defer e.dropClaim(ctx, claim)
	id, err := e.identity(ctx)
	if err != nil {
		return Created{}, err
	}
	create, _, err := membership.NewCreate(e.random, id.member(), id.keys.Ed25519, rk, Label(location))
	if err != nil {
		return Created{}, err
	}
	group := create.Hash()
	if err := show(group); err != nil {
		return Created{}, err
	}
	if _, err := e.box.Put(ctx, group, encode(changeBlob{T: blobChange, Change: create.Marshal()})); err != nil {
		return Created{}, err
	}
	if e.beforeInitStore != nil {
		e.beforeInitStore()
	}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if err := holdsClaim(ctx, tx, claim); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, keyConfig, Config{Group: group, Location: location}); err != nil {
			return err
		}
		return saveChain(ctx, tx, []membership.Change{create}, group)
	})
	if err != nil {
		return Created{}, err
	}
	pushed, err := e.Push(ctx)
	return Created{Group: group, Device: id.device.ID, Pushed: pushed}, err
}

// claimLifetime is how long an unfinished init or recovery holds this vault's claim to a group.
const claimLifetime = 15 * time.Minute

type groupClaim struct {
	Nonce string    `json:"nonce"`
	At    time.Time `json:"at"`
}

// claimGroup takes, under the writer lock, this vault's one claim to set up a group, before any recovery kit is
// shown or anything is published: a second init or recovery meanwhile fails with ErrConfigured. resume, when
// it accepts the stored configuration, lets an interrupted recovery continue without a claim ("" is returned).
func (e *Engine) claimGroup(ctx context.Context, resume func(Config) bool) (string, error) {
	var nonce string
	err := e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		cfg, found, err := getRawConfig(ctx, tx)
		if err != nil {
			return err
		}
		if found {
			if resume != nil && resume(cfg) {
				return nil
			}
			return ErrConfigured
		}
		var held groupClaim
		if ok, err := getJSON(ctx, tx, keyClaim, &held); err != nil {
			return err
		} else if ok && e.now().Sub(held.At) < claimLifetime {
			return ErrConfigured // another init or recovery is under way
		}
		raw := make([]byte, 16)
		if _, err := io.ReadFull(e.random, raw); err != nil {
			return err
		}
		nonce = hex.EncodeToString(raw)
		return putJSON(ctx, tx, keyClaim, groupClaim{Nonce: nonce, At: e.now().UTC()})
	})
	if err == nil && nonce != "" && e.afterClaim != nil {
		e.afterClaim()
	}
	return nonce, err
}

// holdsClaim checks, inside the transaction that stores the group, that this run still holds the claim.
func holdsClaim(ctx context.Context, tx *vault.Tx, nonce string) error {
	if nonce == "" {
		return nil
	}
	var held groupClaim
	if ok, err := getJSON(ctx, tx, keyClaim, &held); err != nil {
		return err
	} else if !ok || held.Nonce != nonce {
		return ErrConfigured
	}
	if _, found, err := getRawConfig(ctx, tx); err != nil || found {
		if err == nil {
			err = ErrConfigured
		}
		return err
	}
	return nil
}

// dropClaim releases this run's claim, if it still holds it.
func (e *Engine) dropClaim(ctx context.Context, nonce string) {
	if nonce == "" {
		return
	}
	_ = e.store.WithImmediateTx(context.WithoutCancel(ctx), func(tx *vault.Tx) error {
		var held groupClaim
		if ok, err := getJSON(ctx, tx, keyClaim, &held); err != nil || !ok || held.Nonce != nonce {
			return err
		}
		return tx.DeleteSyncValue(ctx, keyClaim)
	})
}

// ResolveDevice finds the one device of the group whose id starts with prefix.
func (e *Engine) ResolveDevice(ctx context.Context, prefix string) (string, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return "", err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return "", err
	}
	var ids []string
	for _, c := range res.Line {
		for _, m := range c.Members {
			ids = append(ids, m.ID)
		}
	}
	var match string
	for _, id := range ids {
		if prefix != "" && strings.HasPrefix(id, strings.ToLower(prefix)) && id != match {
			if match != "" {
				return "", ErrAmbiguous
			}
			match = id
		}
	}
	if match == "" {
		return "", ErrNoDevice
	}
	return match, nil
}

// Removed reports a removal: the device, the cutoff its ops end at, and the epoch that starts after it.
type Removed struct {
	Device string `json:"device"`
	Seq    int64  `json:"cutoff_seq"`
	Epoch  int64  `json:"epoch"`
}

// Remove cuts a device off: a remove change with its cutoff (its last op this primary accepted) and this
// primary's view of every device, and a new epoch sealed to the remaining members and the recovery key.
func (e *Engine) Remove(ctx context.Context, device string) (Removed, error) {
	cfg, res, id, err := e.asPrimary(ctx)
	if err != nil {
		return Removed{}, err
	}
	if device == id.device.ID {
		return Removed{}, ErrSelf
	}
	if cut, removed := res.Head().Removal(device); removed {
		// a removal already made, perhaps by a run that failed later: publish it and report it again
		if _, err := e.Sync(ctx); err != nil {
			return Removed{}, err
		}
		return Removed{Device: device, Seq: cut.Seq, Epoch: removalEpoch(res, device)}, nil
	}
	if _, ok := res.Head().Member(device); !ok {
		return Removed{}, ErrNoDevice
	}
	cutoff, err := e.lastAccepted(ctx, device)
	if err != nil {
		return Removed{}, err
	}
	seen, err := e.seen(ctx)
	if err != nil {
		return Removed{}, err
	}
	made, err := e.addChange(ctx, cfg, func(res membership.Resolution) (membership.Change, error) {
		head := res.Head()
		gk, ok := e.groupKeys(res, id)[head.Epoch]
		if !ok {
			return membership.Change{}, ErrNotMember
		}
		c, _, err := head.NewRemove(e.random, cutoff, seen, gk)
		if err != nil {
			return membership.Change{}, err
		}
		c.Sign(id.device.ID, id.keys.Ed25519)
		return c, nil
	})
	if err != nil {
		return Removed{}, err
	}
	if _, err := e.Sync(ctx); err != nil {
		return Removed{}, err
	}
	return Removed{Device: device, Seq: cutoff.Seq, Epoch: made.Epoch}, nil
}

// removalEpoch is the epoch the change that removed device started.
func removalEpoch(res membership.Resolution, device string) int64 {
	for i, c := range res.Line {
		if i > 0 && len(c.Removed) > len(res.Line[i-1].Removed) && slices.ContainsFunc(c.Removed[len(res.Line[i-1].Removed):], func(p membership.Position) bool { return p.Device == device }) {
			return c.Epoch
		}
	}
	return res.Head().Epoch
}

func (e *Engine) lastAccepted(ctx context.Context, device string) (membership.Position, error) {
	headers, err := e.store.SyncHeadersOf(ctx, device)
	if err != nil || len(headers) == 0 {
		return membership.Position{Device: device}, err
	}
	last := headers[len(headers)-1]
	return membership.Position{Device: device, Seq: last.Seq, Hash: last.Hash}, nil
}

func (e *Engine) seen(ctx context.Context) ([]membership.Position, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return nil, err
	}
	latest, err := e.store.LatestSyncHeaders(ctx)
	if err != nil {
		return nil, err
	}
	var out []membership.Position
	for _, h := range latest {
		if signed, err := parseStoredHeader(h); err != nil || signed.Header.Group != cfg.Group {
			continue
		}
		out = append(out, membership.Position{Device: h.Device, Seq: h.Seq, Hash: h.Hash})
	}
	return out, nil
}

// Handover makes another confirmed member the primary; from then on only it signs.
func (e *Engine) Handover(ctx context.Context, device string) error {
	cfg, res, id, err := e.asPrimary(ctx)
	if err != nil {
		return err
	}
	if !res.Head().Confirmed(device) || device == id.device.ID {
		return ErrNoDevice
	}
	_, err = e.addChange(ctx, cfg, func(res membership.Resolution) (membership.Change, error) {
		c := res.Head().NewHandover(device)
		c.Sign(id.device.ID, id.keys.Ed25519)
		return c, nil
	})
	if err != nil {
		return err
	}
	_, _, _, err = e.current(ctx)
	return err
}

func recoveryMatches(head membership.State, rk syncrypto.RecoveryKey) bool {
	return bytes.Equal(head.Recovery.Exchange, rk.Exchange().PublicKey().Bytes()) &&
		bytes.Equal(head.Recovery.Signing, rk.Signer().Public().(ed25519.PublicKey))
}

// Take makes this device the primary and only member with the recovery key: a takeover numbered past
// every takeover it knows, removing every other device at the last op this device accepted from it,
// and a new epoch sealed to this device and the recovery key alone.
func (e *Engine) Take(ctx context.Context, rk syncrypto.RecoveryKey) error {
	err := e.takeOnce(ctx, rk)
	if errors.Is(err, ErrHeadMoved) {
		err = e.takeOnce(ctx, rk) // plan again on the head that moved
	}
	return err
}

func (e *Engine) takeOnce(ctx context.Context, rk syncrypto.RecoveryKey) error {
	defer e.withRecovery(rk.Signer())()
	cfg, res, _, err := e.current(ctx)
	if err != nil {
		return err
	}
	if !recoveryMatches(res.Head(), rk) {
		return ErrWrongRecoveryKey
	}
	id, err := e.identity(ctx)
	if err != nil {
		return err
	}
	if head := res.Head(); head.Primary != id.device.ID || len(head.Members) > 1 || res.Halt != nil {
		if err := e.take(ctx, cfg, rk); err != nil {
			return err
		}
	} // else an interrupted take already made this device the only member: publish and sync
	_, err = e.Sync(ctx)
	return err
}

func (e *Engine) take(ctx context.Context, cfg Config, rk syncrypto.RecoveryKey) error {
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return err
	}
	id, err := e.identity(ctx)
	if err != nil {
		return err
	}
	fresh, err := e.needsNewID(ctx, res, id.device.ID)
	if err != nil {
		return err
	}
	if fresh {
		if _, _, err := e.store.RotateDevice(ctx); err != nil {
			return err
		}
		if id, err = e.identity(ctx); err != nil {
			return err
		}
	}
	var cutoffs []membership.Position
	for _, m := range res.Head().Members {
		if m.ID == id.device.ID {
			continue
		}
		p, err := e.lastAccepted(ctx, m.ID)
		if err != nil {
			return err
		}
		cutoffs = append(cutoffs, p)
	}
	seen, err := e.seen(ctx)
	if err != nil {
		return err
	}
	planned := res.Head().Head
	if e.beforeTakeover != nil {
		e.beforeTakeover()
	}
	_, err = e.addChange(ctx, cfg, func(res membership.Resolution) (membership.Change, error) {
		head := res.Head()
		if head.Head != planned {
			return membership.Change{}, ErrHeadMoved // the cutoffs and the previous key were chosen for another head
		}
		var number int64
		for _, c := range res.Valid() {
			number = max(number, c.Takeover)
		}
		recoveryKeys, _ := res.GroupKeys(membership.RecoveryID, rk.Exchange())
		gk, ok := recoveryKeys[head.Epoch]
		if !ok {
			return membership.Change{}, ErrWrongRecoveryKey
		}
		c, _, err := head.NewTakeover(e.random, id.member(), number+1, cutoffs, seen, gk)
		if err != nil {
			return membership.Change{}, err
		}
		c.Sign(membership.RecoveryID, rk.Signer())
		return c, nil
	})
	if err != nil {
		return err
	}
	_, _, _, err = e.current(ctx)
	return err
}

// Recover joins a blank vault to the group with the recovery key alone, when no device is left: it reads
// the chain and every op it can open with the recovery key, then takes the group over.
func (e *Engine) Recover(ctx context.Context, rk syncrypto.RecoveryKey, group, location string) error {
	claim, err := e.claimGroup(ctx, func(cfg Config) bool { return cfg.Recovering && cfg.Group == group })
	if err != nil {
		return err
	}
	defer e.dropClaim(ctx, claim)
	cfg, _, err := loadRawConfig(ctx, e.store)
	if err != nil {
		return err
	}
	e.recovering = true
	defer func() { e.recovering = false }()
	defer e.withRecovery(rk.Signer())()
	if claim != "" { // a fresh recovery; with no claim, an interrupted one resumes
		changes, _, err := e.readChanges(ctx, group)
		if errors.Is(err, mailbox.ErrDenied) {
			return ErrWrongRecoveryKey // a network mailbox lets only this group's recovery key in
		}
		if err != nil {
			return err
		}
		res, err := membership.Resolve(group, changes, "")
		if err != nil {
			return ErrNoChain
		}
		if !recoveryMatches(res.Head(), rk) {
			return ErrWrongRecoveryKey
		}
		cfg = Config{Group: group, Location: location, Recovering: true}
		err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
			if err := holdsClaim(ctx, tx, claim); err != nil {
				return err
			}
			if err := putJSON(ctx, tx, keyConfig, cfg); err != nil {
				return err
			}
			return saveChain(ctx, tx, res.Valid(), res.Head().Head)
		})
		if err != nil {
			return err
		}
	}
	_, err = e.pull(ctx, cfg, func(res membership.Resolution) map[int64]syncrypto.GroupKey {
		keys, _ := res.GroupKeys(membership.RecoveryID, rk.Exchange())
		return keys
	})
	if err != nil {
		return err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return err
	}
	id, err := e.identity(ctx)
	if err != nil {
		return err
	}
	if res.Head().Primary != id.device.ID { // a resumed recovery already holds its takeover
		if !recoveryMatches(res.Head(), rk) {
			return ErrWrongRecoveryKey
		}
		if err := e.take(ctx, cfg, rk); err != nil {
			return err
		}
	}
	if _, err := e.Sync(ctx); err != nil {
		return err
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var c Config
		if _, err := getJSON(ctx, tx, keyConfig, &c); err != nil {
			return err
		}
		c.Recovering = false
		return putJSON(ctx, tx, keyConfig, c)
	})
}
