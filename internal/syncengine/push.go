package syncengine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// Push reads the chain, seals this device's new ops under the newest epoch it knows (once: the sealed
// bytes are kept and every retry sends them unchanged) and uploads whatever the mailbox has not
// acknowledged. It returns how many ops it uploaded.
func (e *Engine) Push(ctx context.Context) (int, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return 0, err
	}
	changes, names, err := e.readChanges(ctx, cfg.Group)
	if err != nil {
		return 0, err
	}
	res, _, err := e.refreshChain(ctx, cfg, changes, nil) // stores the head and enforces it together
	if err != nil {
		return 0, err
	}
	if err := e.publishChanges(ctx, cfg, res, names); err != nil {
		return 0, err
	}
	id, err := e.identity(ctx)
	if err != nil {
		return 0, err
	}
	if !res.Head().Confirmed(id.device.ID) || res.Head().Moved != nil {
		return 0, nil // a group that moved takes no more writes: they wait for the rejoin
	}
	moved, err := e.sealNewOps(ctx, cfg, id)
	if err != nil || moved {
		return 0, err // a move found under the lock: nothing more goes to the old mailbox, sealed before or not
	}
	if err := e.noteExposure(ctx, res); err != nil { // before the upload, whatever becomes of it
		return 0, err
	}
	return e.upload(ctx, cfg, id.device.ID)
}

// sealNewOps seals this device's new ops; moved reports that the head, read under the writer lock, is a move.
func (e *Engine) sealNewOps(ctx context.Context, cfg Config, id identity) (moved bool, err error) {
	me := id.device.ID
	if e.beforeSeal != nil {
		e.beforeSeal()
	}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		c, err := loadChain(ctx, tx)
		if err != nil {
			return err
		}
		res, err := membership.Resolve(cfg.Group, c.changes, c.head) // the head as it stands under the lock
		if err != nil {
			return err
		}
		head := res.Head()
		moved = head.Moved != nil
		if !head.Confirmed(me) || moved {
			return nil // a group that moved takes no op sealed on its move: they wait for the rejoin
		}
		gk, ok := e.groupKeys(res, id)[head.Epoch]
		if !ok {
			return fmt.Errorf("%w: this device cannot open the current epoch's key", ErrNotMember)
		}
		last, err := tx.LastOutboxSeq(ctx, cfg.Group, me)
		if err != nil {
			return err
		}
		ops, err := tx.OpsBy(ctx, me, last)
		if err != nil {
			return err
		}
		gossip, err := gossipOf(ctx, tx, cfg.Group, me)
		if err != nil {
			return err
		}
		for _, op := range ops {
			if err := vault.CheckOutgoingOp(op, e.rotates); err != nil {
				return fmt.Errorf("an op of this device cannot leave it: %w", err)
			}
			prev := ""
			if op.Seq > 1 {
				h, found, err := tx.SyncHeaderAt(ctx, me, op.Seq-1)
				if err != nil {
					return err
				}
				if !found {
					return fmt.Errorf("%w: this device's op %d has no sealed predecessor", vault.ErrCorrupt, op.Seq)
				}
				prev = h.Hash
			}
			header := CoreHeader{V: 1, Group: cfg.Group, Device: me, Seq: op.Seq, Prev: prev, Epoch: head.Epoch, MSeq: head.Seq, MHash: head.Head}
			body, err := json.Marshal(op.Body)
			if err != nil {
				return err
			}
			blob, err := sealOp(e.random, header, gossip, body, gk, id.keys.Ed25519)
			if err != nil {
				return err
			}
			data := encode(blob)
			if err := tx.PutOutbox(ctx, vault.OutboxEntry{Group: cfg.Group, Device: me, Seq: op.Seq, Name: nameOf(data), Blob: data}); err != nil {
				return err
			}
			if err := tx.PutSyncHeader(ctx, storedHeader(blob.Header)); err != nil {
				return err
			}
		}
		return nil
	})
	return moved, err
}

// gossipOf is the newest accepted header of every other device, each signed by its own device.
func gossipOf(ctx context.Context, tx *vault.Tx, group, me string) ([]SignedHeader, error) {
	latest, err := tx.LatestSyncHeaders(ctx)
	if err != nil {
		return nil, err
	}
	out := []SignedHeader{}
	for _, h := range latest {
		if h.Device == me {
			continue
		}
		signed, err := parseStoredHeader(h)
		if err != nil {
			return nil, err
		}
		if signed.Header.Group == group { // a group this vault left before a move is nobody's business here
			out = append(out, signed)
		}
	}
	return out, nil
}

func storedHeader(h SignedHeader) vault.SyncHeader {
	return vault.SyncHeader{Device: h.Header.Device, Seq: h.Header.Seq, Hash: h.Header.Hash(), Header: string(h.Header.marshal()), Sig: string(encode(h.Sig))}
}

func parseStoredHeader(h vault.SyncHeader) (SignedHeader, error) {
	var s SignedHeader
	if json.Unmarshal([]byte(h.Header), &s.Header) != nil || json.Unmarshal([]byte(h.Sig), &s.Sig) != nil {
		return SignedHeader{}, fmt.Errorf("%w: a stored op header is malformed", vault.ErrCorrupt)
	}
	return s, nil
}

// upload sends every sealed op the mailbox has not acknowledged, in order, byte for byte.
func (e *Engine) upload(ctx context.Context, cfg Config, me string) (int, error) {
	pending, err := e.store.Outbox(ctx, cfg.Group, me, true)
	if err != nil {
		return 0, err
	}
	sent := 0
	for _, entry := range pending {
		if err := e.putPatiently(ctx, cfg.Group, entry.Blob); err != nil {
			return sent, err
		}
		sent++ // acknowledged: it counts whatever becomes of recording it
		if err := e.store.MarkUploaded(ctx, cfg.Group, me, entry.Seq); err != nil {
			return sent, err
		}
		if err := e.store.MarkBlobSeen(ctx, entry.Name); err != nil { // its own op: never fetched back
			return sent, err
		}
	}
	return sent, nil
}

// busyBackoff is the first wait after a mailbox says it is limiting this device; each next one doubles.
var busyBackoff = 250 * time.Millisecond

// putPatiently uploads a blob, waiting out a mailbox's rate limit a few times within ctx.
func (e *Engine) putPatiently(ctx context.Context, group string, blob []byte) error {
	wait := busyBackoff
	for attempt := 0; ; attempt++ {
		_, err := e.box.Put(ctx, group, blob)
		if !errors.Is(err, mailbox.ErrBusy) || attempt == 3 {
			return err
		}
		if asked, _ := mailbox.RetryAfter(err); asked > wait {
			wait = asked
		}
		if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < wait && isRateLimit(err) && e.pin != nil {
			return &mailbox.BusyError{RetryAfter: wait} // the caller waits it out, past this deadline
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
		wait *= 2
	}
}

// Unpushed counts this device's ops not yet acknowledged by the mailbox.
func (e *Engine) Unpushed(ctx context.Context) (int, error) {
	cfg, found, err := loadRawConfig(ctx, e.store)
	if err != nil || !found {
		return 0, err
	}
	dev, err := e.store.Device(ctx)
	if err != nil {
		return 0, err
	}
	pending, err := e.store.Outbox(ctx, cfg.Group, dev.ID, true)
	if err != nil {
		return 0, err
	}
	last, err := e.store.LastOutboxSeq(ctx, cfg.Group, dev.ID)
	if err != nil {
		return 0, err
	}
	unsealed, err := e.store.OpsBy(ctx, dev.ID, last)
	return len(pending) + len(unsealed), err
}
