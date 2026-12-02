package syncengine

import (
	"context"
	"crypto/ed25519"
	"slices"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/vault"
)

// Proof is two different op headers one device signed at one seq: it is misbehaving.
type Proof struct {
	Device string       `json:"device"`
	Seq    int64        `json:"seq"`
	A      SignedHeader `json:"a"`
	B      SignedHeader `json:"b"`
}

// observe checks signed headers, gossiped or an op's own, against what this device accepted or saw before.
// A header whose signature fails is ignored, so a member cannot frame another with one it made up.
func (e *Engine) observe(ctx context.Context, headers []SignedHeader, signers map[string]ed25519.PublicKey) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		observed := map[string]SignedHeader{}
		if _, err := getJSON(ctx, tx, keyObserved, &observed); err != nil {
			return err
		}
		var proofs []Proof
		if _, err := getJSON(ctx, tx, keyProofs, &proofs); err != nil {
			return err
		}
		changed := false
		for _, s := range headers {
			h := s.Header
			key, known := signers[h.Device]
			if !known || !s.verify(key) {
				continue
			}
			accepted, found, err := tx.SyncHeaderAt(ctx, h.Device, h.Seq)
			if err != nil {
				return err
			}
			var other *SignedHeader
			if found && accepted.Hash != h.Hash() {
				prior, err := parseStoredHeader(accepted)
				if err != nil {
					return err
				}
				other = &prior
			} else if o, ok := observed[h.Device]; ok && o.Header.Seq == h.Seq && o.Header.Hash() != h.Hash() {
				other = &o
			}
			if other != nil && !slices.ContainsFunc(proofs, func(p Proof) bool { return p.Device == h.Device && p.Seq == h.Seq }) {
				proofs = append(proofs, Proof{Device: h.Device, Seq: h.Seq, A: *other, B: s})
				changed = true
			}
			if o, ok := observed[h.Device]; !ok || h.Seq > o.Header.Seq {
				observed[h.Device] = s
				changed = true
			}
		}
		if !changed {
			return nil
		}
		if err := putJSON(ctx, tx, keyObserved, observed); err != nil {
			return err
		}
		return putJSON(ctx, tx, keyProofs, proofs)
	})
}

func (e *Engine) proofs(ctx context.Context) ([]Proof, error) {
	var proofs []Proof
	_, err := getJSON(ctx, e.store, keyProofs, &proofs)
	return proofs, err
}

// blocked reports whether a proof stops device's op at seq: one at or before it, unless a recorded cutoff
// covers it, where the pinned chain decides instead.
func (e *Engine) blocked(ctx context.Context, head membership.State, device string, seq int64) (bool, error) {
	from, err := e.divergence(ctx, head, device)
	return from > 0 && seq >= from, err
}

// divergence is the first seq of device's ops a proof refuses, 0 for none.
func (e *Engine) divergence(ctx context.Context, head membership.State, device string) (int64, error) {
	proofs, err := e.proofs(ctx)
	if err != nil {
		return 0, err
	}
	cut, removed := head.Removal(device)
	var from int64
	for _, p := range proofs {
		if p.Device != device || removed && p.Seq <= cut.Seq {
			continue
		}
		if from == 0 || p.Seq < from {
			from = p.Seq
		}
	}
	return from, nil
}

// enforce drops every accepted op the chain or a proof now refuses (past a cutoff, off the pinned chain,
// past a divergence) and rebuilds the state without them. This device's own ops are never dropped.
func (e *Engine) enforce(ctx context.Context, res membership.Resolution) error {
	head := res.Head()
	own, err := e.ownIDs(ctx)
	if err != nil {
		return err
	}
	latest, err := e.store.LatestSyncHeaders(ctx)
	if err != nil {
		return err
	}
	drops := map[string]int64{}
	for _, l := range latest {
		d := l.Device
		if own[d] {
			continue
		}
		from, err := e.divergence(ctx, head, d)
		if err != nil {
			return err
		}
		if cut, removed := head.Removal(d); removed {
			keep, err := e.keptUpTo(ctx, d, cut)
			if err != nil {
				return err
			}
			if from == 0 || keep+1 < from {
				from = keep + 1
			}
		}
		if from > 0 && from <= l.Seq {
			drops[d] = from
		}
	}
	if len(drops) == 0 {
		return nil
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		for d, from := range drops {
			if _, err := tx.DropOps(ctx, d, func(seq int64) bool { return seq >= from }); err != nil {
				return err
			}
			if err := tx.DropSyncHeaders(ctx, d, from); err != nil {
				return err
			}
		}
		return tx.Rebuild(ctx)
	})
}

// keptUpTo is the last seq of device's accepted ops that lies on the chain its cutoff pins.
func (e *Engine) keptUpTo(ctx context.Context, device string, cut membership.Position) (int64, error) {
	if cut.Seq == 0 {
		return 0, nil
	}
	stored, err := e.store.SyncHeadersOf(ctx, device)
	if err != nil {
		return 0, err
	}
	byHash := map[string]vault.SyncHeader{}
	var last int64
	for _, s := range stored {
		byHash[s.Hash] = s
		last = max(last, s.Seq)
	}
	pinned := map[int64]string{}
	for hash := cut.Hash; ; {
		s, ok := byHash[hash]
		if !ok {
			break
		}
		pinned[s.Seq] = hash
		h, err := parseStoredHeader(s)
		if err != nil {
			return 0, err
		}
		hash = h.Header.Prev
	}
	if len(pinned) == 0 {
		if last < cut.Seq {
			return last, nil // the pinned op has not arrived; what came so far may still lead to it
		}
		return 0, nil
	}
	var kept int64
	for _, s := range stored {
		if pinned[s.Seq] != s.Hash {
			break
		}
		kept = s.Seq
	}
	return kept, nil
}

func (e *Engine) ownIDs(ctx context.Context) (map[string]bool, error) {
	dev, err := e.store.Device(ctx)
	if err != nil {
		return nil, err
	}
	former, err := e.store.FormerDeviceIDs(ctx)
	if err != nil {
		return nil, err
	}
	own := map[string]bool{dev.ID: true}
	for _, f := range former {
		own[f] = true
	}
	return own, nil
}

// republishFormer re-publishes, under this device's current id, the ops it wrote under a former id
// that the group refused past that id's cutoff, so a rejoined device's writes come back.
func (e *Engine) republishFormer(ctx context.Context, res membership.Resolution) error {
	dev, err := e.store.Device(ctx)
	if err != nil {
		return err
	}
	head := res.Head()
	if !head.Confirmed(dev.ID) {
		return nil
	}
	former, err := e.store.FormerDeviceIDs(ctx)
	if err != nil || len(former) == 0 {
		return err
	}
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		done := map[string]int64{}
		if _, err := getJSON(ctx, tx, keyRepublish, &done); err != nil {
			return err
		}
		changed := false
		for _, f := range former {
			cut, removed := head.Removal(f)
			if !removed {
				continue
			}
			ops, err := tx.OpsBy(ctx, f, max(cut.Seq, done[f]))
			if err != nil {
				return err
			}
			if len(ops) == 0 {
				continue
			}
			bodies := make([]vault.OpBody, 0, len(ops))
			for _, op := range ops {
				bodies = append(bodies, op.Body)
			}
			if _, err := tx.Republish(ctx, bodies); err != nil {
				return err
			}
			done[f] = ops[len(ops)-1].Seq
			changed = true
		}
		if !changed {
			return nil
		}
		return putJSON(ctx, tx, keyRepublish, done)
	})
}

// Exposure is a record a removed device may have read without the remover knowing: sealed under an epoch
// it held, by an op past what the removing primary had seen.
type Exposure struct {
	Record  string   `json:"record"`
	Kind    string   `json:"kind"`
	Removed []string `json:"removed"`
}

// noteExposure applies the exposure rule to every op this device holds.
func (e *Engine) noteExposure(ctx context.Context, res membership.Resolution) error {
	type removal struct {
		held    int64
		devices []string
		seen    map[string]int64
	}
	var removals []removal
	for i, c := range res.Line {
		if c.Kind != membership.Remove && c.Kind != membership.Takeover || i == 0 {
			continue
		}
		r := removal{held: c.Epoch - 1, seen: map[string]int64{}}
		for _, p := range c.Removed[len(res.Line[i-1].Removed):] {
			r.devices = append(r.devices, p.Device)
		}
		for _, p := range c.Seen {
			r.seen[p.Device] = p.Seq
		}
		removals = append(removals, r)
	}
	if len(removals) == 0 {
		return nil
	}
	latest, err := e.store.LatestSyncHeaders(ctx)
	if err != nil {
		return err
	}
	byRecord := map[string]*Exposure{}
	var order []string
	for _, l := range latest {
		headers, err := e.store.SyncHeadersOf(ctx, l.Device)
		if err != nil {
			return err
		}
		for _, s := range headers {
			h, err := parseStoredHeader(s)
			if err != nil {
				return err
			}
			for _, r := range removals {
				if h.Header.Epoch > r.held || h.Header.Seq <= r.seen[h.Header.Device] || slices.Contains(r.devices, h.Header.Device) {
					continue
				}
				op, found, err := e.store.OpAt(ctx, h.Header.Device, h.Header.Seq)
				if err != nil {
					return err
				}
				if !found {
					continue
				}
				x, ok := byRecord[op.Body.Record]
				if !ok {
					x = &Exposure{Record: op.Body.Record, Kind: string(op.Body.Kind)}
					byRecord[op.Body.Record] = x
					order = append(order, op.Body.Record)
				}
				for _, d := range r.devices {
					if !slices.Contains(x.Removed, d) {
						x.Removed = append(x.Removed, d)
					}
				}
			}
		}
	}
	out := make([]Exposure, 0, len(order))
	for _, rec := range order {
		out = append(out, *byRecord[rec])
	}
	return putJSON(ctx, e.store, keyExposed, out)
}
