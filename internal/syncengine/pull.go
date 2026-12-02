package syncengine

import (
	"context"
	"crypto/ed25519"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// Report is what one pull, push or sync did.
type Report struct {
	Pushed int `json:"pushed"`
	Pulled int `json:"pulled"`
	// Waiting are ops held back until a membership change, a key or an earlier op arrives.
	Waiting int `json:"waiting"`
	Refused int `json:"refused"`
}

// Sync pulls, then pushes, so this device's new ops are sealed under the newest epoch it can know.
func (e *Engine) Sync(ctx context.Context) (Report, error) {
	r, err := e.Pull(ctx)
	if err != nil {
		return r, err
	}
	r.Pushed, err = e.Push(ctx)
	return r, err
}

type incomingOp struct {
	name string
	blob OpBlob
}

// Pull reads the mailbox: membership first, then every op it can verify, in each device's chain order.
func (e *Engine) Pull(ctx context.Context) (Report, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return Report{}, err
	}
	id, err := e.identity(ctx)
	if err != nil {
		return Report{}, err
	}
	return e.pull(ctx, cfg, func(res membership.Resolution) map[int64]syncrypto.GroupKey { return e.groupKeys(res, id) })
}

func (e *Engine) pull(ctx context.Context, cfg Config, keysFor func(membership.Resolution) map[int64]syncrypto.GroupKey) (Report, error) {
	names, _, err := e.box.List(ctx, cfg.Group, "")
	if err != nil {
		return Report{}, err
	}
	var changes []membership.Change
	var ops []incomingOp
	for _, name := range names {
		if seen, err := e.store.BlobSeen(ctx, name); err != nil || seen {
			if err != nil {
				return Report{}, err
			}
			continue
		}
		data, err := e.box.Get(ctx, cfg.Group, name)
		if err != nil {
			continue
		}
		switch blobKind(data) {
		case blobChange:
			var b changeBlob
			if decodeStrict(data, &b) == nil {
				if c, err := membership.Parse(b.Change); err == nil {
					changes = append(changes, c)
				}
			}
		case blobOp:
			var b OpBlob
			if decodeStrict(data, &b) == nil && b.T == blobOp {
				ops = append(ops, incomingOp{name: name, blob: b})
			} else if err := e.store.MarkBlobSeen(ctx, name); err != nil {
				return Report{}, err
			}
		case blobJoin, blobAccept:
		default:
			if err := e.store.MarkBlobSeen(ctx, name); err != nil {
				return Report{}, err
			}
		}
	}
	res, _, err := e.refreshChain(ctx, cfg, changes)
	if err != nil {
		return Report{}, err
	}
	if err := e.markStoredChanges(ctx, res, names); err != nil {
		return Report{}, err
	}
	report, err := e.applyIncoming(ctx, cfg, res, keysFor(res), ops)
	if err != nil {
		return report, err
	}
	if err := e.enforce(ctx, res); err != nil {
		return report, err
	}
	if err := e.republishFormer(ctx, res); err != nil {
		return report, err
	}
	if err := e.noteExposure(ctx, res); err != nil {
		return report, err
	}
	return report, e.finishPull(ctx, res)
}

func (e *Engine) markStoredChanges(ctx context.Context, res membership.Resolution, names []string) error {
	for _, c := range res.Valid() {
		name := nameOf(encode(changeBlob{T: blobChange, Change: c.Marshal()}))
		if slices.Contains(names, name) {
			if err := e.store.MarkBlobSeen(ctx, name); err != nil {
				return err
			}
		}
	}
	return nil
}

func (e *Engine) finishPull(ctx context.Context, res membership.Resolution) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var cfg Config
		if _, err := getJSON(ctx, tx, keyConfig, &cfg); err != nil {
			return err
		}
		dev, err := e.store.Device(ctx)
		if err != nil {
			return err
		}
		if res.Head().Confirmed(dev.ID) {
			cfg.Joining = nil
		}
		cfg.LastPull = e.now().UTC()
		return putJSON(ctx, tx, keyConfig, cfg)
	})
}

// signingKeys maps every device the line ever listed to its signing key.
func signingKeys(res membership.Resolution) map[string]ed25519.PublicKey {
	keys := map[string]ed25519.PublicKey{}
	for _, c := range res.Line {
		for _, m := range c.Members {
			if _, ok := keys[m.ID]; !ok {
				keys[m.ID] = m.Signing
			}
		}
	}
	return keys
}

type verdict int

const (
	accept verdict = iota
	wait
	refuse
)

// applyIncoming verifies each op and applies those that fit, in every device's own chain order.
func (e *Engine) applyIncoming(ctx context.Context, cfg Config, res membership.Resolution, keys map[int64]syncrypto.GroupKey, incoming []incomingOp) (Report, error) {
	var report Report
	signers := signingKeys(res)
	byDevice := map[string][]incomingOp{}
	for _, in := range incoming {
		h := in.blob.Header.Header
		key, known := signers[h.Device]
		if !known {
			report.Waiting++
			continue
		}
		if !in.blob.verify(key) || h.Group != cfg.Group {
			report.Refused++
			if err := e.store.MarkBlobSeen(ctx, in.name); err != nil {
				return report, err
			}
			continue
		}
		if err := e.observe(ctx, append([]SignedHeader{in.blob.Header}, in.blob.Gossip...), signers); err != nil {
			return report, err
		}
		byDevice[h.Device] = append(byDevice[h.Device], in)
	}
	devices := make([]string, 0, len(byDevice))
	for d := range byDevice {
		devices = append(devices, d)
	}
	sort.Strings(devices)
	valid := map[string]bool{}
	for _, c := range res.Valid() {
		valid[c.Hash()] = true
	}
	for _, d := range devices {
		ops := byDevice[d]
		sort.Slice(ops, func(i, j int) bool { return ops[i].blob.Header.Header.Seq < ops[j].blob.Header.Header.Seq })
		pinned, err := e.pinnedChain(ctx, res, d, ops)
		if err != nil {
			return report, err
		}
		done := map[string]bool{}
		for progress := true; progress; {
			progress = false
			for _, in := range ops {
				if done[in.name] {
					continue
				}
				v, err := e.judge(ctx, cfg, res, keys, valid, pinned, in)
				if err != nil {
					return report, err
				}
				switch v {
				case accept:
					report.Pulled++
					done[in.name], progress = true, true
				case refuse:
					report.Refused++
					done[in.name] = true
					if err := e.store.MarkBlobSeen(ctx, in.name); err != nil {
						return report, err
					}
				}
			}
		}
		for _, in := range ops {
			if !done[in.name] {
				report.Waiting++
			}
		}
	}
	return report, nil
}

// judge decides one op and, when it fits, applies it with its header in one transaction.
func (e *Engine) judge(ctx context.Context, cfg Config, res membership.Resolution, keys map[int64]syncrypto.GroupKey,
	valid map[string]bool, pinned map[string]bool, in incomingOp) (verdict, error) {
	h := in.blob.Header.Header
	head := res.Head()
	_, found, err := e.store.SyncHeaderAt(ctx, h.Device, h.Seq)
	if err != nil {
		return wait, err
	}
	if found {
		return refuse, nil // the same op again, or another one at its seq: observe has kept the proof
	}
	if blocked, err := e.blocked(ctx, head, h.Device, h.Seq); err != nil || blocked {
		return refuse, err
	}
	if cut, removed := head.Removal(h.Device); removed {
		if h.Seq > cut.Seq {
			return refuse, nil
		}
		if pinned == nil {
			return wait, nil
		}
		if !pinned[h.Hash()] {
			return refuse, nil
		}
	}
	if h.Seq > 1 {
		prev, found, err := e.store.SyncHeaderAt(ctx, h.Device, h.Seq-1)
		if err != nil || !found {
			return wait, err
		}
		if prev.Hash != h.Prev {
			return refuse, nil
		}
	} else if h.Prev != "" {
		return refuse, nil
	}
	st, onLine := res.At(h.MHash)
	if !onLine {
		if valid[h.MHash] {
			return refuse, nil // sealed under a membership a takeover voided
		}
		return wait, nil
	}
	if st.Seq != h.MSeq || st.Epoch != h.Epoch || !st.Confirmed(h.Device) {
		return refuse, nil
	}
	gk, ok := keys[h.Epoch]
	if !ok {
		return wait, nil
	}
	plain, err := in.blob.openBody(gk)
	if err != nil {
		return refuse, nil
	}
	var body vault.OpBody
	if decodeStrict(plain, &body) != nil {
		return refuse, nil
	}
	op := vault.Op{Author: h.Device, Seq: h.Seq, Body: body}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if err := tx.MergeOps(ctx, []vault.Op{op}, e.rotates); err != nil {
			return err
		}
		if err := tx.PutSyncHeader(ctx, storedHeader(in.blob.Header)); err != nil {
			return err
		}
		if err := tx.MarkBlobSeen(ctx, in.name); err != nil {
			return err
		}
		return e.noteHeard(ctx, tx, h.Device, body.HLC)
	})
	if errors.Is(err, vault.ErrInvalidOp) {
		return refuse, e.noteRefused(ctx, h)
	}
	if err != nil {
		return wait, err
	}
	return accept, nil
}

// pinnedChain is, for a removed device with a cutoff, the hashes of its ops on the chain ending at the
// pinned hash; nil while that op has not arrived.
func (e *Engine) pinnedChain(ctx context.Context, res membership.Resolution, device string, incoming []incomingOp) (map[string]bool, error) {
	cut, removed := res.Head().Removal(device)
	if !removed || cut.Seq == 0 {
		return map[string]bool{}, nil
	}
	byHash := map[string]CoreHeader{}
	stored, err := e.store.SyncHeadersOf(ctx, device)
	if err != nil {
		return nil, err
	}
	for _, s := range stored {
		if h, err := parseStoredHeader(s); err == nil {
			byHash[s.Hash] = h.Header
		}
	}
	for _, in := range incoming {
		byHash[in.blob.Header.Header.Hash()] = in.blob.Header.Header
	}
	pinned := map[string]bool{}
	for hash := cut.Hash; hash != ""; {
		h, ok := byHash[hash]
		if !ok {
			if len(pinned) == 0 {
				return nil, nil
			}
			break
		}
		pinned[hash] = true
		hash = h.Prev
	}
	return pinned, nil
}

type heardState struct {
	Devices map[string]time.Time `json:"devices"`
	Newest  int64                `json:"newest"`
}

func (e *Engine) noteHeard(ctx context.Context, tx *vault.Tx, device string, at vault.HLC) error {
	var heard heardState
	if _, err := getJSON(ctx, tx, keyHeard, &heard); err != nil {
		return err
	}
	if heard.Devices == nil {
		heard.Devices = map[string]time.Time{}
	}
	heard.Devices[device] = e.now().UTC()
	heard.Newest = max(heard.Newest, at.Wall)
	return putJSON(ctx, tx, keyHeard, heard)
}

type refusedOp struct {
	Device string `json:"device"`
	Seq    int64  `json:"seq"`
}

func (e *Engine) noteRefused(ctx context.Context, h CoreHeader) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var refused []refusedOp
		if _, err := getJSON(ctx, tx, keyRefused, &refused); err != nil {
			return err
		}
		if !slices.Contains(refused, refusedOp{h.Device, h.Seq}) {
			refused = append(refused, refusedOp{h.Device, h.Seq})
		}
		return putJSON(ctx, tx, keyRefused, refused)
	})
}
