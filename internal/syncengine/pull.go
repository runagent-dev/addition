package syncengine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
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
	if e.pin != nil {
		if err := e.sweepKept(ctx); err != nil {
			return Report{}, err
		}
	}
	names, changes, ops, err := e.scan(ctx, cfg)
	if err != nil {
		return Report{}, err
	}
	res, _, err := e.refreshChain(ctx, cfg, changes, ops)
	if err != nil {
		return Report{}, err
	}
	if err := e.markStoredChanges(ctx, res, names); err != nil {
		return Report{}, err
	}
	var report Report
	for round := 0; round < maxEnforceRounds; round++ {
		if round > 0 {
			if _, _, ops, err = e.scan(ctx, cfg); err != nil {
				return report, err
			}
		}
		dropped, err := e.enforce(ctx, ops)
		if err != nil {
			return report, err
		}
		if dropped {
			continue // what was dropped is unseen again: judge every blob anew
		}
		r, err := e.applyIncoming(ctx, cfg, res, keysFor(res), ops)
		report.Pulled += r.Pulled
		report.Waiting, report.Refused = r.Waiting, r.Refused
		if err != nil {
			return report, err
		}
		if dropped, err = e.enforce(ctx, ops); err != nil || !dropped {
			if err != nil {
				return report, err
			}
			break
		}
	}
	if err := e.republishFormer(ctx, res); err != nil {
		return report, err
	}
	if err := e.retireLeftGroups(ctx, res); err != nil {
		return report, err
	}
	if err := e.noteExposure(ctx, res, seenCandidates(res, keysFor(res), ops)...); err != nil {
		return report, err
	}
	if err := e.finishPull(ctx, res); err != nil {
		return report, err
	}
	return report, e.forgetFetched(ctx, cfg.Group)
}

// seenCandidates are the incoming ops whose signature holds and whose body this device can open, whatever
// became of them.
func seenCandidates(res membership.Resolution, keys map[int64]syncrypto.GroupKey, ops []incomingOp) []exposureCandidate {
	signers := signingKeys(res)
	var out []exposureCandidate
	for _, in := range ops {
		h := in.blob.Header.Header
		key, known := signers[h.Device]
		gk, haveKey := keys[h.Epoch]
		if !known || !haveKey || !in.blob.verify(key) {
			continue
		}
		plain, err := in.blob.openBody(gk)
		if err != nil {
			continue
		}
		var body vault.OpBody
		if decodeStrict(plain, &body) == nil {
			out = append(out, candidateOf(h, body))
		}
	}
	return out
}

// maxEnforceRounds bounds how often one pull re-judges the mailbox after dropping ops a cutoff or proof refuses.
const maxEnforceRounds = 4

// scan reads every blob this device has not handled for good: membership changes and ops.
func (e *Engine) scan(ctx context.Context, cfg Config) ([]string, []membership.Change, []incomingOp, error) {
	var changes []membership.Change
	var ops []incomingOp
	stored := e.storedResolution(ctx, cfg.Group)
	names, err := e.readListed(ctx, cfg.Group, func(name string, data []byte) error {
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
			if decodeStrict(data, &b) == nil && b.valid() {
				ops = append(ops, incomingOp{name: name, blob: b})
			} else {
				return e.store.MarkBlobSeen(ctx, name)
			}
		case blobJoin, blobAccept:
			return e.markIfSettled(ctx, stored, name, data)
		default:
			return e.store.MarkBlobSeen(ctx, name)
		}
		return nil
	})
	if err != nil {
		return nil, nil, nil, err
	}
	return names, changes, ops, nil
}

// readListed lists group and hands every blob this device has not handled for good to take. A listing that
// went on from where a rate limit cut an earlier one short only fills the watch's keeping: before anything is
// taken to be applied, the group is listed again from the beginning and whatever that adds is read too.
func (e *Engine) readListed(ctx context.Context, group string, take func(name string, data []byte) error) ([]string, error) {
	names, _, err := e.box.List(ctx, group, "")
	if errors.Is(err, mailbox.ErrNotFound) {
		return nil, ErrNoChain
	}
	if err != nil {
		return nil, err
	}
	listing := map[string]bool{}
	for _, n := range names {
		listing[n] = true
	}
	incomplete := 0
	var rateLimited error
	read := func(batch []string) error {
		for _, name := range batch {
			if seen, err := e.store.BlobSeen(ctx, name); err != nil || seen {
				if err != nil {
					return err
				}
				continue
			}
			data, ok, err := e.fetchKept(ctx, group, name, &incomplete, listing)
			if err != nil && isRateLimit(err) {
				rateLimited = err // a watch step keeps what it fetched, applies nothing, and waits as asked
				return nil
			}
			if err != nil {
				return err
			}
			if !ok {
				continue
			}
			if err := take(name, data); err != nil {
				return err
			}
		}
		return nil
	}
	if err := read(names); err != nil {
		return nil, err
	}
	if fresh, ok := e.box.(mailbox.FreshLister); ok && rateLimited == nil && !fresh.ListedFresh() {
		all, err := fresh.ListFresh(ctx, group)
		if err != nil {
			return nil, err
		}
		var added []string
		for _, n := range all {
			if !listing[n] {
				listing[n] = true
				added = append(added, n)
			}
		}
		if err := read(added); err != nil {
			return nil, err
		}
		names = all
	}
	if rateLimited != nil { // it wins over a failed fetch before it: its wait is what to honour
		return nil, rateLimited
	}
	if incomplete > 0 {
		return nil, fmt.Errorf("%w (%d blobs)", ErrIncomplete, incomplete)
	}
	return names, nil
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
	// refuse is final: the blob is bad in itself and is never judged again.
	refuse
	// hold refuses for now on what the chain says (a fork, a cutoff, a voided branch); the blob stays
	// unseen, so a later change of the chain can take it.
	hold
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
		if err := e.observe(ctx, res.Head(), append([]SignedHeader{in.blob.Header}, in.blob.Gossip...), signers); err != nil {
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
		pinned, err := pinnedOf(ctx, e.store, res.Head(), d, ops)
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
				case hold:
					report.Refused++
					done[in.name] = true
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
	valid map[string]bool, pinned pinnedChain, in incomingOp) (verdict, error) {
	h := in.blob.Header.Header
	head := res.Head()
	if v, err := e.fits(ctx, e.store, res, pinned, h); err != nil || v != accept {
		return v, err
	}
	st, onLine := res.At(h.MHash)
	if !onLine {
		if valid[h.MHash] {
			return hold, nil // sealed under a membership a takeover voided
		}
		return wait, nil
	}
	if st.Seq != h.MSeq || st.Epoch != h.Epoch || !st.Confirmed(h.Device) || st.Moved != nil {
		return refuse, nil // a group that moved takes no op sealed on its move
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
	if e.beforeMerge != nil {
		e.beforeMerge()
	}
	err = e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		c, err := loadChain(ctx, tx)
		if err != nil {
			return err
		}
		if c.head != head.Head {
			return errStale // another process moved the chain: judge again with it
		}
		if v, err := e.fits(ctx, tx, res, pinned, h); err != nil || v != accept {
			if err == nil {
				err = errStale
			}
			return err
		}
		if body.Kind == vault.OpConnection {
			// A revocation in flight here reaches this account, or the grant of its person: a new credential for it
			// waits until that settles.
			if locked, err := e.revokeLocked(ctx, tx, body); err != nil || locked {
				if err == nil {
					err = errStale
				}
				return err
			}
		}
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
	if errors.Is(err, errStale) {
		return wait, nil
	}
	if errors.Is(err, vault.ErrInvalidOp) {
		return refuse, e.noteRefused(ctx, h)
	}
	if err != nil {
		return wait, err
	}
	return accept, nil
}

var errStale = errors.New("the vault changed under this judgement")

// revokeLocked reports whether a revocation in flight here reaches the account a connection op writes: by its
// record, or by its identity root and subject when the revocation is grant-wide.
func (e *Engine) revokeLocked(ctx context.Context, tx *vault.Tx, body vault.OpBody) (bool, error) {
	if locked, err := tx.RevokeLocked(ctx, body.Record); err != nil || locked {
		return locked, err
	}
	var f vault.ConnectionFields
	if e.identityRoot == nil || json.Unmarshal(body.Fields, &f) != nil {
		return false, nil
	}
	return tx.RevokeLockedIdentity(ctx, e.identityRoot(f.Provider), f.Subject)
}

// headerReader is what judging an op reads: the store, or the transaction that merges it.
type headerReader interface {
	valueStore
	SyncHeaderAt(ctx context.Context, device string, seq int64) (vault.SyncHeader, bool, error)
}

// fits checks h against what this device holds: its seq is free, no proof blocks it, a cutoff allows it
// and it follows the device's previous op. A merge runs it again under the writer lock.
func (e *Engine) fits(ctx context.Context, r headerReader, res membership.Resolution, pinned pinnedChain, h CoreHeader) (verdict, error) {
	head := res.Head()
	accepted, found, err := r.SyncHeaderAt(ctx, h.Device, h.Seq)
	if err != nil {
		return wait, err
	}
	if found {
		if accepted.Hash == h.Hash() {
			return refuse, nil // the same op again
		}
		return hold, nil // a twin: observe has kept the proof, and a cutoff may yet pin it
	}
	var proofs []Proof
	if _, err := getJSON(ctx, r, keyProofs, &proofs); err != nil {
		return wait, err
	}
	if from := divergenceIn(proofs, head, h.Device); from > 0 && h.Seq >= from {
		return hold, nil
	}
	if cut, removed := head.Removal(h.Device); removed {
		if h.Seq > cut.Seq {
			return hold, nil
		}
		if v := pinned.judge(h.Seq, h.Hash()); v != accept {
			if v == refuse {
				v = hold
			}
			return v, nil
		}
	}
	if h.Seq > 1 {
		prev, found, err := r.SyncHeaderAt(ctx, h.Device, h.Seq-1)
		if err != nil || !found {
			return wait, err
		}
		if prev.Hash != h.Prev {
			return hold, nil
		}
	} else if h.Prev != "" {
		return refuse, nil
	}
	return accept, nil
}

// pinnedChain is the chain a removed device's cutoff pins, as far down from its tip as the headers at hand
// reach. Nothing is judged off the chain from what is missing: an op below a hole, or any op while the tip
// is withheld, waits.
type pinnedChain struct {
	tip    bool
	low    int64
	hashes map[int64]string
}

func (p pinnedChain) judge(seq int64, hash string) verdict {
	switch {
	case !p.tip || seq < p.low:
		return wait
	case p.hashes[seq] == hash:
		return accept
	}
	return refuse
}

func walkPinned(cut membership.Position, byHash map[string]CoreHeader) pinnedChain {
	p := pinnedChain{hashes: map[int64]string{}}
	if cut.Seq == 0 {
		p.tip, p.low = true, 1
		return p
	}
	want := cut.Seq
	for hash := cut.Hash; ; {
		h, ok := byHash[hash]
		if !ok || h.Seq != want {
			break
		}
		p.hashes[h.Seq], p.low, p.tip = hash, h.Seq, true
		if h.Seq == 1 || h.Prev == "" {
			break
		}
		hash, want = h.Prev, want-1
	}
	return p
}

// pinnedOf walks device's pinned chain over its accepted headers and the incoming ops; a device that is not
// removed has no pin.
func pinnedOf(ctx context.Context, r stateReader, head membership.State, device string, incoming []incomingOp) (pinnedChain, error) {
	cut, removed := head.Removal(device)
	if !removed {
		return pinnedChain{}, nil
	}
	byHash := map[string]CoreHeader{}
	stored, err := r.SyncHeadersOf(ctx, device)
	if err != nil {
		return pinnedChain{}, err
	}
	for _, s := range stored {
		if h, err := parseStoredHeader(s); err == nil {
			byHash[s.Hash] = h.Header
		}
	}
	for _, in := range incoming {
		if in.blob.Header.Header.Device == device {
			byHash[in.blob.Header.Header.Hash()] = in.blob.Header.Header
		}
	}
	return walkPinned(cut, byHash), nil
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
