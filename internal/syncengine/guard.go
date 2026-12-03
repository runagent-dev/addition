package syncengine

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strconv"
	"strings"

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

// Proof storage is capped, per device and in all.
const maxProofsPerDevice = 4

var maxProofs = 64

// observedPerDevice bounds how many signed headers of one device this device keeps to compare against.
const observedPerDevice = 256

// observe checks signed headers, gossiped or an op's own, against what this device accepted and every other
// header of that device it has seen at the same seq. Only a confirmed member's headers count, and only once
// their signature verifies, so a member cannot frame another and a pending or removed device cannot fill the
// store; proofs are capped per device and in all.
func (e *Engine) observe(ctx context.Context, head membership.State, headers []SignedHeader, signers map[string]ed25519.PublicKey) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		observed := map[string][]SignedHeader{}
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
			if !h.valid() || !known || !head.Confirmed(h.Device) || !s.verify(key) {
				continue
			}
			hash := h.Hash()
			others := slices.Clone(observed[h.Device])
			accepted, found, err := tx.SyncHeaderAt(ctx, h.Device, h.Seq)
			if err != nil {
				return err
			}
			if found {
				prior, err := parseStoredHeader(accepted)
				if err != nil {
					return err
				}
				others = append(others, prior)
			}
			if i := slices.IndexFunc(others, func(o SignedHeader) bool { return o.Header.Seq == h.Seq && o.Header.Hash() != hash }); i >= 0 &&
				!slices.ContainsFunc(proofs, func(p Proof) bool { return p.Device == h.Device && p.Seq == h.Seq }) {
				proofs = keepLowest(append(proofs, Proof{Device: h.Device, Seq: h.Seq, A: others[i], B: s}))
				changed = true
			}
			if !slices.ContainsFunc(observed[h.Device], func(o SignedHeader) bool { return o.Header.Hash() == hash }) {
				kept := append(observed[h.Device], s)
				slices.SortFunc(kept, func(a, b SignedHeader) int { return int(b.Header.Seq - a.Header.Seq) })
				observed[h.Device] = kept[:min(len(kept), observedPerDevice)]
				changed = true
			}
		}
		if !changed {
			return nil
		}
		if err := putJSON(ctx, tx, keyObserved, observed); err != nil {
			return err
		}
		if err := putJSON(ctx, tx, keyProofs, proofs); err != nil {
			return err
		}
		if e.afterProof != nil {
			if err := e.afterProof(); err != nil {
				return err
			}
		}
		return e.enforceStored(ctx, tx) // a new proof and the drop it causes commit together
	})
}

// enforceStored enforces the head stored under tx.
func (e *Engine) enforceStored(ctx context.Context, tx *vault.Tx) error {
	var cfg Config
	if _, err := getJSON(ctx, tx, keyConfig, &cfg); err != nil {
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
	_, err = e.enforceTx(ctx, tx, res, nil)
	return err
}

// keepLowest keeps every device's lowest-seq proof, then other proofs lowest first up to the caps, so every
// replica keeps the same evidence whatever order it arrived in and no device's earliest fork is ever evicted.
func keepLowest(proofs []Proof) []Proof {
	slices.SortFunc(proofs, func(a, b Proof) int {
		if a.Seq != b.Seq {
			return int(a.Seq - b.Seq)
		}
		return strings.Compare(a.Device, b.Device)
	})
	perDevice := map[string]int{}
	var first, extra []Proof
	for _, p := range proofs {
		switch perDevice[p.Device]++; {
		case perDevice[p.Device] == 1:
			first = append(first, p) // a device's lowest divergence is never evicted
		case perDevice[p.Device] <= maxProofsPerDevice:
			extra = append(extra, p)
		}
	}
	return append(first, extra[:max(0, min(len(extra), maxProofs-len(first)))]...)
}

func (e *Engine) proofs(ctx context.Context) ([]Proof, error) {
	var proofs []Proof
	_, err := getJSON(ctx, e.store, keyProofs, &proofs)
	return proofs, err
}

// divergenceIn is the first seq of device's ops a proof refuses, 0 for none.
func divergenceIn(proofs []Proof, head membership.State, device string) int64 {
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
	return from
}

// stateReader is what judging and enforcing read: the store, or the writer transaction that acts on it.
type stateReader interface {
	headerReader
	SyncHeadersOf(ctx context.Context, device string) ([]vault.SyncHeader, error)
	LatestSyncHeaders(ctx context.Context) ([]vault.SyncHeader, error)
	FormerDeviceIDs(ctx context.Context) ([]string, error)
	DeviceID(ctx context.Context) (string, error)
	OpAt(ctx context.Context, author string, seq int64) (vault.Op, bool, error)
}

// enforce re-reads the membership head under the writer lock and drops what it refuses (enforceTx).
func (e *Engine) enforce(ctx context.Context, incoming []incomingOp) (bool, error) {
	if e.beforeEnforce != nil {
		e.beforeEnforce()
	}
	var dropped bool
	err := e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var cfg Config
		if _, err := getJSON(ctx, tx, keyConfig, &cfg); err != nil {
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
		dropped, err = e.enforceTx(ctx, tx, res, incoming)
		return err
	})
	return dropped, err
}

// enforceTx drops every accepted op res refuses (sealed under a membership off the line, past a cutoff, off
// or not yet proven on the pinned chain, past a divergence), rebuilds the state without them and makes every
// blob unseen again, so the next judging may take the right ops. It runs inside the writer transaction that
// stored res's head, so no moment exists where the head is stored and a refused credential still counts.
// This device's own ops are never dropped. It reports whether it dropped anything.
func (e *Engine) enforceTx(ctx context.Context, tx *vault.Tx, res membership.Resolution, incoming []incomingOp) (bool, error) {
	own, err := ownIDs(ctx, tx)
	if err != nil {
		return false, err
	}
	latest, err := tx.LatestSyncHeaders(ctx)
	if err != nil {
		return false, err
	}
	drops := map[string]int64{}
	for _, l := range latest {
		d := l.Device
		if own[d] {
			continue
		}
		from, err := e.firstRefused(ctx, tx, res, d, incoming)
		if err != nil {
			return false, err
		}
		if from > 0 && from <= l.Seq {
			drops[d] = from
		}
	}
	if len(drops) == 0 {
		return false, nil
	}
	var dropping []exposureCandidate
	for d, from := range drops {
		more, err := candidatesFrom(ctx, tx, d, from)
		if err != nil {
			return false, err
		}
		dropping = append(dropping, more...)
	}
	if err := noteExposureTx(ctx, tx, res, dropping); err != nil { // recorded before the ops that show it go
		return false, err
	}
	for d, from := range drops {
		if _, err := tx.DropOps(ctx, d, func(seq int64) bool { return seq >= from }); err != nil {
			return false, err
		}
		if err := tx.DropSyncHeaders(ctx, d, from); err != nil {
			return false, err
		}
	}
	if err := tx.ForgetSeenBlobs(ctx); err != nil {
		return false, err
	}
	return true, tx.Rebuild(ctx)
}

// firstRefused is the first seq of device's accepted ops that no longer counts, 0 when all do.
func (e *Engine) firstRefused(ctx context.Context, r stateReader, res membership.Resolution, device string, incoming []incomingOp) (int64, error) {
	head := res.Head()
	var proofs []Proof
	if _, err := getJSON(ctx, r, keyProofs, &proofs); err != nil {
		return 0, err
	}
	from := divergenceIn(proofs, head, device)
	earlier := func(seq int64) {
		if from == 0 || seq < from {
			from = seq
		}
	}
	stored, err := r.SyncHeadersOf(ctx, device)
	if err != nil {
		return 0, err
	}
	for _, s := range stored {
		h, err := parseStoredHeader(s)
		if err != nil {
			return 0, err
		}
		if h.Header.Group != head.Group {
			continue // accepted in a group this vault moved from: judged there, kept here
		}
		if _, onLine := res.At(h.Header.MHash); !onLine {
			earlier(s.Seq)
			break
		}
	}
	if _, removed := head.Removal(device); removed {
		pinned, err := pinnedOf(ctx, r, head, device, incoming)
		if err != nil {
			return 0, err
		}
		for _, s := range stored {
			if pinned.judge(s.Seq, s.Hash) != accept {
				earlier(s.Seq)
				break
			}
		}
	}
	return from, nil
}

func (e *Engine) ownIDs(ctx context.Context) (map[string]bool, error) { return ownIDs(ctx, e.store) }

func ownIDs(ctx context.Context, r stateReader) (map[string]bool, error) {
	id, err := r.DeviceID(ctx)
	if err != nil {
		return nil, err
	}
	former, err := r.FormerDeviceIDs(ctx)
	if err != nil {
		return nil, err
	}
	own := map[string]bool{id: true}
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
		done := map[string][]int64{}
		if _, err := getJSON(ctx, tx, keyRepublish, &done); err != nil {
			return err
		}
		changed := false
		for _, f := range former {
			cut, removed := head.Removal(f)
			if !removed && listed(res, f) {
				continue // a former id the line still lists keeps its own ops
			}
			ops, err := tx.OpsBy(ctx, f, cut.Seq) // against the cutoff the line holds now, however it moved
			if err != nil {
				return err
			}
			var bodies []vault.OpBody
			for _, op := range ops {
				if !slices.Contains(done[f], op.Seq) {
					bodies = append(bodies, op.Body)
					done[f] = append(done[f], op.Seq)
				}
			}
			if len(bodies) == 0 {
				continue
			}
			if _, err := tx.Republish(ctx, bodies); err != nil {
				return err
			}
			changed = true
		}
		if !changed {
			return nil
		}
		return putJSON(ctx, tx, keyRepublish, done)
	})
}

// listed reports whether any change on the line names device as a member.
func listed(res membership.Resolution, device string) bool {
	for _, c := range res.Line {
		if slices.ContainsFunc(c.Members, func(m membership.Member) bool { return m.ID == device }) {
			return true
		}
	}
	return false
}

// needsNewID reports whether this device must join under a fresh id: the line removed it, or its id is
// known elsewhere (a branch the line voided, or ops it sealed) while the line does not list it as a member.
func (e *Engine) needsNewID(ctx context.Context, res membership.Resolution, me string) (bool, error) {
	head := res.Head()
	if _, removed := head.Removal(me); removed {
		return true, nil
	}
	if _, member := head.Member(me); member {
		return false, nil
	}
	for _, c := range res.Valid() {
		if slices.ContainsFunc(c.Members, func(m membership.Member) bool { return m.ID == me }) {
			return true, nil
		}
	}
	sealed, err := e.store.SyncHeadersOf(ctx, me)
	return len(sealed) > 0, err
}

// heldCandidates are the ops this device accepted or sealed, with what each names.
func heldCandidates(ctx context.Context, r stateReader) ([]exposureCandidate, error) {
	latest, err := r.LatestSyncHeaders(ctx)
	if err != nil {
		return nil, err
	}
	var out []exposureCandidate
	for _, l := range latest {
		more, err := candidatesFrom(ctx, r, l.Device, 1)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// candidatesFrom are device's accepted ops from seq on.
func candidatesFrom(ctx context.Context, r stateReader, device string, from int64) ([]exposureCandidate, error) {
	headers, err := r.SyncHeadersOf(ctx, device)
	if err != nil {
		return nil, err
	}
	var out []exposureCandidate
	for _, s := range headers {
		if s.Seq < from {
			continue
		}
		h, err := parseStoredHeader(s)
		if err != nil {
			return nil, err
		}
		op, found, err := r.OpAt(ctx, h.Header.Device, h.Header.Seq)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, candidateOf(h.Header, op.Body))
		}
	}
	return out, nil
}

// ExposureOpaque is the kind of an exposure whose op fails validation: nothing it says is used or shown.
const ExposureOpaque = "opaque"

// candidateOf takes from an op's body what a rotation step needs, never a secret, and only from an op that
// passes validation; another is an opaque exposure named by its header alone.
func candidateOf(h CoreHeader, body vault.OpBody) exposureCandidate {
	if vault.ValidateOp(vault.Op{Author: h.Device, Seq: h.Seq, Body: body}) != nil {
		return exposureCandidate{header: h, Exposure: Exposure{Record: h.Device + ":" + strconv.FormatInt(h.Seq, 10), Kind: ExposureOpaque}}
	}
	c := exposureCandidate{header: h, Exposure: Exposure{Record: body.Record, Kind: string(body.Kind)}}
	switch body.Kind {
	case vault.OpConnection:
		var f vault.ConnectionFields
		if json.Unmarshal(body.Fields, &f) == nil {
			c.Provider, c.Alias = f.Provider, f.Alias
			if f.Credential != nil {
				c.Credential, c.Connection = f.Credential.Kind, f.ConnectionID
			}
		}
	case vault.OpClient:
		var f vault.ClientFields
		if json.Unmarshal(body.Fields, &f) == nil {
			c.Provider, c.ClientID, c.Op = f.Root, f.ClientID, &OpRef{Author: h.Device, Seq: h.Seq}
		}
	case vault.OpTombstone:
		var f vault.TombstoneFields
		if json.Unmarshal(body.Fields, &f) == nil {
			c.Provider, c.Alias = f.Provider, f.Alias
		}
	case vault.OpDefault:
		var f vault.DefaultFields
		if json.Unmarshal(body.Fields, &f) == nil {
			c.Provider = f.Provider
		}
	}
	return c
}

// Exposure is a record a removed device may have read without the remover knowing: sealed under an epoch
// it held, by an op past what the removing primary had seen.
type Exposure struct {
	Record string `json:"record"`
	Kind   string `json:"kind"`
	// Connection is the connection a credential op carries: one record can expose several.
	Connection string `json:"connection,omitempty"`
	// Op is a client op's place in the log: each secret a client record ever held is its own exposure.
	Op      *OpRef   `json:"op,omitempty"`
	Removed []string `json:"removed"`
	// What the op's own body names, never a secret, so rotation steps can be given without the record.
	Provider   string `json:"provider,omitempty"`
	Alias      string `json:"alias,omitempty"`
	ClientID   string `json:"client_id,omitempty"`
	Credential string `json:"credential_kind,omitempty"`
}

// exposureCandidate is an op this device saw: its header and what its body names.
type exposureCandidate struct {
	header CoreHeader
	Exposure
}

// noteExposure applies the exposure rule to every op this device holds and to extra, the ops it saw but did
// not keep (refused by a cutoff or a voided branch): sealed under an epoch, they are readable all the same.
func (e *Engine) noteExposure(ctx context.Context, res membership.Resolution, extra ...exposureCandidate) error {
	return e.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		held, err := heldCandidates(ctx, tx)
		if err != nil {
			return err
		}
		return noteExposureTx(ctx, tx, res, append(held, extra...))
	})
}

// noteExposureTx adds the exposures among candidates to the list, which only grows: the removed device can
// still read an old blob, whatever later drops the op that holds it.
func noteExposureTx(ctx context.Context, tx *vault.Tx, res membership.Resolution, candidates []exposureCandidate) error {
	type removal struct {
		held    int64
		devices []string
		seen    map[string]int64
		cutoff  map[string]int64
	}
	var removals []removal
	for _, rm := range removalsOf(res) {
		r := removal{held: rm.Held, devices: rm.Devices, seen: map[string]int64{}, cutoff: map[string]int64{}}
		for _, p := range rm.change.Seen {
			r.seen[p.Device] = p.Seq
		}
		for _, p := range rm.change.Removed {
			r.cutoff[p.Device] = p.Seq
		}
		removals = append(removals, r)
	}
	if len(removals) == 0 || len(candidates) == 0 {
		return nil
	}
	var out []Exposure
	if _, err := getJSON(ctx, tx, keyExposed, &out); err != nil {
		return err
	}
	changed := false
	for _, cand := range candidates {
		h := cand.header
		if h.Group != res.Head().Group {
			continue // epochs are numbered per group: another group's say nothing here
		}
		for _, r := range removals {
			// A removed device's own op past its cutoff is refused, but the device wrote it, so it knows what it holds.
			ownLate := slices.Contains(r.devices, h.Device) && h.Seq > r.cutoff[h.Device]
			if !ownLate && (h.Epoch > r.held || h.Seq <= r.seen[h.Device] || slices.Contains(r.devices, h.Device)) {
				continue
			}
			i := slices.IndexFunc(out, func(o Exposure) bool {
				return o.Record == cand.Record && o.Connection == cand.Connection && o.ClientID == cand.ClientID &&
					(o.Op == nil) == (cand.Op == nil) && (o.Op == nil || *o.Op == *cand.Op)
			})
			if i < 0 {
				x := cand.Exposure
				x.Removed = nil
				out = append(out, x)
				i, changed = len(out)-1, true
			}
			for _, d := range r.devices {
				if !slices.Contains(out[i].Removed, d) {
					out[i].Removed = append(out[i].Removed, d)
					changed = true
				}
			}
		}
	}
	if !changed {
		return nil
	}
	return putJSON(ctx, tx, keyExposed, out)
}
