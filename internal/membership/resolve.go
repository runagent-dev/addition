package membership

import (
	"crypto/ecdh"
	"errors"
	"slices"
	"sort"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

// Fork is proof that one primary signed two different changes on one parent.
type Fork struct {
	Parent string
	A, B   Change
}

// Resolution is the one line of changes a device follows.
type Resolution struct {
	// Line runs from the create to the head; states[i] is the state after Line[i].
	Line   []Change
	states []State
	// Halt is set when the primary signed two changes on one parent: membership stops there until a takeover.
	Halt  *Fork
	valid []Change
	// after is the state every valid change leaves, by its hash.
	after map[string]State
}

// Extend is the resolution with c added, when c follows the head of an unhalted line: the line grows by
// one, exactly as resolving every change again would make it. Anything else reports false.
func (r Resolution) Extend(c Change) (Resolution, bool) {
	if r.Halt != nil || len(r.states) == 0 || c.Parent != r.Head().Head || r.Head().check(c) != nil {
		return Resolution{}, false
	}
	next := r.Head().after(c)
	out := Resolution{Line: append(slices.Clone(r.Line), c), states: append(slices.Clone(r.states), next),
		valid: append(slices.Clone(r.valid), c), after: make(map[string]State, len(r.after)+1)}
	for h, st := range r.after {
		out.after[h] = st
	}
	out.after[c.Hash()] = next
	return out, true
}

// Accepts checks c against the state its parent leaves, as Resolve checks it: nil when c is a valid child of
// a valid change. It judges one change without resolving the whole chain again.
func (r Resolution) Accepts(c Change) error {
	st, ok := r.after[c.Parent]
	if !ok {
		return invalid("its parent is not a valid change")
	}
	return st.check(c)
}

// Valid is every change that checked out against its parent, on the line or not: what a device keeps,
// so a fork stays proven and a takeover can be judged after the mailbox forgets it.
func (r Resolution) Valid() []Change { return r.valid }

func (r Resolution) Head() State { return r.states[len(r.states)-1] }

// At is the state after the change named hash, if it is on the line.
func (r Resolution) At(hash string) (State, bool) {
	for _, st := range r.states {
		if st.Head == hash {
			return st, true
		}
	}
	return State{}, false
}

type node struct {
	change   Change
	state    State
	parent   string
	children []string
}

// Resolve checks every change against its parent and picks the line to follow: the history of the
// winning takeover (highest number, then lowest hash) and the single line after it. A parent with two
// valid children halts membership there. trusted is the head this device already follows ("" for none);
// the result never moves back from it, except to follow a takeover that voids it.
func Resolve(group string, changes []Change, trusted string) (Resolution, error) {
	byParent := map[string][]Change{}
	var create *Change
	seen := map[string]bool{}
	for _, c := range changes {
		h := c.Hash()
		if seen[h] {
			continue
		}
		seen[h] = true
		if h == group && checkCreate(c) == nil {
			c := c
			create = &c
			continue
		}
		byParent[c.Parent] = append(byParent[c.Parent], c)
	}
	if create == nil {
		return Resolution{}, ErrNoGroup
	}
	nodes := map[string]*node{group: {change: *create, state: root(*create)}}
	queue := []string{group}
	for len(queue) > 0 {
		h := queue[0]
		queue = queue[1:]
		n := nodes[h]
		for _, c := range byParent[h] {
			if n.state.check(c) != nil {
				continue
			}
			ch := c.Hash()
			nodes[ch] = &node{change: c, state: n.state.after(c), parent: h}
			n.children = append(n.children, ch)
			queue = append(queue, ch)
		}
		sort.Strings(n.children)
	}
	winner := group
	for h, n := range nodes {
		if n.change.Kind != Takeover {
			continue
		}
		w := nodes[winner].change
		if n.change.Takeover > w.Takeover || n.change.Takeover == w.Takeover && h < winner {
			winner = h
		}
	}
	path := ancestry(nodes, winner)
	var halt *Fork
	for {
		n := nodes[path[len(path)-1]]
		if len(n.children) == 0 {
			break
		}
		if len(n.children) > 1 {
			halt = &Fork{Parent: n.change.Hash(), A: nodes[n.children[0]].change, B: nodes[n.children[1]].change}
			break
		}
		path = append(path, n.children[0])
	}
	if trusted != "" && !slices.Contains(path, trusted) {
		if _, ok := nodes[trusted]; !ok {
			return Resolution{}, ErrUnknownHead
		}
		if halt != nil && isAncestor(nodes, halt.Parent, trusted) {
			path = ancestry(nodes, trusted) // past the fork already: stay, and take nothing more
		}
	}
	r := Resolution{Halt: halt, after: map[string]State{}}
	for h, n := range nodes {
		r.after[h] = n.state
	}
	for _, h := range validOrder(nodes, group) {
		r.valid = append(r.valid, nodes[h].change)
	}
	for _, h := range path {
		r.Line = append(r.Line, nodes[h].change)
		r.states = append(r.states, nodes[h].state)
	}
	return r, nil
}

// validOrder lists the valid nodes parents first.
func validOrder(nodes map[string]*node, root string) []string {
	order := []string{root}
	for i := 0; i < len(order); i++ {
		order = append(order, nodes[order[i]].children...)
	}
	return order
}

func ancestry(nodes map[string]*node, h string) []string {
	var out []string
	for ; h != ""; h = nodes[h].parent {
		out = append(out, h)
	}
	slices.Reverse(out)
	return out
}

func isAncestor(nodes map[string]*node, ancestor, h string) bool {
	for ; h != ""; h = nodes[h].parent {
		if h == ancestor {
			return true
		}
	}
	return false
}

// ErrBadEnvelope is an envelope that opens to a key its commitment does not match, or does not open.
var ErrBadEnvelope = errors.New("a group key envelope does not match its commitment")

// GroupKeys opens every epoch key of the line that id can reach with its X25519 key: its own envelopes,
// then each earlier key through the one sealed under its successor. A key is kept only if it matches
// its epoch's commitment; ErrBadEnvelope reports one that did not, with the keys that did.
func (r Resolution) GroupKeys(id string, private *ecdh.PrivateKey) (map[int64]syncrypto.GroupKey, error) {
	type epochStart struct {
		parent string
		keys   *EpochKeys
	}
	starts := map[int64]epochStart{}
	keys := map[int64]syncrypto.GroupKey{}
	var bad error
	take := func(env Envelope, parent string, epoch int64, commitment string) {
		plain, err := syncrypto.Open(private, env.Sealed, envelopeContext(parent, epoch, id))
		var gk syncrypto.GroupKey
		if err != nil || len(plain) != len(gk) {
			bad = ErrBadEnvelope
			return
		}
		copy(gk[:], plain)
		if syncrypto.Commitment(gk, parent, epoch) != commitment {
			bad = ErrBadEnvelope
			return
		}
		keys[epoch] = gk
	}
	for i, c := range r.Line {
		st := r.states[i]
		if c.Keys != nil {
			starts[c.Epoch] = epochStart{parent: c.Parent, keys: c.Keys}
			for _, env := range c.Keys.Envelopes {
				if env.To == id {
					take(env, c.Parent, c.Epoch, c.Keys.Commitment)
				}
			}
		}
		for _, env := range c.Envelopes {
			if env.To == id {
				if start, ok := starts[st.Epoch]; ok {
					take(env, start.parent, st.Epoch, start.keys.Commitment)
				}
			}
		}
	}
	epochs := make([]int64, 0, len(starts))
	for e := range starts {
		epochs = append(epochs, e)
	}
	slices.Sort(epochs)
	for i := len(epochs) - 1; i > 0; i-- {
		e, prevEpoch := epochs[i], epochs[i-1]
		gk, ok := keys[e]
		if _, have := keys[prevEpoch]; !ok || have {
			continue
		}
		start, prev := starts[e], starts[prevEpoch]
		plain, err := syncrypto.OpenWithGroupKey(gk, start.keys.Previous, previousAAD(start.parent, e))
		var prevKey syncrypto.GroupKey
		if err != nil || len(plain) != len(prevKey) {
			bad = ErrBadEnvelope
			continue
		}
		copy(prevKey[:], plain)
		if syncrypto.Commitment(prevKey, prev.parent, prevEpoch) != prev.keys.Commitment {
			bad = ErrBadEnvelope
			continue
		}
		keys[prevEpoch] = prevKey
	}
	return keys, bad
}
