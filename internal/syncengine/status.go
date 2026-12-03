package syncengine

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// StaleAfter is how long a member may go unheard before status warns about it.
const StaleAfter = 7 * 24 * time.Hour

// Roles a device has in its group.
const (
	RolePrimary = "primary"
	RoleMember  = "member"
	RolePending = "pending"
	RoleJoining = "joining"
	RoleRemoved = "removed"
	// RoleMoved is a device of a group that moved to another mailbox: it rejoins there.
	RoleMoved = "moved"
)

type DeviceStatus struct {
	ID       string `json:"id"`
	Status   string `json:"status"`
	Primary  bool   `json:"primary"`
	This     bool   `json:"this_device"`
	Replaces string `json:"replaces,omitempty"`
	// Membership is the membership version of the device's newest op this device holds.
	Membership int64      `json:"membership_version,omitempty"`
	LastHeard  *time.Time `json:"last_heard,omitempty"`
	Stale      bool       `json:"stale"`
}

// Status is the device's view of its group. It names devices, never an account.
type Status struct {
	Group      string `json:"group"`
	Device     string `json:"device"`
	Role       string `json:"role"`
	Mailbox    string `json:"mailbox"`
	Membership int64  `json:"membership_version"`
	Epoch      int64  `json:"epoch"`
	Takeovers  int64  `json:"takeovers"`
	// Takeover is the hash of the newest takeover on the line, so a different winner with the same number shows.
	Takeover string `json:"takeover,omitempty"`
	// TakeoverPrimary is the device that newest takeover made primary.
	TakeoverPrimary string         `json:"takeover_primary,omitempty"`
	Halted          bool           `json:"halted"`
	Unpushed        int            `json:"unpushed"`
	LastPull        *time.Time     `json:"last_pull,omitempty"`
	NewestSeen      *time.Time     `json:"newest_change_seen,omitempty"`
	Devices         []DeviceStatus `json:"devices"`
	// Removed lists every device ever removed, so nobody re-invites one by mistake.
	Removed []string `json:"removed"`
	// Misbehaving are devices proven to have signed two different ops at one seq: remove them.
	Misbehaving []string   `json:"misbehaving"`
	Exposed     []Exposure `json:"exposed"`
	Refused     int        `json:"refused_ops"`
	// Removals are the changes on the line that removed devices (removes and takeovers), oldest first.
	Removals []Removal `json:"removals"`
	// Moved is where the group moved, once it did.
	Moved *membership.Moved `json:"moved,omitempty"`
	// LeftBehind counts ops of other devices from a group this vault moved from that the new group does not
	// carry: kept on this device, no longer applied.
	LeftBehind int `json:"left_behind,omitempty"`
	// PastRemovals are removals of groups this vault moved from: what their devices could read still needs rotating.
	PastRemovals []PastRemoval `json:"past_removals,omitempty"`
	// MovePending is a mailbox move this device left unfinished.
	MovePending string `json:"move_pending,omitempty"`
}

// Removal is one change that removed devices that held the group key: the rotation list is taken per removal.
type Removal struct {
	Change  string   `json:"change"`
	Devices []string `json:"devices"`
	// Held is the newest epoch the removed devices held.
	Held   int64             `json:"held_epoch"`
	change membership.Change `json:"-"`
}

// removalsOf lists the changes on the line that removed confirmed members, with those members. A device
// removed while only pending never held a group key, so its removal exposes nothing.
func removalsOf(res membership.Resolution) []Removal {
	out := []Removal{}
	for i, c := range res.Line {
		if i == 0 || c.Kind != membership.Remove && c.Kind != membership.Takeover {
			continue
		}
		before, _ := res.At(res.Line[i-1].Hash())
		r := Removal{Change: c.Hash(), Held: c.Epoch - 1, change: c}
		for _, p := range c.Removed[len(res.Line[i-1].Removed):] {
			if m, member := before.Member(p.Device); member && m.Status == membership.Confirmed {
				r.Devices = append(r.Devices, p.Device)
			}
		}
		if len(r.Devices) > 0 {
			out = append(out, r)
		}
	}
	return out
}

// Readable is what the removed devices of one removal could open: every credential connection and OAuth
// client set by an op sealed under an epoch they held, or written by them.
type Readable struct {
	// Connections maps a connection id to its account record.
	Connections map[string]string
	// Clients maps root NUL client id to every such op that set it.
	Clients map[string][]OpRef
	// ClientSecrets maps root NUL client id to the fingerprint of every secret those ops set: what a rotation
	// item compares, so it outlives the ops themselves.
	ClientSecrets map[string][]string
}

// ClientFingerprint names a client secret without holding it.
func ClientFingerprint(clientID, secret string) string {
	return syncrypto.Hash("addition-client-secret/v1", []byte(clientID+"\x00"+secret))
}

// PastRemoval is a removal of a group this vault moved from, with what its devices could read, kept when the
// vault switched groups so the rotation list still has it.
type PastRemoval struct {
	Group    string   `json:"group"`
	Change   string   `json:"change"`
	Devices  []string `json:"devices"`
	Readable Readable `json:"readable"`
}

// OpRef names an op in the log.
type OpRef struct {
	Author string `json:"author"`
	Seq    int64  `json:"seq"`
}

// Readable computes what r's removed devices could read from the ops this device holds. Ops sealed only
// after the removal, under a newer epoch, never count, however late this device learns of them.
func (e *Engine) Readable(ctx context.Context, r Removal) (Readable, error) {
	out := Readable{Connections: map[string]string{}, Clients: map[string][]OpRef{}, ClientSecrets: map[string][]string{}}
	held, err := heldCandidates(ctx, e.store)
	if err != nil {
		return out, err
	}
	for _, c := range held {
		if c.header.Group != r.change.Group || c.header.Epoch > r.Held && !slices.Contains(r.Devices, c.header.Device) {
			continue
		}
		switch {
		case c.Kind == string(vault.OpConnection) && c.Connection != "":
			out.Connections[c.Connection] = c.Record
		case c.Kind == string(vault.OpClient):
			key := c.Provider + "\x00" + c.ClientID
			out.Clients[key] = append(out.Clients[key], OpRef{Author: c.header.Device, Seq: c.header.Seq})
			op, found, err := e.store.OpAt(ctx, c.header.Device, c.header.Seq)
			if err != nil {
				return out, err
			}
			var f vault.ClientFields
			if found && json.Unmarshal(op.Body.Fields, &f) == nil {
				if fp := ClientFingerprint(f.ClientID, f.ClientSecret); !slices.Contains(out.ClientSecrets[key], fp) {
					out.ClientSecrets[key] = append(out.ClientSecrets[key], fp)
				}
			}
		}
	}
	return out, nil
}

// Status reads the device's view in one read transaction, so a move or rejoin committing meanwhile never
// pairs one identity with another's chain.
func (e *Engine) Status(ctx context.Context) (Status, error) {
	view, done, err := e.store.ReadView(ctx)
	if err != nil {
		return Status{}, err
	}
	defer done()
	v := *e
	v.store = view
	return v.status(ctx)
}

func (e *Engine) status(ctx context.Context) (Status, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return Status{}, err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return Status{}, err
	}
	if e.afterStatusChain != nil {
		e.afterStatusChain()
	}
	id, err := e.identity(ctx)
	if err != nil {
		return Status{}, err
	}
	head := res.Head()
	st := Status{Group: cfg.Group, Device: id.device.ID, Mailbox: cfg.Location, Membership: head.Seq, Epoch: head.Epoch,
		Takeovers: head.Takeover, Halted: res.Halt != nil, Removed: []string{}, Misbehaving: []string{}, Exposed: []Exposure{}, Removals: removalsOf(res)}
	st.Role = roleOf(head, id.device.ID, cfg)
	for _, c := range res.Line {
		if c.Kind == membership.Takeover {
			st.Takeover, st.TakeoverPrimary = c.Hash(), c.Primary
		}
	}
	st.Moved = head.Moved
	var left []leftBehind
	if _, err := getJSON(ctx, e.store, keyLeftBehind, &left); err != nil {
		return st, err
	}
	st.LeftBehind = len(left)
	if _, err := getJSON(ctx, e.store, keyPastRemovals, &st.PastRemovals); err != nil {
		return st, err
	}
	if plan, found, err := loadMovePlan(ctx, e.store); err != nil {
		return st, err
	} else if found {
		st.MovePending = plan.Location
	}
	if !cfg.LastPull.IsZero() {
		t := cfg.LastPull
		st.LastPull = &t
	}
	if st.Unpushed, err = e.Unpushed(ctx); err != nil {
		return st, err
	}
	var heard heardState
	if _, err := getJSON(ctx, e.store, keyHeard, &heard); err != nil {
		return st, err
	}
	if heard.Newest > 0 {
		t := time.UnixMilli(heard.Newest).UTC()
		st.NewestSeen = &t
	}
	latest, err := e.store.LatestSyncHeaders(ctx)
	if err != nil {
		return st, err
	}
	for _, m := range head.Members {
		d := DeviceStatus{ID: m.ID, Status: m.Status, Primary: m.ID == head.Primary, This: m.ID == id.device.ID, Replaces: m.Replaces}
		if i := slices.IndexFunc(latest, func(h vault.SyncHeader) bool { return h.Device == m.ID }); i >= 0 {
			if h, err := parseStoredHeader(latest[i]); err == nil {
				d.Membership = h.Header.MSeq
			}
		}
		if t, ok := heard.Devices[m.ID]; ok {
			d.LastHeard = &t
			d.Stale = e.now().Sub(t) > StaleAfter
		}
		st.Devices = append(st.Devices, d)
	}
	for _, r := range head.Removed {
		st.Removed = append(st.Removed, r.Device)
	}
	proofs, err := e.proofs(ctx)
	if err != nil {
		return st, err
	}
	for _, p := range proofs {
		if _, removed := head.Removal(p.Device); !removed && !slices.Contains(st.Misbehaving, p.Device) {
			st.Misbehaving = append(st.Misbehaving, p.Device)
		}
	}
	if _, err := getJSON(ctx, e.store, keyExposed, &st.Exposed); err != nil {
		return st, err
	}
	var refused []refusedOp
	if _, err := getJSON(ctx, e.store, keyRefused, &refused); err != nil {
		return st, err
	}
	st.Refused = len(refused)
	return st, nil
}

func roleOf(head membership.State, me string, cfg Config) string {
	m, member := head.Member(me)
	switch {
	case head.Moved != nil && cfg.Joining == nil:
		return RoleMoved
	case member && head.Primary == me:
		return RolePrimary
	case member && m.Status == membership.Confirmed:
		return RoleMember
	case member:
		return RolePending
	}
	if _, removed := head.Removal(me); removed {
		return RoleRemoved
	}
	if cfg.Joining != nil {
		return RoleJoining
	}
	return RoleRemoved
}
