package syncengine

import (
	"context"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/membership"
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
	Group      string         `json:"group"`
	Device     string         `json:"device"`
	Role       string         `json:"role"`
	Mailbox    string         `json:"mailbox"`
	Membership int64          `json:"membership_version"`
	Epoch      int64          `json:"epoch"`
	Takeovers  int64          `json:"takeovers"`
	Halted     bool           `json:"halted"`
	Unpushed   int            `json:"unpushed"`
	LastPull   *time.Time     `json:"last_pull,omitempty"`
	NewestSeen *time.Time     `json:"newest_change_seen,omitempty"`
	Devices    []DeviceStatus `json:"devices"`
	// Removed lists every device ever removed, so nobody re-invites one by mistake.
	Removed []string `json:"removed"`
	// Misbehaving are devices proven to have signed two different ops at one seq: remove them.
	Misbehaving []string   `json:"misbehaving"`
	Exposed     []Exposure `json:"exposed"`
	Refused     int        `json:"refused_ops"`
	// Removals are the changes on the line that removed devices (removes and takeovers), oldest first.
	Removals []Removal `json:"removals"`
}

// Removal is one change that removed devices: the rotation list is taken once per removal.
type Removal struct {
	Change  string   `json:"change"`
	Devices []string `json:"devices"`
}

// removals lists the changes on the line that removed devices, with the devices each removed.
func removals(res membership.Resolution) []Removal {
	out := []Removal{}
	for i, c := range res.Line {
		if i == 0 || c.Kind != membership.Remove && c.Kind != membership.Takeover {
			continue
		}
		r := Removal{Change: c.Hash()}
		for _, p := range c.Removed[len(res.Line[i-1].Removed):] {
			r.Devices = append(r.Devices, p.Device)
		}
		out = append(out, r)
	}
	return out
}

func (e *Engine) Status(ctx context.Context) (Status, error) {
	cfg, err := e.config(ctx)
	if err != nil {
		return Status{}, err
	}
	res, err := e.resolution(ctx, cfg)
	if err != nil {
		return Status{}, err
	}
	id, err := e.identity(ctx)
	if err != nil {
		return Status{}, err
	}
	head := res.Head()
	st := Status{Group: cfg.Group, Device: id.device.ID, Mailbox: cfg.Location, Membership: head.Seq, Epoch: head.Epoch,
		Takeovers: head.Takeover, Halted: res.Halt != nil, Removed: []string{}, Misbehaving: []string{}, Exposed: []Exposure{}, Removals: removals(res)}
	st.Role = roleOf(head, id.device.ID, cfg)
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
