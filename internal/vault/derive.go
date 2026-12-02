package vault

import (
	"encoding/json"
	"sort"
)

// State is the synced content of a vault, derived from a set of ops alone. Ops apply in HLC order,
// ties broken by their original author; the last write wins per record, except where a conflict is kept.
type State struct {
	// Clients maps an identity root to its OAuth client.
	Clients map[string]ClientRecord
	// Accounts maps a record id to a live account that holds its alias.
	Accounts map[string]AccountRecord
	// Defaults maps a provider to its default alias.
	Defaults map[string]string
	// Tombstones maps a removed account's record id to the time of its removal; they are kept for good.
	Tombstones map[string]HLC
	// Conflicts are records that lost an alias or a client to an earlier one, ordered for display.
	Conflicts []Conflict
}

type ClientRecord struct {
	RecordID string
	ClientFields
}

type AccountRecord struct {
	RecordID string
	ConnectionFields
}

const (
	ConflictAlias  = "alias"
	ConflictClient = "client"
)

// Conflict is a record kept aside because another device's took its alias (Kind alias, Provider and
// Alias) or its identity root's client (Kind client, Provider is the root).
type Conflict struct {
	Kind     string
	RecordID string
	Provider string
	Alias    string
	// fields is the losing record's last op fields, so a person can still pick it.
	fields json.RawMessage
}

// position is where an op falls in the merge order.
type position struct {
	hlc    HLC
	origin string
	// tie decides between different ops a misbehaving device gave one time; honest ones never need it.
	tie string
}

func positionOf(op Op) position {
	return position{hlc: op.Body.HLC, origin: op.Body.Origin, tie: string(op.Body.Kind) + "\x00" + op.Body.Record + "\x00" + string(op.Body.Fields)}
}

func (p position) less(q position) bool {
	if p.hlc != q.hlc {
		return p.hlc.Less(q.hlc)
	}
	if p.origin != q.origin {
		return p.origin < q.origin
	}
	return p.tie < q.tie
}

// Replica accumulates ops in any order, any number of times, and always derives the same State from
// the same set: every accumulator keeps a maximum, a minimum or a set.
type Replica struct {
	accounts map[string]*accountOps
	clients  map[string]map[position]clientPut
	defaults map[string]defaultOp
}

type accountOps struct {
	created     position
	latest      *connectionOp
	tombstone   *position
	statusByRun map[string]statusOp // connection id → latest status judged on it
}

type connectionOp struct {
	at     position
	fields ConnectionFields
	raw    json.RawMessage
}

type statusOp struct {
	at     position
	status string
}

type clientPut struct {
	record string
	fields ClientFields
	raw    json.RawMessage
}

type defaultOp struct {
	at      position
	account string
}

// Apply adds op; an op it cannot read is ignored, as one from a newer binary would be.
func (r *Replica) Apply(op Op) {
	if op.Body.Version != OpVersion {
		return
	}
	if r.accounts == nil {
		r.accounts, r.clients, r.defaults = map[string]*accountOps{}, map[string]map[position]clientPut{}, map[string]defaultOp{}
	}
	at := positionOf(op)
	switch op.Body.Kind {
	case OpConnection:
		var f ConnectionFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		a := r.account(op.Body.Record, at)
		if at.less(a.created) {
			a.created = at
		}
		if a.latest == nil || a.latest.at.less(at) {
			a.latest = &connectionOp{at: at, fields: f, raw: op.Body.Fields}
		}
	case OpStatus:
		var f StatusFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		a := r.account(op.Body.Record, at)
		if s, ok := a.statusByRun[f.ConnectionID]; !ok || s.at.less(at) {
			a.statusByRun[f.ConnectionID] = statusOp{at: at, status: f.Status}
		}
	case OpTombstone:
		a := r.account(op.Body.Record, at)
		if a.tombstone == nil || a.tombstone.less(at) {
			a.tombstone = &at
		}
	case OpClient:
		var f ClientFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		if r.clients[f.Root] == nil {
			r.clients[f.Root] = map[position]clientPut{}
		}
		r.clients[f.Root][at] = clientPut{record: op.Body.Record, fields: f, raw: op.Body.Fields}
	case OpDefault:
		var f DefaultFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		if d, ok := r.defaults[f.Provider]; !ok || d.at.less(at) {
			r.defaults[f.Provider] = defaultOp{at: at, account: f.Account}
		}
	}
}

// account returns the record's accumulator; at seeds its creation time, which only connection ops lower.
func (r *Replica) account(record string, at position) *accountOps {
	a, ok := r.accounts[record]
	if !ok {
		a = &accountOps{created: position{hlc: HLC{Wall: 1<<63 - 1}}, statusByRun: map[string]statusOp{}}
		r.accounts[record] = a
	}
	return a
}

// Derive is the State of a set of ops.
func Derive(ops []Op) State {
	var r Replica
	for _, op := range ops {
		r.Apply(op)
	}
	return r.State()
}

// State resolves the accumulated ops: each account's last write, alias and client conflicts, defaults.
func (r *Replica) State() State {
	st := State{Clients: map[string]ClientRecord{}, Accounts: map[string]AccountRecord{}, Defaults: map[string]string{}, Tombstones: map[string]HLC{}}
	type candidate struct {
		created position
		record  AccountRecord
		raw     json.RawMessage
	}
	byAlias := map[[2]string][]candidate{}
	for record, a := range r.accounts {
		if a.tombstone != nil {
			st.Tombstones[record] = a.tombstone.hlc
		}
		if a.latest == nil || a.tombstone != nil && !a.tombstone.less(a.latest.at) {
			continue
		}
		fields := a.latest.fields
		if s, ok := a.statusByRun[fields.ConnectionID]; ok && a.latest.at.less(s.at) {
			fields.Status = s.status
		}
		key := [2]string{fields.Provider, fields.Alias}
		byAlias[key] = append(byAlias[key], candidate{created: a.created, record: AccountRecord{RecordID: record, ConnectionFields: fields}, raw: a.latest.raw})
	}
	for key, candidates := range byAlias {
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].created != candidates[j].created {
				return candidates[i].created.less(candidates[j].created)
			}
			return candidates[i].record.RecordID < candidates[j].record.RecordID
		})
		st.Accounts[candidates[0].record.RecordID] = candidates[0].record
		for _, lost := range candidates[1:] {
			st.Conflicts = append(st.Conflicts, Conflict{Kind: ConflictAlias, RecordID: lost.record.RecordID, Provider: key[0], Alias: key[1], fields: lost.raw})
		}
	}
	for root, puts := range r.clients {
		winner, lost := resolveClients(puts)
		st.Clients[root] = winner
		for _, put := range lost {
			st.Conflicts = append(st.Conflicts, Conflict{Kind: ConflictClient, RecordID: put.record, Provider: root, fields: put.raw})
		}
	}
	for provider, d := range r.defaults {
		if a, ok := st.Accounts[d.account]; ok && a.Provider == provider {
			st.Defaults[provider] = a.Alias
		}
	}
	sort.Slice(st.Conflicts, func(i, j int) bool {
		x, y := st.Conflicts[i], st.Conflicts[j]
		if x.Kind != y.Kind || x.Provider != y.Provider || x.Alias != y.Alias {
			return x.Kind+"\x00"+x.Provider+"\x00"+x.Alias < y.Kind+"\x00"+y.Provider+"\x00"+y.Alias
		}
		return x.RecordID < y.RecordID
	})
	return st
}

// resolveClients walks a root's client puts in merge order. A put that replaced the current client, or
// sets the same client again, takes over; one that replaced something else was made without seeing
// the current one and is kept as a conflict, unless a later put of its own line replaced it.
func resolveClients(puts map[position]clientPut) (ClientRecord, []clientPut) {
	order := make([]position, 0, len(puts))
	for at := range puts {
		order = append(order, at)
	}
	sort.Slice(order, func(i, j int) bool { return order[i].less(order[j]) })
	var current *clientPut
	currentIDs := map[string]bool{}
	lost := map[string]clientPut{}
	for _, at := range order {
		put := puts[at]
		switch {
		case current == nil || currentIDs[put.fields.Replaces] || currentIDs[put.record]:
		case put.fields.ClientID == current.fields.ClientID && put.fields.ClientSecret == current.fields.ClientSecret:
			currentIDs[put.record] = true
			continue
		default:
			delete(lost, put.fields.Replaces)
			lost[put.record] = put
			continue
		}
		if current == nil || !sameClient(*current, put) {
			currentIDs = map[string]bool{}
		}
		current = &put
		currentIDs[put.record] = true
	}
	out := make([]clientPut, 0, len(lost))
	for _, put := range lost {
		out = append(out, put)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].record < out[j].record })
	return ClientRecord{RecordID: current.record, ClientFields: current.fields}, out
}

func sameClient(a, b clientPut) bool {
	return a.fields.ClientID == b.fields.ClientID && a.fields.ClientSecret == b.fields.ClientSecret
}
