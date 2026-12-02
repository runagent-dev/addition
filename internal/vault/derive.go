package vault

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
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
	HLC    HLC    `json:"hlc"`
	Origin string `json:"origin"`
	// Tie decides between different ops a misbehaving device gave one time; honest ones never need it.
	Tie string `json:"tie"`
}

func positionOf(op Op) position {
	sum := sha256.Sum256([]byte(string(op.Body.Kind) + "\x00" + op.Body.Record + "\x00" + string(op.Body.Fields)))
	return position{HLC: op.Body.HLC, Origin: op.Body.Origin, Tie: hex.EncodeToString(sum[:])}
}

func (p position) less(q position) bool {
	if p.HLC != q.HLC {
		return p.HLC.Less(q.HLC)
	}
	if p.Origin != q.Origin {
		return p.Origin < q.Origin
	}
	return p.Tie < q.Tie
}

// Replica accumulates ops in any order, any number of times, and always derives the same State from
// the same set: every accumulator keeps a maximum, a minimum or a set. Its parts serialise, so a vault
// keeps them per group and applies new ops to the groups they touch.
type Replica struct {
	accounts map[string]*accountOps
	clients  map[string]*clientOps
	defaults map[string]*defaultOp
}

type accountOps struct {
	Created   *position           `json:"created,omitempty"`
	Latest    *connectionOp       `json:"latest,omitempty"`
	Tombstone *position           `json:"tombstone,omitempty"`
	TombAlias [2]string           `json:"tomb_alias"`
	Status    map[string]statusOp `json:"status,omitempty"` // connection id → latest status judged on it
}

type connectionOp struct {
	At     position         `json:"at"`
	Fields ConnectionFields `json:"fields"`
	Raw    json.RawMessage  `json:"raw"`
}

type statusOp struct {
	At     position `json:"at"`
	Status string   `json:"status"`
}

type clientOps struct {
	Root string      `json:"root"`
	Puts []clientPut `json:"puts"`
}

type clientPut struct {
	At     position        `json:"at"`
	Record string          `json:"record"`
	Fields ClientFields    `json:"fields"`
	Raw    json.RawMessage `json:"raw"`
}

type defaultOp struct {
	Provider string   `json:"provider"`
	At       position `json:"at"`
	Account  string   `json:"account"`
}

func (r *Replica) init() {
	if r.accounts == nil {
		r.accounts, r.clients, r.defaults = map[string]*accountOps{}, map[string]*clientOps{}, map[string]*defaultOp{}
	}
}

// Apply adds op in its canonical encoding; an op that fails validation is ignored.
func (r *Replica) Apply(op Op) {
	op, err := canonicalOp(op)
	if err != nil {
		return
	}
	r.init()
	at := positionOf(op)
	switch op.Body.Kind {
	case OpConnection:
		var f ConnectionFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		a := r.account(op.Body.Record)
		if a.Created == nil || at.less(*a.Created) {
			a.Created = &at
		}
		if a.Latest == nil || a.Latest.At.less(at) {
			a.Latest = &connectionOp{At: at, Fields: f, Raw: op.Body.Fields}
		}
	case OpStatus:
		var f StatusFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		a := r.account(op.Body.Record)
		if s, ok := a.Status[f.ConnectionID]; !ok || s.At.less(at) {
			a.Status[f.ConnectionID] = statusOp{At: at, Status: f.Status}
		}
	case OpTombstone:
		var f TombstoneFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		a := r.account(op.Body.Record)
		if a.Tombstone == nil || a.Tombstone.less(at) {
			a.Tombstone, a.TombAlias = &at, [2]string{f.Provider, f.Alias}
		}
	case OpClient:
		var f ClientFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		c, ok := r.clients[f.Root]
		if !ok {
			c = &clientOps{Root: f.Root}
			r.clients[f.Root] = c
		}
		if !slices.ContainsFunc(c.Puts, func(p clientPut) bool { return p.At == at }) {
			c.Puts = append(c.Puts, clientPut{At: at, Record: op.Body.Record, Fields: f, Raw: op.Body.Fields})
		}
	case OpDefault:
		var f DefaultFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			return
		}
		if d, ok := r.defaults[f.Provider]; !ok || d.At.less(at) {
			r.defaults[f.Provider] = &defaultOp{Provider: f.Provider, At: at, Account: f.Account}
		}
	}
}

func (r *Replica) account(record string) *accountOps {
	a, ok := r.accounts[record]
	if !ok {
		a = &accountOps{Status: map[string]statusOp{}}
		r.accounts[record] = a
	}
	return a
}

// aliasOf is the provider and alias the record's ops give it, if any: its latest connection's, else its tombstone's.
func (a *accountOps) aliasOf() ([2]string, bool) {
	if a.Latest != nil {
		return [2]string{a.Latest.Fields.Provider, a.Latest.Fields.Alias}, true
	}
	if a.Tombstone != nil {
		return a.TombAlias, true
	}
	return [2]string{}, false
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
		if a.Tombstone != nil {
			st.Tombstones[record] = a.Tombstone.HLC
		}
		if a.Latest == nil || a.Tombstone != nil && !a.Tombstone.less(a.Latest.At) {
			continue
		}
		fields := a.Latest.Fields
		if s, ok := a.Status[fields.ConnectionID]; ok && a.Latest.At.less(s.At) {
			fields.Status = s.Status
		}
		key := [2]string{fields.Provider, fields.Alias}
		byAlias[key] = append(byAlias[key], candidate{created: *a.Created, record: AccountRecord{RecordID: record, ConnectionFields: fields}, raw: a.Latest.Raw})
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
	for root, c := range r.clients {
		winner, lost := resolveClients(c.Puts)
		st.Clients[root] = winner
		for _, put := range lost {
			st.Conflicts = append(st.Conflicts, Conflict{Kind: ConflictClient, RecordID: put.Record, Provider: root, fields: put.Raw})
		}
	}
	for provider, d := range r.defaults {
		if a, ok := st.Accounts[d.Account]; ok && a.Provider == provider {
			st.Defaults[provider] = a.Alias
		}
	}
	sortConflicts(st.Conflicts)
	return st
}

func sortConflicts(conflicts []Conflict) {
	sort.Slice(conflicts, func(i, j int) bool {
		x, y := conflicts[i], conflicts[j]
		if x.Kind != y.Kind || x.Provider != y.Provider || x.Alias != y.Alias {
			return x.Kind+"\x00"+x.Provider+"\x00"+x.Alias < y.Kind+"\x00"+y.Provider+"\x00"+y.Alias
		}
		return x.RecordID < y.RecordID
	})
}

// resolveClients walks a root's client puts in merge order. A put that replaced the current client, or
// sets the same client again, takes over; one that replaced something else was made without seeing
// the current one and is kept as a conflict, unless a later put of its own line replaced it. Whichever
// line adopts the other's exact client, the conflict clears.
func resolveClients(puts []clientPut) (ClientRecord, []clientPut) {
	order := slices.Clone(puts)
	sort.Slice(order, func(i, j int) bool { return order[i].At.less(order[j].At) })
	var current *clientPut
	currentIDs := map[string]bool{}
	lost := map[string]clientPut{}
	for _, put := range order {
		switch {
		case current == nil || currentIDs[put.Fields.Replaces] || currentIDs[put.Record]:
		case sameClient(*current, put):
			delete(lost, put.Fields.Replaces)
			currentIDs[put.Record] = true
			continue
		default:
			delete(lost, put.Fields.Replaces)
			lost[put.Record] = put
			continue
		}
		if current == nil || !sameClient(*current, put) {
			currentIDs = map[string]bool{}
		}
		current = &put
		currentIDs[put.Record] = true
		for record, p := range lost {
			if sameClient(p, put) { // the winning line adopted this loser's client: resolved for good
				delete(lost, record)
			}
		}
	}
	out := make([]clientPut, 0, len(lost))
	for _, put := range lost {
		out = append(out, put)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Record < out[j].Record })
	return ClientRecord{RecordID: current.Record, ClientFields: current.Fields}, out
}

func sameClient(a, b clientPut) bool {
	return a.Fields.ClientID == b.Fields.ClientID && a.Fields.ClientSecret == b.Fields.ClientSecret
}
