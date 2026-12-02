package vault

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// A group is the merge state of everything one record's resolution depends on: every account record that
// ever claimed an alias, an identity root's client puts, or a provider's default. A new op changes only
// the groups it touches, and only those are re-resolved.

func aliasGroup(provider, alias string) string { return "alias\x00" + provider + "\x00" + alias }
func orphanGroup(record string) string         { return "orphan\x00" + record }
func clientGroup(root string) string           { return "client\x00" + root }
func defaultGroup(provider string) string      { return "default\x00" + provider }

// groupKey names a group in the clear by a keyed hash, so no provider or alias is plain.
func (o ops) groupKey(name string) string {
	sub := hmac.New(sha256.New, o.key[:])
	sub.Write([]byte("addn-sync-group-key/v1\x00" + o.vaultID))
	mac := hmac.New(sha256.New, sub.Sum(nil))
	mac.Write([]byte(name))
	return hex.EncodeToString(mac.Sum(nil))
}

func groupSlot(key string) slot { return slot{"sync_groups", key, "body_encrypted"} }

type groupBody struct {
	Name     string                 `json:"name"`
	Accounts map[string]*accountOps `json:"accounts,omitempty"`
	Client   *clientOps             `json:"client,omitempty"`
	Default  *defaultOp             `json:"default,omitempty"`
}

// groupLoader gathers whole groups into one Replica, each at most once.
type groupLoader struct {
	o      ops
	r      *Replica
	keys   map[string]bool
	names  map[string]bool
	byName map[string]string // name → key of every group loaded or written
}

func (o ops) newGroupLoader() *groupLoader {
	r := &Replica{}
	r.init()
	return &groupLoader{o: o, r: r, keys: map[string]bool{}, names: map[string]bool{}, byName: map[string]string{}}
}

func (l *groupLoader) loadName(ctx context.Context, name string) error {
	if l.names[name] {
		return nil
	}
	l.names[name] = true
	return l.loadKey(ctx, l.o.groupKey(name))
}

func (l *groupLoader) loadKey(ctx context.Context, key string) error {
	if l.keys[key] {
		return nil
	}
	l.keys[key] = true
	var sealed string
	err := l.o.q.QueryRowContext(ctx, `SELECT body_encrypted FROM sync_groups WHERE group_key = ?`, key).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	plain, err := l.o.open(groupSlot(key), sealed)
	if err != nil {
		return err
	}
	var body groupBody
	if err := json.Unmarshal([]byte(plain), &body); err != nil {
		return fmt.Errorf("%w: a sync group is malformed", ErrCorrupt)
	}
	l.names[body.Name] = true
	for record, a := range body.Accounts {
		if a.Status == nil {
			a.Status = map[string]statusOp{}
		}
		l.r.mergeAccount(record, a)
	}
	if body.Client != nil {
		for _, put := range body.Client.Puts {
			l.r.mergeClientPut(body.Client.Root, put)
		}
	}
	if d := body.Default; d != nil {
		if cur, ok := l.r.defaults[d.Provider]; !ok || cur.At.less(d.At) {
			l.r.defaults[d.Provider] = d
		}
	}
	return nil
}

// loadRecordGroup loads the group that holds record, reporting whether it has one.
func (l *groupLoader) loadRecordGroup(ctx context.Context, record string) (bool, error) {
	var key string
	err := l.o.q.QueryRowContext(ctx, `SELECT group_key FROM sync_record_groups WHERE record_id = ?`, record).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, l.loadKey(ctx, key)
}

func (r *Replica) mergeAccount(record string, b *accountOps) {
	a, ok := r.accounts[record]
	if !ok {
		r.accounts[record] = b
		return
	}
	if b.Created != nil && (a.Created == nil || b.Created.less(*a.Created)) {
		a.Created = b.Created
	}
	if b.Latest != nil && (a.Latest == nil || a.Latest.At.less(b.Latest.At)) {
		a.Latest = b.Latest
	}
	if b.Tombstone != nil && (a.Tombstone == nil || a.Tombstone.less(*b.Tombstone)) {
		a.Tombstone, a.TombAlias = b.Tombstone, b.TombAlias
	}
	for id, s := range b.Status {
		if cur, ok := a.Status[id]; !ok || cur.At.less(s.At) {
			a.Status[id] = s
		}
	}
}

func (r *Replica) mergeClientPut(root string, put clientPut) {
	c, ok := r.clients[root]
	if !ok {
		c = &clientOps{Root: root}
		r.clients[root] = c
	}
	for _, p := range c.Puts {
		if p.At == put.At {
			return
		}
	}
	c.Puts = append(c.Puts, put)
}

// applyOps applies new ops to the groups they touch and re-resolves those groups' rows and conflicts.
func (o ops) applyOps(ctx context.Context, newOps []Op) error {
	if len(newOps) == 0 {
		return nil
	}
	l := o.newGroupLoader()
	for _, op := range newOps {
		if err := l.loadFor(ctx, op); err != nil {
			return err
		}
	}
	for _, op := range newOps {
		l.r.Apply(op)
	}
	providers := map[string]bool{}
	for name := range l.names {
		if kind, rest, _ := strings.Cut(name, "\x00"); kind == "alias" || kind == "default" {
			provider, _, _ := strings.Cut(rest, "\x00")
			providers[provider] = true
		}
	}
	for provider := range providers {
		if err := l.loadName(ctx, defaultGroup(provider)); err != nil {
			return err
		}
		if d, ok := l.r.defaults[provider]; ok && l.r.accounts[d.Account] == nil {
			if _, err := l.loadRecordGroup(ctx, d.Account); err != nil {
				return err
			}
		}
	}
	sc, err := o.saveReplica(ctx, l.r, l.names)
	if err != nil {
		return err
	}
	return o.materialize(ctx, l.r.State(), sc)
}

// loadFor loads every group op's application or resolution depends on.
func (l *groupLoader) loadFor(ctx context.Context, op Op) error {
	record := op.Body.Record
	switch op.Body.Kind {
	case OpConnection:
		var f ConnectionFields
		if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
			return err
		}
		if err := l.loadName(ctx, aliasGroup(f.Provider, f.Alias)); err != nil {
			return err
		}
		_, err := l.loadRecordGroup(ctx, record)
		return err
	case OpStatus:
		found, err := l.loadRecordGroup(ctx, record)
		if err != nil || found {
			return err
		}
		return l.loadName(ctx, orphanGroup(record))
	case OpTombstone:
		var f TombstoneFields
		if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
			return err
		}
		if err := l.loadName(ctx, aliasGroup(f.Provider, f.Alias)); err != nil {
			return err
		}
		if found, err := l.loadRecordGroup(ctx, record); err != nil || found {
			return err
		}
		return l.loadName(ctx, orphanGroup(record))
	case OpClient:
		var f ClientFields
		if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
			return err
		}
		return l.loadName(ctx, clientGroup(f.Root))
	case OpDefault:
		var f DefaultFields
		if err := json.Unmarshal(op.Body.Fields, &f); err != nil {
			return err
		}
		if err := l.loadName(ctx, defaultGroup(f.Provider)); err != nil {
			return err
		}
		_, err := l.loadRecordGroup(ctx, f.Account)
		return err
	}
	return nil
}

// saveReplica writes r back as groups, deleting loaded groups left empty, and returns the scope they cover.
func (o ops) saveReplica(ctx context.Context, r *Replica, loaded map[string]bool) (scope, error) {
	bodies := map[string]*groupBody{}
	body := func(name string) *groupBody {
		b, ok := bodies[name]
		if !ok {
			b = &groupBody{Name: name}
			bodies[name] = b
		}
		return b
	}
	for record, a := range r.accounts {
		name := orphanGroup(record)
		if key, ok := a.aliasOf(); ok {
			name = aliasGroup(key[0], key[1])
		}
		b := body(name)
		if b.Accounts == nil {
			b.Accounts = map[string]*accountOps{}
		}
		b.Accounts[record] = a
		if _, err := o.q.ExecContext(ctx, `INSERT INTO sync_record_groups (record_id, group_key) VALUES (?, ?)
			ON CONFLICT (record_id) DO UPDATE SET group_key = excluded.group_key`, record, o.groupKey(name)); err != nil {
			return scope{}, err
		}
	}
	for root, c := range r.clients {
		body(clientGroup(root)).Client = c
	}
	for provider, d := range r.defaults {
		body(defaultGroup(provider)).Default = d
	}
	sc := scope{records: map[string]bool{}, aliases: map[[2]string]bool{}, roots: map[string]bool{}, defaults: map[string]bool{}, conflictKeys: map[string]bool{}}
	for record := range r.accounts {
		sc.records[record] = true
	}
	names := map[string]bool{}
	for name := range loaded {
		names[name] = true
	}
	for name := range bodies {
		names[name] = true
	}
	for name := range names {
		key := o.groupKey(name)
		kind, rest, _ := strings.Cut(name, "\x00")
		switch kind {
		case "alias":
			provider, alias, _ := strings.Cut(rest, "\x00")
			sc.aliases[[2]string{provider, alias}] = true
			sc.conflictKeys[key] = true
		case "client":
			sc.roots[rest] = true
			sc.conflictKeys[key] = true
		case "default":
			sc.defaults[rest] = true
		}
		b, ok := bodies[name]
		if !ok {
			if _, err := o.q.ExecContext(ctx, `DELETE FROM sync_groups WHERE group_key = ?`, key); err != nil {
				return scope{}, err
			}
			continue
		}
		data, err := json.Marshal(b)
		if err != nil {
			return scope{}, err
		}
		sealed, err := o.seal(groupSlot(key), string(data))
		if err != nil {
			return scope{}, err
		}
		if _, err := o.q.ExecContext(ctx, `INSERT INTO sync_groups (group_key, body_encrypted) VALUES (?, ?)
			ON CONFLICT (group_key) DO UPDATE SET body_encrypted = excluded.body_encrypted`, key, sealed); err != nil {
			return scope{}, err
		}
	}
	return sc, nil
}
