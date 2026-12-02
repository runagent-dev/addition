package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
)

// ConflictClaim is one record claiming a conflicted alias or identity root: the one holding it, or one kept
// aside. It names the account or client a person picks between, never a secret.
type ConflictClaim struct {
	Kind     string `json:"kind"`
	Provider string `json:"provider"`
	Alias    string `json:"alias,omitempty"`
	RecordID string `json:"record"`
	Holder   bool   `json:"holder"`
	Identity string `json:"identity,omitempty"`
	Subject  string `json:"subject,omitempty"`
	ClientID string `json:"client_id,omitempty"`
}

// ErrNotAClaimant is a pick naming a record that does not claim the alias or root.
var ErrNotAClaimant = errors.New("that record does not claim this alias or client")

// ConflictClaims lists, for every conflicted alias and root, its holder and the records kept aside.
func (o ops) ConflictClaims(ctx context.Context) ([]ConflictClaim, error) {
	conflicts, err := o.conflicts(ctx)
	if err != nil {
		return nil, err
	}
	var out []ConflictClaim
	held := map[string]bool{}
	for _, c := range conflicts {
		key := c.Kind + "\x00" + c.Provider + "\x00" + c.Alias
		if !held[key] {
			held[key] = true
			holder, found, err := o.holderClaim(ctx, c)
			if err != nil {
				return nil, err
			}
			if found {
				out = append(out, holder)
			}
		}
		claim := ConflictClaim{Kind: c.Kind, Provider: c.Provider, Alias: c.Alias, RecordID: c.RecordID}
		if c.Kind == ConflictClient {
			var f ClientFields
			_ = json.Unmarshal(c.fields, &f)
			claim.ClientID = f.ClientID
		} else {
			var f ConnectionFields
			_ = json.Unmarshal(c.fields, &f)
			claim.Identity, claim.Subject = f.Identity, f.Subject
		}
		out = append(out, claim)
	}
	return out, nil
}

func (o ops) holderClaim(ctx context.Context, c Conflict) (ConflictClaim, bool, error) {
	claim := ConflictClaim{Kind: c.Kind, Provider: c.Provider, Alias: c.Alias, Holder: true}
	if c.Kind == ConflictClient {
		client, err := o.GetOAuthClient(ctx, c.Provider)
		if errors.Is(err, ErrNotFound) {
			return claim, false, nil
		}
		claim.RecordID, claim.ClientID = client.RecordID, client.ClientID
		return claim, err == nil, err
	}
	acct, err := o.GetAccount(ctx, c.Provider, c.Alias)
	if errors.Is(err, ErrNotFound) {
		return claim, false, nil
	}
	claim.RecordID, claim.Identity, claim.Subject = acct.RecordID, acct.Identity, acct.Subject
	return claim, err == nil, err
}

// PickAlias settles an alias conflict for good: every claimant of provider:alias except keep is removed,
// by a tombstone that syncs, so every device ends with keep.
func (t *Tx) PickAlias(ctx context.Context, provider, alias, keep string) error {
	claims, err := t.claimsOf(ctx, ConflictAlias, provider, alias)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(claims, func(c ConflictClaim) bool { return c.RecordID == keep }) {
		return ErrNotAClaimant
	}
	author, err := t.deviceID(ctx)
	if err != nil {
		return err
	}
	var appended []Op
	for _, c := range claims {
		if c.RecordID == keep {
			continue
		}
		op, err := t.appendLocalOp(ctx, author, c.RecordID, OpTombstone, TombstoneFields{Provider: provider, Alias: alias})
		if err != nil {
			return err
		}
		appended = append(appended, op)
	}
	return t.applyOps(ctx, appended)
}

// PickClient settles a client conflict for root: every other line adopts the kept client (its exact id and
// secret), which clears each conflict as derivation defines.
func (t *Tx) PickClient(ctx context.Context, root, keep string) error {
	claims, err := t.claimsOf(ctx, ConflictClient, root, "")
	if err != nil {
		return err
	}
	conflicts, err := t.conflicts(ctx)
	if err != nil {
		return err
	}
	kept := slices.IndexFunc(claims, func(c ConflictClaim) bool { return c.RecordID == keep })
	if kept < 0 {
		return ErrNotAClaimant
	}
	current, err := t.GetOAuthClient(ctx, root)
	if err != nil {
		return err
	}
	fields := ClientFields{Root: root, ClientID: current.ClientID, ClientSecret: current.ClientSecret}
	if !claims[kept].Holder {
		i := slices.IndexFunc(conflicts, func(c Conflict) bool { return c.Kind == ConflictClient && c.RecordID == keep })
		var lost ClientFields
		if i < 0 || json.Unmarshal(conflicts[i].fields, &lost) != nil {
			return fmt.Errorf("%w: a client conflict is malformed", ErrCorrupt)
		}
		fields.ClientID, fields.ClientSecret = lost.ClientID, lost.ClientSecret
	}
	author, err := t.deviceID(ctx)
	if err != nil {
		return err
	}
	var appended []Op
	for _, c := range claims { // the holder comes first, so a kept loser's client takes the root before the rest adopt it
		if c.RecordID == keep {
			continue
		}
		adopt := fields
		adopt.Replaces = c.RecordID
		op, err := t.appendLocalOp(ctx, author, newUUID(), OpClient, adopt)
		if err != nil {
			return err
		}
		appended = append(appended, op)
	}
	return t.applyOps(ctx, appended)
}

func (o ops) claimsOf(ctx context.Context, kind, provider, alias string) ([]ConflictClaim, error) {
	all, err := o.ConflictClaims(ctx)
	if err != nil {
		return nil, err
	}
	var out []ConflictClaim
	for _, c := range all {
		if c.Kind == kind && c.Provider == provider && c.Alias == alias {
			out = append(out, c)
		}
	}
	if len(out) == 0 {
		return nil, ErrNotFound
	}
	return out, nil
}

// ClientHistoryEntry is one OAuth client the group ever held for a root: its client id, never its secret.
type ClientHistoryEntry struct {
	Root     string `json:"root"`
	ClientID string `json:"client_id"`
	// Records are the client records that set it, one per add.
	Records []string `json:"records"`
	Current bool     `json:"current"`
}

// ClientHistory lists every OAuth client the op log ever set, the current one of each root marked.
func (o ops) ClientHistory(ctx context.Context) ([]ClientHistoryEntry, error) {
	all, err := o.loadOps(ctx)
	if err != nil {
		return nil, err
	}
	current, err := o.ListOAuthClients(ctx)
	if err != nil {
		return nil, err
	}
	var out []ClientHistoryEntry
	for _, op := range all {
		if op.Body.Kind != OpClient {
			continue
		}
		var f ClientFields
		if json.Unmarshal(op.Body.Fields, &f) != nil {
			continue
		}
		if i := slices.IndexFunc(out, func(e ClientHistoryEntry) bool { return e.Root == f.Root && e.ClientID == f.ClientID }); i >= 0 {
			if !slices.Contains(out[i].Records, op.Body.Record) {
				out[i].Records = append(out[i].Records, op.Body.Record)
			}
			continue
		}
		isCurrent := slices.ContainsFunc(current, func(c OAuthClient) bool { return c.Provider == f.Root && c.ClientID == f.ClientID })
		out = append(out, ClientHistoryEntry{Root: f.Root, ClientID: f.ClientID, Records: []string{op.Body.Record}, Current: isCurrent})
	}
	return out, nil
}
