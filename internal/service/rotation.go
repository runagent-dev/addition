package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// Rotation actions: what a step of the §5.4 list asks, and so what `sync rotate` can do for the person.
const (
	// ActionRevoke revokes the token by API, where the provider revokes token by token, then reconnects.
	ActionRevoke = "revoke-and-reconnect"
	// ActionRevokeGrant revokes the whole grant by API with its siblings, then reconnects each.
	ActionRevokeGrant = "revoke-grant-and-reconnect"
	// ActionRevokeOnPage sends the person to the app-access page (no revoke endpoint for the token held, or
	// a token kept on the removed device), then reconnects.
	ActionRevokeOnPage = "revoke-on-page-and-reconnect"
	// ActionRotateToken sends the person to the token page, then connects the new token.
	ActionRotateToken = "rotate-token-and-reconnect"
	// ActionRevokeAppAccess revokes an app's access wholesale on the provider's page: the credential is gone here.
	ActionRevokeAppAccess = "revoke-app-access"
	// ActionDeleteTokens deletes every token ever connected on the provider's token page.
	ActionDeleteTokens = "delete-tokens"
	// ActionRotateClientSecret rotates an OAuth client's secret in the provider's console, then adds the new one.
	ActionRotateClientSecret = "rotate-client-secret"
	// ActionRevokeOldHomeToken revokes by API the refresh token this device kept before the account's home moved.
	ActionRevokeOldHomeToken = "revoke-old-home-token"
	// ActionReconnect reconnects an account a revocation signed out that no list named.
	ActionReconnect = "reconnect"
)

// Rotation states an item moves through on this device; it never goes back.
const (
	rotationPending  = "pending"
	rotationRevoking = "revoking"
	rotationRevoked  = "revoked"
	rotationDone     = "done"
)

var rotationRank = map[string]int{rotationPending: 0, rotationRevoking: 1, rotationRevoked: 2, rotationDone: 3}

// ExposureStep is one entry of the §5.4 list: something a removed device could have read, and what to do.
type ExposureStep struct {
	Account  string `json:"account,omitempty"`
	Client   string `json:"client,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Identity string `json:"identity,omitempty"`
	Stored   bool   `json:"stored"`
	Action   string `json:"action"`
	URL      string `json:"url,omitempty"`
	Step     string `json:"step"`
	// target is what the step acts on, for the walk-through.
	target rotationTarget
}

// rotationTarget names what a step acts on: one connection of an account, one client of a root, or one
// superseded token. Key is the item's identity: an account's (record, connection), a client's (root, client id).
type rotationTarget struct {
	Key        string             `json:"key"`
	Provider   string             `json:"provider,omitempty"`
	Alias      string             `json:"alias,omitempty"`
	Kind       string             `json:"kind,omitempty"`
	Record     string             `json:"record,omitempty"`
	Connection string             `json:"connection,omitempty"`
	ClientOps  []syncengine.OpRef `json:"client_ops,omitempty"`
	// ClientSecrets fingerprint every secret the item's client ops set: the evidence the item is judged on,
	// kept with it, so it holds after the ops leave the log (a move retires them).
	ClientSecrets []string               `json:"client_secrets,omitempty"`
	Home          bool                   `json:"home,omitempty"`
	Revoking      []revokingConnectionID `json:"revoking,omitempty"`
	// Sent records that the provider confirmed this item's revocation, before revoked is committed.
	Sent bool `json:"sent,omitempty"`
	// HadRefresh records that the revoked credential had a refresh token: its reconnect must bring a new one.
	HadRefresh bool `json:"had_refresh,omitempty"`
	// Attempt names the revocation attempt in flight, whose lock lives while the item is revoking.
	Attempt string `json:"attempt,omitempty"`
}

// revokingConnectionID is a connection a revocation in flight reaches: the item's own or a grant sibling's.
// Verified is false for a sibling stamped by another client, which the grant may not reach.
type revokingConnectionID struct {
	Account    string `json:"account"`
	Record     string `json:"record"`
	Connection string `json:"connection"`
	Verified   bool   `json:"verified"`
	HadRefresh bool   `json:"had_refresh,omitempty"`
}

func accountKey(record, connection string) string {
	return "account\x00" + record + "\x00" + connection
}
func clientKey(root, clientID string) string { return "client\x00" + root + "\x00" + clientID }

func appAccessPage(p *catalog.Provider) string {
	if p == nil {
		return ""
	}
	return p.Rotation.AppAccessURL
}

func tokenPage(p *catalog.Provider) string {
	switch {
	case p == nil:
		return ""
	case p.Rotation.TokenPageURL != "":
		return p.Rotation.TokenPageURL
	case p.APIKey != nil:
		return p.APIKey.CreateURL
	}
	return ""
}

func clientConsole(p *catalog.Provider) string {
	if p == nil {
		return ""
	}
	return p.Rotation.ClientConsoleURL
}

// where names a page by its address, or by what it is when the catalog does not know it.
func where(url, page string) string {
	if url != "" {
		return "at " + url
	}
	return "on the provider's " + page
}

// removalSteps is the §5.4 list of one removal: only what its removed devices could read.
func removalSteps(ctx context.Context, eng *syncengine.Engine, c *catalog.Catalog, st *vault.Store, r syncengine.Removal) ([]ExposureStep, error) {
	readable, err := eng.Readable(ctx, r)
	if err != nil {
		return nil, syncError(err)
	}
	removed := map[string]bool{}
	for _, d := range r.Devices {
		removed[d] = true
	}
	return exposureList(ctx, c, st, removed, &readable)
}

// exposureList is what the group held, from the credential history and every OAuth client the op log ever
// set, with the provider's step for each (docs/sync-plan.md §5.4); with readable, only what that names.
func exposureList(ctx context.Context, c *catalog.Catalog, st *vault.Store, removed map[string]bool, readable *syncengine.Readable) ([]ExposureStep, error) {
	history, err := st.CredentialHistory(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	snap, err := st.Snapshot(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	current := map[string]vault.Account{}
	for _, a := range snap.Accounts {
		current[a.ConnectionID] = a
	}
	out := []ExposureStep{}
	for _, h := range history {
		if readable != nil && readable.Connections[h.ConnectionID] == "" {
			continue
		}
		acct, stored := current[h.ConnectionID]
		homedThere := stored && removed[snap.Credentials[acct.ID].RefreshHome]
		for _, home := range h.RefreshHomes {
			homedThere = homedThere || removed[home]
		}
		p, _ := c.Provider(h.Provider)
		step := accountStep(p, h, stored, homedThere, snap.Credentials[acct.ID])
		step.Identity, step.Stored = h.Identity, stored
		step.target = rotationTarget{Key: accountKey(h.AccountRecordID, h.ConnectionID), Provider: h.Provider, Alias: h.Alias,
			Kind: h.Kind, Record: h.AccountRecordID, Connection: h.ConnectionID}
		out = append(out, step)
	}
	clients, err := st.ClientHistory(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	for _, cl := range clients {
		var ops []syncengine.OpRef
		var secrets []string
		if readable != nil {
			if ops = readable.Clients[cl.Root+"\x00"+cl.ClientID]; len(ops) == 0 {
				continue
			}
			secrets = readable.ClientSecrets[cl.Root+"\x00"+cl.ClientID]
		}
		p, _ := c.Provider(cl.Root)
		step := clientStep(p, cl.Root, cl.ClientID, cl.Current)
		step.Stored, step.target.ClientOps, step.target.ClientSecrets = cl.Current, ops, secrets
		out = append(out, step)
	}
	return out, nil
}

// accountStep is the step for one connection the history holds; cred is its stored credential, if stored.
func accountStep(p *catalog.Provider, h vault.HistoryEntry, stored, homedThere bool, cred vault.Credential) ExposureStep {
	ref := h.Provider + ":" + h.Alias
	reconnect := "`" + reconnectCommand(p, vault.Account{Provider: h.Provider, Alias: h.Alias}, h.Kind) + "`"
	step := ExposureStep{Account: ref}
	revocable := p != nil && p.OAuth2 != nil && p.OAuth2.RevokeURL != "" && p.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken) != ""
	switch {
	case homedThere:
		step.Action, step.URL = ActionRevokeOnPage, appAccessPage(p)
		step.Step = "its refresh token lived on the removed device: revoke the app's access " + where(step.URL, "account page") + ", then " + reconnect
	case h.Kind == vault.KindAPIKey && stored:
		step.Action, step.URL = ActionRotateToken, tokenPage(p)
		step.Step = "rotate the token " + where(step.URL, "token page") + ", then " + reconnect + " with the new one"
	case h.Kind == vault.KindAPIKey:
		step.Action, step.URL = ActionDeleteTokens, tokenPage(p)
		step.Step = "no longer stored: delete every token ever connected to Addition " + where(step.URL, "token page")
	case !stored:
		step.Action, step.URL = ActionRevokeAppAccess, appAccessPage(p)
		step.Step = "no longer stored: revoke the app's access wholesale " + where(step.URL, "third-party access page")
	case !revocable:
		step.Action, step.URL = ActionRevokeOnPage, appAccessPage(p)
		step.Step = "the provider has no revoke endpoint for this token: revoke the app " + where(step.URL, "authorized-apps page") + ", then reconnect with " + reconnect
	case p.OAuth2.RevokesGrant():
		step.Action = ActionRevokeGrant
		step.Step = "run `addition sync rotate` at a terminal: it revokes this connection's whole grant by API (listing every account it signs out) and reconnects each"
	default:
		step.Action = ActionRevoke
		step.Step = "run `addition sync rotate` at a terminal: it revokes this connection's token by API and reconnects " + ref
	}
	return step
}

// clientStep is the step for an OAuth client the group held, current or replaced.
func clientStep(p *catalog.Provider, root, clientID string, current bool) ExposureStep {
	step := ExposureStep{Client: root, ClientID: clientID, Action: ActionRotateClientSecret, URL: clientConsole(p),
		target: rotationTarget{Key: clientKey(root, clientID), Provider: root}}
	if current {
		step.Step = "rotate the client secret " + where(step.URL, "console") + ", then `addition client add " + root + " --file client_secret.json` on any device; it syncs"
	} else {
		step.Step = "a replaced client whose secret the group held: rotate its secret " + where(step.URL, "console") + ", or delete the client there if nothing uses it"
	}
	return step
}

// exposureKey is the item an exposure stands for: the connection or client its op set, never its record alone.
func exposureKey(x syncengine.Exposure) string {
	if x.Kind == string(vault.OpClient) {
		return clientKey(x.Provider, x.ClientID)
	}
	return accountKey(x.Record, x.Connection)
}

// exposedSteps names the connections and clients the exposure rule listed, current, deleted or replaced.
func exposedSteps(ctx context.Context, c *catalog.Catalog, st *vault.Store, exposed []syncengine.Exposure) ([]ExposureStep, error) {
	removed := map[string]bool{}
	keys := map[string]bool{}
	for _, x := range exposed {
		keys[exposureKey(x)] = true
		for _, d := range x.Removed {
			removed[d] = true
		}
	}
	all, err := exposureList(ctx, c, st, removed, nil)
	if err != nil {
		return nil, err
	}
	out := []ExposureStep{}
	named := map[string]bool{}
	for _, step := range all {
		if keys[step.target.Key] && !named[step.target.Key] {
			out = append(out, step)
			named[step.target.Key] = true
		}
	}
	for _, x := range exposed {
		if x.Kind == syncengine.ExposureOpaque {
			out = append(out, opaqueStep(x))
			continue
		}
		key := exposureKey(x)
		credential := x.Kind == string(vault.OpClient) || x.Kind == string(vault.OpConnection) && x.Connection != ""
		if !named[key] && credential && x.Provider != "" {
			out = append(out, stepFromExposure(c, x)) // the op never entered this device's history: its own body says what to rotate
			named[key] = true
		}
	}
	return out, nil
}

// opaqueStep is the step for an exposed op that failed validation: nothing it says is used or shown, only the
// generic step, under a fixed name.
func opaqueStep(x syncengine.Exposure) ExposureStep {
	return ExposureStep{Account: "unreadable-op", Action: ActionRevokeAppAccess,
		Step: "an op the removed device could read failed validation, so what it held is unknown: revoke the app's access " +
			"on the account page of each provider whose accounts this group held",
		target: rotationTarget{Key: "opaque\x00" + x.Record}}
}

// stepFromExposure is the step for an exposed op that never entered this device's history. Its page comes from
// the catalog, never from the op.
func stepFromExposure(c *catalog.Catalog, x syncengine.Exposure) ExposureStep {
	p, _ := c.Provider(x.Provider)
	if x.Kind == string(vault.OpClient) {
		step := clientStep(p, x.Provider, x.ClientID, false)
		step.Step = "rotate this client's secret " + where(step.URL, "console") + ", or delete the client there if nothing uses it"
		return step
	}
	step := ExposureStep{Account: x.Provider, target: rotationTarget{Key: exposureKey(x), Provider: x.Provider, Alias: x.Alias,
		Kind: x.Credential, Record: x.Record, Connection: x.Connection}}
	if x.Alias != "" {
		step.Account = x.Provider + ":" + x.Alias
	}
	if x.Credential == vault.KindAPIKey {
		step.Action, step.URL = ActionDeleteTokens, tokenPage(p)
		step.Step = "delete the token " + where(step.URL, "token page") + " and create a new one if you use it"
		return step
	}
	step.Action, step.URL = ActionRevokeAppAccess, appAccessPage(p)
	step.Step = "revoke the app's access " + where(step.URL, "third-party access page") + ", then reconnect if you use it"
	return step
}

// oldHomeStep is the step for a refresh token this device kept before its account's home moved elsewhere.
func oldHomeStep(c *catalog.Catalog, st *vault.Store, ctx context.Context, t vault.SupersededToken) ExposureStep {
	p, _ := c.Provider(t.Provider)
	ref := t.Provider
	for _, a := range mustAccounts(ctx, st) {
		if a.RecordID == t.Record {
			ref = a.Provider + ":" + a.Alias
		}
	}
	step := ExposureStep{Account: ref, target: rotationTarget{Key: "home\x00" + t.ConnectionID, Provider: t.Provider,
		Record: t.Record, Connection: t.ConnectionID, Home: true}}
	if p != nil && p.OAuth2 != nil && p.OAuth2.RevokesRefreshTokenAlone() {
		step.Action = ActionRevokeOldHomeToken
		step.Step = "its home moved to another device: revoke the refresh token this device kept (the new home's own token stays)"
		return step
	}
	step.Action, step.URL = ActionRevokeAppAccess, appAccessPage(p)
	step.Step = "its home moved to another device, and the provider cannot revoke the old token alone: if it may have leaked, revoke the app's access " +
		where(step.URL, "account page") + " (this signs the new home out too; reconnect it there), else mark it done"
	return step
}

func mustAccounts(ctx context.Context, st *vault.Store) []vault.Account {
	accounts, _ := st.ListAccounts(ctx, "")
	return accounts
}

// RotationItem is one step of the walk-through as this device has followed it.
type RotationItem struct {
	ID       string `json:"id"`
	Account  string `json:"account,omitempty"`
	Client   string `json:"client,omitempty"`
	ClientID string `json:"client_id,omitempty"`
	Identity string `json:"identity,omitempty"`
	Action   string `json:"action"`
	URL      string `json:"url,omitempty"`
	Step     string `json:"step"`
	State    string `json:"state"`
}

// RotationSummary is what `sync status` says of the walk-through: the items not yet done.
type RotationSummary struct {
	Remaining int            `json:"remaining"`
	Steps     []RotationItem `json:"steps"`
}

// RotateResult is `sync rotate`'s output: every item and how many are left.
type RotateResult struct {
	Items     []RotationItem `json:"items"`
	Remaining int            `json:"remaining"`
}

// rotationPlan is the walk-through's sealed, device-local record: one item per connection, client and
// superseded token any removal or exposure reached, with its state.
type rotationPlan struct {
	Items []rotationEntry `json:"items"`
}

type rotationEntry struct {
	RotationItem
	Target rotationTarget `json:"target"`
}

const rotationPlanKey = "rotation-plan"

func (p rotationPlan) summary() RotationSummary {
	out := RotationSummary{Steps: []RotationItem{}}
	for _, it := range p.Items {
		if it.State != rotationDone {
			out.Steps = append(out.Steps, it.RotationItem)
		}
	}
	out.Remaining = len(out.Steps)
	return out
}

func (p rotationPlan) result() *RotateResult {
	out := &RotateResult{Items: []RotationItem{}}
	for _, it := range p.Items {
		out.Items = append(out.Items, it.RotationItem)
	}
	out.Remaining = p.summary().Remaining
	return out
}

func (p *rotationPlan) find(id string) *rotationEntry {
	for i := range p.Items {
		if p.Items[i].ID == id {
			return &p.Items[i]
		}
	}
	return nil
}

type syncValues interface {
	SyncValue(ctx context.Context, key string) (string, bool, error)
}

func loadRotationPlan(ctx context.Context, kv syncValues) (rotationPlan, error) {
	var plan rotationPlan
	raw, found, err := kv.SyncValue(ctx, rotationPlanKey)
	if err != nil || !found {
		return plan, err
	}
	if err := json.Unmarshal([]byte(raw), &plan); err != nil {
		return plan, fmt.Errorf("%w: the rotation plan is malformed", vault.ErrCorrupt)
	}
	return plan, nil
}

func saveRotationPlan(ctx context.Context, tx *vault.Tx, plan rotationPlan) error {
	data, err := json.Marshal(plan)
	if err != nil {
		return err
	}
	return tx.SetSyncValue(ctx, rotationPlanKey, string(data))
}

// updateRotationPlan changes the stored plan under the writer lock, with whatever else change writes in the
// same transaction, and returns the plan as stored.
func updateRotationPlan(ctx context.Context, st *vault.Store, change func(*vault.Tx, *rotationPlan) (bool, error)) (rotationPlan, error) {
	var plan rotationPlan
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var err error
		if plan, err = loadRotationPlan(ctx, tx); err != nil {
			return err
		}
		changed, err := change(tx, &plan)
		if err != nil {
			return err
		}
		if changed {
			if err := saveRotationPlan(ctx, tx, plan); err != nil {
				return err
			}
		}
		return sweepLocks(ctx, tx, plan)
	})
	if errors.Is(err, errPlanChanged) || errors.Is(err, errSiblingsChanged) || errors.Is(err, errCredentialChanged) || errors.Is(err, errClaimLost) {
		return rotationPlan{}, err
	}
	if err != nil {
		return rotationPlan{}, commitError(err)
	}
	return plan, nil
}

func newRotationEntry(step ExposureStep) rotationEntry {
	sum := sha256.Sum256([]byte(step.target.Key))
	return rotationEntry{Target: step.target, RotationItem: RotationItem{
		ID: hex.EncodeToString(sum[:]), Account: step.Account, Client: step.Client, ClientID: step.ClientID, Identity: step.Identity,
		Action: step.Action, URL: step.URL, Step: step.Step, State: rotationPending}}
}

// refreshRotationPlan adds an item for every connection and client a removal's devices could read, every one
// the exposure rule listed, and every token this device kept before a home move, unless it has one already.
// What a removal could read is fixed by the epochs its ops were sealed under, so a connection made after it is
// never on its list, however late this device learns of the removal.
func refreshRotationPlan(ctx context.Context, eng *syncengine.Engine, c *catalog.Catalog, st *vault.Store, status syncengine.Status) (rotationPlan, error) {
	var steps []ExposureStep
	for _, r := range status.Removals {
		more, err := removalSteps(ctx, eng, c, st, r)
		if err != nil {
			return rotationPlan{}, err
		}
		steps = append(steps, more...)
	}
	for _, r := range status.PastRemovals { // a group this vault moved from: what its removed devices read stays readable
		removed := map[string]bool{}
		for _, d := range r.Devices {
			removed[d] = true
		}
		more, err := exposureList(ctx, c, st, removed, &r.Readable)
		if err != nil {
			return rotationPlan{}, err
		}
		steps = append(steps, more...)
	}
	if len(status.Exposed) > 0 {
		more, err := exposedSteps(ctx, c, st, status.Exposed)
		if err != nil {
			return rotationPlan{}, err
		}
		steps = append(steps, more...)
	}
	homes, err := st.SupersededRefreshTokens(ctx)
	if err != nil {
		return rotationPlan{}, vaultError(err)
	}
	for _, t := range homes {
		steps = append(steps, oldHomeStep(c, st, ctx, t))
	}
	planned, err := loadRotationPlan(ctx, st)
	if err != nil {
		return rotationPlan{}, vaultError(err)
	}
	if !slices.ContainsFunc(steps, func(s ExposureStep) bool { return planned.needs(s) }) {
		return planned, nil
	}
	return updateRotationPlan(ctx, st, func(_ *vault.Tx, plan *rotationPlan) (bool, error) {
		changed := false
		for _, step := range steps {
			if !plan.needs(step) {
				continue
			}
			entry := newRotationEntry(step)
			if existing := plan.find(entry.ID); existing != nil { // a client whose secret more ops exposed
				fresh := newOps(existing.Target.ClientOps, step.target.ClientOps)
				existing.Target.ClientOps = mergeOps(existing.Target.ClientOps, fresh)
				freshSecrets := newSecrets(existing.Target.ClientSecrets, step.target.ClientSecrets)
				existing.Target.ClientSecrets = append(existing.Target.ClientSecrets, freshSecrets...)
				if existing.State == rotationDone && (clientOpInUse(ctx, st, fresh) || secretInUse(ctx, st, existing.Client, freshSecrets)) {
					existing.State = rotationPending // the secret it was rotated to is exposed now
				}
			} else {
				plan.Items = append(plan.Items, entry)
			}
			changed = true
		}
		return changed, nil
	})
}

// needs reports whether step adds an item, or adds client ops to one, that the plan lacks.
func (p rotationPlan) needs(step ExposureStep) bool {
	existing := p.find(newRotationEntry(step).ID)
	if existing == nil {
		return true
	}
	return len(mergeOps(existing.Target.ClientOps, step.target.ClientOps)) > len(existing.Target.ClientOps) ||
		len(newSecrets(existing.Target.ClientSecrets, step.target.ClientSecrets)) > 0
}

func newSecrets(have, more []string) []string {
	var out []string
	for _, fp := range more {
		if !slices.Contains(have, fp) && !slices.Contains(out, fp) {
			out = append(out, fp)
		}
	}
	return out
}

// secretInUse reports whether the root's client uses now a secret one of fingerprints names.
func secretInUse(ctx context.Context, st clientState, root string, fingerprints []string) bool {
	client, err := st.GetOAuthClient(ctx, root)
	return err == nil && slices.Contains(fingerprints, syncengine.ClientFingerprint(client.ClientID, client.ClientSecret))
}

func newOps(have, more []syncengine.OpRef) []syncengine.OpRef {
	var out []syncengine.OpRef
	for _, op := range more {
		if !slices.Contains(have, op) {
			out = append(out, op)
		}
	}
	return out
}

// clientOpInUse reports whether any of ops set the secret its root's client uses now.
func clientOpInUse(ctx context.Context, st *vault.Store, ops []syncengine.OpRef) bool {
	for _, op := range ops {
		if current, err := st.ClientOpIsCurrent(ctx, op.Author, op.Seq); err != nil || current {
			return true
		}
	}
	return false
}

func mergeOps(have, more []syncengine.OpRef) []syncengine.OpRef {
	out := slices.Clone(have)
	for _, op := range more {
		if !slices.Contains(out, op) {
			out = append(out, op)
		}
	}
	return out
}

// mailboxUnreachable reports whether a sync failed only because the mailbox could not be reached in time.
func mailboxUnreachable(err error) bool {
	var pathErr *fs.PathError
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, mailbox.ErrNoFolder) || errors.As(err, &pathErr)
}

// openSyncOrLocal opens the vault and its sync engine; when only the mailbox cannot be opened (unmounted,
// missing, stalled), it opens the engine on the local state alone and reports offline.
func (s *Service) openSyncOrLocal(ctx context.Context) (*syncSession, bool, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, false, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, false, err
	}
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err == nil && !found {
		err = syncengine.ErrNotConfigured
	}
	if err != nil {
		_ = st.Close()
		return nil, false, syncError(err)
	}
	openCtx, cancel := s.commandContext(ctx, false)
	eng, err := s.newEngine(openCtx, c, st, cfg.Location)
	cancel()
	switch {
	case err == nil:
		return &syncSession{catalog: c, store: st, engine: eng, config: cfg}, false, nil
	case mailboxUnreachable(err) && ctx.Err() == nil:
		local := syncengine.New(syncengine.Options{Store: st, Rotates: rotationPolicy(c), IdentityRoot: identityRootOf(c), Now: s.now, Random: rand.Reader})
		return &syncSession{catalog: c, store: st, engine: local, config: cfg}, true, nil
	}
	_ = st.Close()
	return nil, false, syncError(err)
}

// SyncRotate walks a person at the terminal through the rotation list of every removal, exposure and home move,
// running the steps addition can run, and remembers on this device how far it got. If a revocation failed, it
// still returns every item, with a revoke-failed error.
func (s *Service) SyncRotate(ctx context.Context) (*RotateResult, error) {
	if err := s.RequireHuman("sync rotate"); err != nil {
		return nil, err
	}
	ss, offline, err := s.openSyncOrLocal(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	claim, err := s.claimRotate(ctx, ss.store)
	if err != nil {
		return nil, err
	}
	defer claim.release()
	if _, err := updateRotationPlan(ctx, ss.store, func(*vault.Tx, *rotationPlan) (bool, error) { return false, nil }); err != nil {
		return nil, err // sweeps the locks a crashed run left behind
	}
	w := &rotationWalk{s: s, c: ss.catalog, st: ss.store, tty: tty, claim: claim}
	if !offline {
		syncCtx, cancel := s.commandContext(ctx, false)
		_, err = ss.engine.Sync(syncCtx)
		cancel()
		offline = err != nil && mailboxUnreachable(err) && ctx.Err() == nil
		if err != nil && !offline {
			return nil, syncError(err)
		}
	}
	if offline {
		w.say("The sync mailbox could not be reached, so this list may miss what other devices know.\n")
	}
	status, err := ss.engine.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	if w.plan, err = refreshRotationPlan(ctx, ss.engine, ss.catalog, ss.store, status); err != nil {
		return nil, err
	}
	if err := w.run(ctx); err != nil {
		return nil, err
	}
	if w.failed > 0 {
		return w.plan.result(), &Error{Code: "revoke-failed", Exit: ExitUpstreamServer, Message: fmt.Sprintf(
			"%d revocations were not confirmed by the provider; those items stay to do; run `addition sync rotate` again", w.failed)}
	}
	return w.plan.result(), nil
}

// settleTimeout bounds recording what the provider already did, once cancelling no longer stops it.
const settleTimeout = 30 * time.Second

// rotateRunKey marks the `sync rotate` run that owns this vault's walk-through; rotateClaimLapse is how long a
// mark from a run that died stands before another run may take over.
const (
	rotateRunKey     = "rotate-running"
	rotateClaimLapse = 15 * time.Minute
)

type rotateRun struct {
	ID string    `json:"id"`
	At time.Time `json:"at"`
}

// claimRotate makes this the only `sync rotate` on the vault, refusing while another holds a fresh claim.
// The release drops the claim only if it is still this run's.
// rotateClaim is this run's hold on the walk-through.
type rotateClaim struct {
	s    *Service
	st   *vault.Store
	ctx  context.Context
	mine rotateRun
}

// touch renews the claim right before the walk acts, and reports whether this run still holds it.
func (c *rotateClaim) touch() bool {
	held := false
	c.update(func(tx *vault.Tx) error {
		held = true
		c.mine.At = c.s.now()
		data, _ := json.Marshal(c.mine)
		return tx.SetSyncValue(c.ctx, rotateRunKey, string(data))
	})
	return held
}

// heldIn reports, inside a writer transaction, whether this run still holds the claim and it has not lapsed.
func (c *rotateClaim) heldIn(ctx context.Context, tx *vault.Tx) (bool, error) {
	raw, found, err := tx.SyncValue(ctx, rotateRunKey)
	var held rotateRun
	if err != nil || !found || json.Unmarshal([]byte(raw), &held) != nil {
		return false, err
	}
	return held.ID == c.mine.ID && c.s.now().Sub(held.At) < rotateClaimLapse, nil
}

func (c *rotateClaim) release() {
	c.update(func(tx *vault.Tx) error { return tx.DeleteSyncValue(c.ctx, rotateRunKey) })
}

// update runs write only while the claim is still this run's.
func (c *rotateClaim) update(write func(*vault.Tx) error) {
	_ = c.st.WithImmediateTx(c.ctx, func(tx *vault.Tx) error {
		raw, found, err := tx.SyncValue(c.ctx, rotateRunKey)
		var held rotateRun
		if err != nil || !found || json.Unmarshal([]byte(raw), &held) != nil || held.ID != c.mine.ID || c.s.now().Sub(held.At) >= rotateClaimLapse {
			return err
		}
		return write(tx)
	})
}

func (s *Service) claimRotate(ctx context.Context, st *vault.Store) (*rotateClaim, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, err
	}
	mine := rotateRun{ID: hex.EncodeToString(id), At: s.now()}
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		raw, found, err := tx.SyncValue(ctx, rotateRunKey)
		if err != nil {
			return err
		}
		var other rotateRun
		if found && json.Unmarshal([]byte(raw), &other) == nil && s.now().Sub(other.At) < rotateClaimLapse {
			return &Error{Code: "rotate-in-progress", Exit: ExitUsage,
				Message: "another `addition sync rotate` is running on this vault; finish it first"}
		}
		data, _ := json.Marshal(mine)
		return tx.SetSyncValue(ctx, rotateRunKey, string(data))
	})
	if err != nil {
		return nil, commitError(err)
	}
	return &rotateClaim{s: s, st: st, ctx: context.WithoutCancel(ctx), mine: mine}, nil
}

// rotationWalk is one run of the walk-through.
type rotationWalk struct {
	s      *Service
	c      *catalog.Catalog
	st     *vault.Store
	tty    io.Writer
	plan   rotationPlan
	failed int
	claim  *rotateClaim
}

// updatePlan is updateRotationPlan for this walk: every change first checks, under the writer lock, that this
// run still holds the claim, so a run another took over changes nothing.
func (w *rotationWalk) updatePlan(ctx context.Context, change func(*vault.Tx, *rotationPlan) (bool, error)) (rotationPlan, error) {
	return updateRotationPlan(ctx, w.st, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		if held, err := w.claim.heldIn(ctx, tx); err != nil || !held {
			if err == nil {
				err = errClaimLost
			}
			return false, err
		}
		return change(tx, p)
	})
}

// claimLost is the walk stopping because another run took over: nothing more it was told is acted on.
func claimLost() *Error {
	return &Error{Code: "rotate-in-progress", Exit: ExitUsage,
		Message: "another `addition sync rotate` took over while this one waited; nothing more was done here, so run it again if needed"}
}

// say writes to the terminal with every argument stripped of control characters: names and identities come
// from synced ops and the provider, and must not drive the terminal.
func (w *rotationWalk) say(format string, args ...any) {
	for i, a := range args {
		if text, ok := a.(string); ok {
			args[i] = printable(text)
		}
	}
	_, _ = fmt.Fprintf(w.tty, format, args...)
}

func printable(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Bidi_Control, r) {
			return -1
		}
		return r
	}, s)
}

func (w *rotationWalk) ask(prompt string) (string, bool) {
	answer, ok := w.askExact(prompt)
	return strings.ToLower(answer), ok
}

func (w *rotationWalk) askExact(prompt string) (string, bool) {
	w.say("%s", prompt)
	answer, err := w.s.readLine()
	return strings.TrimSpace(answer), err == nil
}

func (w *rotationWalk) confirmed(prompt string) bool {
	answer, ok := w.ask(prompt)
	return ok && (answer == "yes" || answer == "y")
}

// typedYes asks for the word yes itself, for a step that takes down more than the item shown.
func (w *rotationWalk) typedYes(prompt string) bool {
	answer, ok := w.askExact(prompt)
	return ok && answer == "yes"
}

func (w *rotationWalk) run(ctx context.Context) error {
	var ids []string
	for _, it := range w.plan.Items {
		if it.State != rotationDone {
			ids = append(ids, it.ID)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	w.say("%d rotation steps remain. Each shows what to do; addition runs the ones it can.\n", len(ids))
	for n := 0; n < len(ids); n++ {
		id := ids[n]
		it := w.plan.find(id)
		if it == nil || it.State == rotationDone {
			continue
		}
		entry := *it
		w.claim.touch()
		w.say("\n[%d/%d] %s", n+1, len(ids), title(entry))
		switch {
		case entry.Identity != "":
			w.say(" (%s)", entry.Identity)
		case entry.ClientID != "":
			w.say(" (client %s)", entry.ClientID)
		}
		w.say("\n  %s\n", entry.Step)
		if entry.State == rotationRevoked {
			w.say("  Already revoked; what is left is the reconnect.\n")
		}
		answer, ok := w.ask("Do it now? y = yes, d = done already, s = skip for now, q = quit: ")
		switch {
		case !ok || answer == "q" || answer == "quit":
			return nil
		case (answer == "d" || answer == "done" || answer == "y" || answer == "yes") && !w.claim.touch():
			return claimLost() // the prompt outlived this run's claim: what was answered is not acted on
		case answer == "d" || answer == "done":
			if err := w.finish(ctx, entry); err != nil {
				return lostOr(err)
			}
		case answer == "y" || answer == "yes":
			if err := w.perform(ctx, entry); err != nil {
				return lostOr(err)
			}
		}
		for _, added := range w.plan.Items { // reconnects a revocation added come in this run too
			if added.State != rotationDone && !slices.Contains(ids, added.ID) {
				ids = append(ids, added.ID)
			}
		}
	}
	return nil
}

func lostOr(err error) error {
	if errors.Is(err, errClaimLost) {
		return claimLost()
	}
	return err
}

func title(it rotationEntry) string {
	if it.Client != "" {
		return "client:" + it.Client
	}
	return it.Account
}

// setState moves the named items forward to state, with whatever more writes in the same transaction.
func (w *rotationWalk) setState(ctx context.Context, state string, ids []string, more func(*vault.Tx) error) error {
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		if more != nil {
			if err := more(tx); err != nil {
				return false, err
			}
		}
		changed := more != nil
		for _, id := range ids {
			if it := p.find(id); it != nil && rotationRank[it.State] < rotationRank[state] {
				it.State, changed = state, true
			}
		}
		return changed, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// finish marks an item done for a person who says it is: a client only once its exposed secret is no longer
// the one in use, judged in the very transaction that marks it done, and a kept token is dropped with it.
func (w *rotationWalk) finish(ctx context.Context, it rotationEntry) error {
	if w.s.d.BeforeRotationFinish != nil {
		w.s.d.BeforeRotationFinish()
	}
	stillExposed := false
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		item := p.find(it.ID)
		if item == nil || item.State == rotationDone {
			return false, nil
		}
		if item.Action == ActionRotateClientSecret {
			exposed, err := clientStillExposed(ctx, tx, *item)
			if err != nil || exposed {
				stillExposed = exposed
				return false, err
			}
		}
		if item.Target.Home {
			t, found, err := tx.SupersededFor(ctx, item.Target.Connection)
			if err != nil {
				return false, err
			}
			if found {
				if _, err := tx.DropSupersededRefreshToken(ctx, t, false); err != nil {
					return false, err
				}
			}
		}
		item.State = rotationDone
		return true, nil
	})
	if err != nil {
		return err
	}
	w.plan = plan
	if stillExposed {
		w.say("  %s still uses the secret the removed device could read; add the new one with `addition client add %s --file client_secret.json`.\n",
			it.Client, it.Client)
	}
	return nil
}

type clientState interface {
	ClientOpIsCurrent(ctx context.Context, author string, seq int64) (bool, error)
	GetOAuthClient(ctx context.Context, provider string) (vault.OAuthClient, error)
}

func clientStillExposed(ctx context.Context, st clientState, it rotationEntry) (bool, error) {
	if len(it.Target.ClientSecrets) > 0 { // judged on the secrets the removed device could read, not on ops that may be gone
		return secretInUse(ctx, st, it.Client, it.Target.ClientSecrets), nil
	}
	for _, op := range it.Target.ClientOps {
		current, err := st.ClientOpIsCurrent(ctx, op.Author, op.Seq)
		if err != nil || current {
			return current, err
		}
	}
	if len(it.Target.ClientOps) == 0 { // listed by exposure alone: the client id is all there is to compare
		client, err := st.GetOAuthClient(ctx, it.Client)
		return err == nil && client.ClientID == it.ClientID, nil
	}
	return false, nil
}

// perform runs what addition can of one step: a revocation by API, a provider page, a reconnect.
func (w *rotationWalk) perform(ctx context.Context, it rotationEntry) error {
	switch it.Action {
	case ActionRevoke, ActionRevokeGrant:
		if it.State != rotationRevoked {
			revoked, err := w.revoke(ctx, it)
			if err != nil || !revoked {
				return err
			}
		}
		return w.reconnect(ctx, it, vault.KindOAuth2)
	case ActionReconnect:
		return w.reconnect(ctx, it, vault.KindOAuth2)
	case ActionRevokeOnPage, ActionRotateToken:
		if it.State != rotationRevoked {
			if !w.onPage(it.URL, "Type yes once it is revoked or rotated there: ") {
				return nil
			}
			if err := w.revokedOnPage(ctx, it); err != nil {
				return err
			}
		}
		method := vault.KindOAuth2
		if it.Action == ActionRotateToken {
			method = vault.KindAPIKey
		}
		return w.reconnect(ctx, it, method)
	case ActionRevokeOldHomeToken:
		return w.revokeOldHome(ctx, it)
	case ActionRotateClientSecret:
		if !w.onPage(it.URL, "Type yes once the secret is rotated there: ") {
			return nil
		}
		if err := w.offerClientAdd(ctx, it); err != nil {
			return err
		}
		return w.finish(ctx, it)
	default:
		if w.onPage(it.URL, "Type yes once it is done there: ") {
			return w.finish(ctx, it)
		}
		return nil
	}
}

// revokedOnPage records a revocation the person made on the provider's page like one made by API: the connection
// it was and whether it had a refresh token, so the reconnect must bring a new one.
func (w *rotationWalk) revokedOnPage(ctx context.Context, it rotationEntry) error {
	acct, cred, planned, err := w.planned(ctx, it)
	if err != nil {
		return err
	}
	plan, err := w.updatePlan(ctx, func(_ *vault.Tx, p *rotationPlan) (bool, error) {
		item := p.find(it.ID)
		if item == nil || rotationRank[item.State] >= rotationRank[rotationRevoked] {
			return false, nil
		}
		item.State = rotationRevoked
		if planned {
			item.Target.Record, item.Target.Connection = acct.RecordID, acct.ConnectionID
			item.Target.HadRefresh = cred.RefreshToken != "" || cred.RefreshHome != ""
		}
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// offerClientAdd adds the rotated client from its file, only for the root's current client: a retired one is
// rotated or deleted in the console and nothing here uses it. The file is read once; a file of another client id
// replaces the current client only on a typed yes; and the write goes ahead only if the root's client is still the
// one checked, else the person is asked again.
func (w *rotationWalk) offerClientAdd(ctx context.Context, it rotationEntry) error {
	for attempt := 0; attempt < 3; attempt++ {
		current, err := w.st.GetOAuthClient(ctx, it.Client)
		if errors.Is(err, vault.ErrNotFound) || err == nil && current.ClientID != it.ClientID {
			w.say("  This client is no longer the one %s uses; nothing to add here.\n", it.Client)
			return nil
		}
		if err != nil {
			return vaultError(err)
		}
		path, ok := w.askExact("Path to the new client_secret.json to add it now (empty if it was added elsewhere): ")
		if !ok || path == "" {
			return nil
		}
		data, readErr := os.ReadFile(path)
		file := ClientFile{Name: path, Read: func() ([]byte, error) { return data, readErr }}
		client, err := readDesktopClient(file)
		if err != nil {
			w.say("  Not added: %s\n", message(err))
			return nil
		}
		if client.ClientID != it.ClientID {
			w.say("  That file holds another client (%s); adding it replaces %s for %s.\n", client.ClientID, it.ClientID, it.Client)
			if !w.typedYes("Type yes to replace the client: ") {
				return nil
			}
		}
		if w.s.d.BeforeRotationClientAdd != nil {
			w.s.d.BeforeRotationClientAdd()
		}
		_, err = w.s.addClient(ctx, it.Client, file, &current)
		var e *Error
		if errors.As(err, &e) && e.Code == "client-changed" {
			w.say("  The %s client changed meanwhile; check it again.\n", it.Client)
			continue
		}
		if err != nil {
			w.say("  Not added: %s\n", message(err))
		}
		return nil
	}
	return nil
}

// pageInstead sends the person to the app-access page for an item whose planned connection is no longer the
// account's, or whose revocation may never have been sent: whatever replaced it is not revoked.
func (w *rotationWalk) pageInstead(ctx context.Context, it rotationEntry) error {
	w.say("  %s was reconnected or removed since this list was made; its old grant is no longer stored here.\n", it.Account)
	page := ""
	if p, ok := w.c.Provider(it.Target.Provider); ok {
		page = appAccessPage(p)
	}
	if w.onPage(page, "Type yes once the app's access is revoked there: ") {
		return w.setState(ctx, rotationDone, []string{it.ID}, nil)
	}
	return nil
}

var (
	errClaimLost         = errors.New("another sync rotate took over")
	errPlanChanged       = errors.New("the planned connection changed")
	errSiblingsChanged   = errors.New("the accounts under the grant changed")
	errCredentialChanged = errors.New("the credential changed since it was read")
)

// reachOf is what revoking acct's credential reaches: acct itself and, for a grant-wide provider, its siblings,
// each marked verified when its stamp may belong to the revoked grant.
func (w *rotationWalk) reachOf(ctx context.Context, it rotationEntry, acct vault.Account, cred vault.Credential) ([]revokingConnectionID, error) {
	reach := []revokingConnectionID{{Account: accountName(acct), Record: acct.RecordID, Connection: acct.ConnectionID, Verified: true,
		HadRefresh: cred.RefreshToken != ""}}
	if it.Action != ActionRevokeGrant {
		return reach, nil
	}
	a := &accountSession{catalog: w.c, store: w.st}
	siblings, err := a.grantSiblings(ctx, acct, cred, true)
	if err != nil {
		return nil, err
	}
	for _, s := range siblings {
		sibling, _ := w.st.GetCredential(ctx, s.ID)
		reach = append(reach, revokingConnectionID{Account: accountName(s), Record: s.RecordID, Connection: s.ConnectionID,
			Verified:   !a.issuerUnknown(ctx, s, cred.IssuerClientID) || w.unstamped(ctx, s) || cred.IssuerClientID == "",
			HadRefresh: sibling.RefreshToken != ""})
	}
	return reach, nil
}

func (w *rotationWalk) unstamped(ctx context.Context, acct vault.Account) bool {
	cred, err := w.st.GetCredential(ctx, acct.ID)
	return err == nil && cred.IssuerClientID == ""
}

func sameReach(a, b []revokingConnectionID) bool {
	return slices.EqualFunc(a, b, func(x, y revokingConnectionID) bool {
		return x.Record == y.Record && x.Connection == y.Connection && x.Verified == y.Verified
	})
}

// revoke revokes the item's planned connection by API, and with a grant-wide provider the siblings the person
// confirmed. revoking and the confirmed reach are stored in one transaction that re-checks both under the writer
// lock; the request is marked sent once it returns; revoked is stored with marking each reached account. It
// reports whether the revocation is recorded.
func (w *rotationWalk) revoke(ctx context.Context, it rotationEntry) (bool, error) {
	if w.s.d.BeforeRotationRevoke != nil {
		w.s.d.BeforeRotationRevoke()
	}
	if it.State == rotationRevoking {
		return w.resumeRevoke(ctx, it)
	}
	for attempt := 0; attempt < 3; attempt++ {
		acct, cred, planned, err := w.planned(ctx, it)
		if err != nil {
			return false, err
		}
		p, _ := w.c.Provider(it.Target.Provider)
		token := ""
		if planned && p != nil && p.OAuth2 != nil {
			token = p.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken)
		}
		if token == "" {
			return false, w.pageInstead(ctx, it)
		}
		reach, err := w.reachOf(ctx, it, acct, cred)
		if err != nil {
			return false, err
		}
		if it.Action == ActionRevokeGrant && !w.confirmGrant(reach) {
			return false, nil
		}
		err = w.markRevoking(ctx, it, acct, cred, reach)
		if errors.Is(err, errSiblingsChanged) {
			w.say("  The accounts under this grant changed while you were deciding; here is the list again.\n")
			continue
		}
		if errors.Is(err, errCredentialChanged) {
			w.say("  The credential changed while you were deciding; reading it again.\n")
			continue
		}
		if errors.Is(err, errPlanChanged) {
			return false, w.pageInstead(ctx, it)
		}
		if err != nil {
			return false, err
		}
		return w.send(ctx, it, p, token, reach)
	}
	w.say("  The accounts under this grant keep changing; try again later.\n")
	return false, nil
}

// planned reads the account and its credential in one snapshot and reports whether it is still the item's connection.
func (w *rotationWalk) planned(ctx context.Context, it rotationEntry) (vault.Account, vault.Credential, bool, error) {
	acct, cred, hasCred, err := w.st.AccountWithCredential(ctx, it.Target.Provider, it.Target.Alias)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return acct, cred, false, vaultError(err)
	}
	return acct, cred, err == nil && hasCred && acct.RecordID == it.Target.Record && acct.ConnectionID == it.Target.Connection, nil
}

// confirmGrant lists every account a grant revocation signs out and asks for a typed yes.
func (w *rotationWalk) confirmGrant(reach []revokingConnectionID) bool {
	var names, unverified []string
	for _, r := range reach {
		names = append(names, r.Account)
		if !r.Verified {
			unverified = append(unverified, r.Account)
		}
	}
	w.say("  Revoking this grant signs out every account under it: %s.\n", strings.Join(names, ", "))
	if len(unverified) > 0 {
		w.say("  Unverified, stamped by another OAuth client, so they keep their own steps: %s.\n", strings.Join(unverified, ", "))
	}
	return w.typedYes("Type yes to revoke the grant of " + strings.Join(names, ", ") + ": ")
}

// markRevoking stores revoking with the confirmed reach, after checking under the writer lock that the planned
// connection and the grant's siblings are still what the person confirmed.
func (w *rotationWalk) markRevoking(ctx context.Context, it rotationEntry, acct vault.Account, cred vault.Credential, reach []revokingConnectionID) error {
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		now, err := tx.GetAccount(ctx, acct.Provider, acct.Alias)
		if err != nil || now.RecordID != acct.RecordID || now.ConnectionID != acct.ConnectionID {
			return false, errPlanChanged
		}
		if latest, err := tx.GetCredential(ctx, acct.ID); err != nil || latest.Revision != cred.Revision {
			return false, errCredentialChanged // refreshed or rotated since it was read: read it again
		}
		again, err := w.reachOf(ctx, it, acct, cred)
		if err != nil {
			return false, err
		}
		if !sameReach(again, reach) {
			return false, errSiblingsChanged
		}
		item := p.find(it.ID)
		if item == nil {
			return false, errPlanChanged
		}
		item.State, item.Target.Revoking, item.Target.Sent = rotationRevoking, reach, false
		item.Target.HadRefresh = cred.RefreshToken != ""
		lock := vault.RevokeLock{}
		for _, r := range reach {
			lock.Records = append(lock.Records, r.Record)
		}
		if it.Action == ActionRevokeGrant {
			if p, ok := w.c.Provider(acct.Provider); ok {
				lock.Root, lock.Subject = p.IdentityRoot, acct.Subject
			}
		}
		return true, addLock(ctx, tx, item, lock)
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// addLock records a revocation attempt of item in flight: nothing installs or refreshes a credential of the
// accounts it reaches here until the item leaves revoking, which sweepLocks then notices.
func addLock(ctx context.Context, tx *vault.Tx, item *rotationEntry, lock vault.RevokeLock) error {
	attempt := make([]byte, 16)
	if _, err := rand.Read(attempt); err != nil {
		return err
	}
	lock.Attempt = hex.EncodeToString(attempt)
	item.Target.Attempt = lock.Attempt
	locks, err := tx.RevokeLocks(ctx)
	if err != nil {
		return err
	}
	return tx.SetRevokeLocks(ctx, append(locks, lock))
}

// sweepLocks keeps only the locks of attempts whose item is still revoking: every way an item settles (revoked,
// done, back to pending) releases its attempt, and an orphan left by a crash goes with the next change.
func sweepLocks(ctx context.Context, tx *vault.Tx, plan rotationPlan) error {
	locks, err := tx.RevokeLocks(ctx)
	if err != nil || len(locks) == 0 {
		return err
	}
	live := slices.DeleteFunc(slices.Clone(locks), func(l vault.RevokeLock) bool {
		return !slices.ContainsFunc(plan.Items, func(e rotationEntry) bool {
			return e.State == rotationRevoking && e.Target.Attempt == l.Attempt
		})
	})
	if len(live) == len(locks) {
		return nil
	}
	return tx.SetRevokeLocks(ctx, live)
}

// unrevoked puts an item whose revocation did not happen back to pending, with no sent marker, and lets its
// accounts be connected again.
func (w *rotationWalk) unrevoked(ctx context.Context, id string) error {
	ctx = context.WithoutCancel(ctx) // it records that nothing was revoked, whatever stopped the run
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		it := p.find(id)
		if it == nil || it.State != rotationRevoking {
			return false, nil
		}
		it.State, it.Target.Revoking, it.Target.Sent = rotationPending, nil, false
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// resumeRevoke finishes a revocation an earlier run started. While the planned connection is still the
// account's, the request is sent again. Once the account has moved on, a request that returned stands; one that
// may never have left sends the person to the app-access page, and the item stays to do until they confirm.
func (w *rotationWalk) resumeRevoke(ctx context.Context, it rotationEntry) (bool, error) {
	_, cred, planned, err := w.planned(ctx, it)
	if err != nil {
		return false, err
	}
	p, _ := w.c.Provider(it.Target.Provider)
	if planned && p != nil && p.OAuth2 != nil {
		if token := p.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken); token != "" {
			acct, _, _, err := w.planned(ctx, it)
			if err != nil {
				return false, err
			}
			reach, err := w.reachOf(ctx, it, acct, cred)
			if err != nil {
				return false, err
			}
			if !sameReach(reach, it.Target.Revoking) { // the grant changed since it was confirmed: confirm it again
				w.say("  The accounts under this grant changed since it was confirmed.\n")
				if err := w.unrevoked(ctx, it.ID); err != nil {
					return false, err
				}
				it.State = rotationPending
				return w.revoke(ctx, it)
			}
			return w.send(ctx, it, p, token, it.Target.Revoking)
		}
	}
	if it.Target.Sent {
		w.say("  The revocation was sent before an interruption, and the account has changed since; it stands.\n")
		return true, w.commitRevoked(ctx, it, it.Target.Revoking)
	}
	if err := w.unrevoked(ctx, it.ID); err != nil {
		return false, err
	}
	return false, w.pageInstead(ctx, it)
}

// send asks the provider to revoke token and records the answer: only a confirmed revocation, or a refusal that
// says the token is already gone, counts.
func (w *rotationWalk) send(ctx context.Context, it rotationEntry, p *catalog.Provider, token string, reach []revokingConnectionID) (bool, error) {
	if w.s.d.BeforeRotationSend != nil {
		w.s.d.BeforeRotationSend()
	}
	if ctx.Err() != nil {
		return false, interrupted()
	}
	err := oauth.Revoke(ctx, w.s.d.HTTPClient, p, token)
	if w.s.d.AfterRotationRevoke != nil {
		w.s.d.AfterRotationRevoke()
	}
	if !oauth.Revoked(err) {
		if unErr := w.unrevoked(ctx, it.ID); unErr != nil {
			return false, unErr
		}
		if ctx.Err() != nil {
			return false, interrupted()
		}
		w.failed++
		w.say("  Not revoked: %s\n", message(oauthError(err)))
		return false, nil
	}
	if markErr := w.markSent(context.WithoutCancel(ctx), it.ID); markErr != nil {
		return false, markErr
	}
	if ctx.Err() != nil {
		return false, interrupted()
	}
	w.say("  Revoked %s.\n", it.Account)
	return true, w.commitRevoked(ctx, it, reach)
}

func (w *rotationWalk) markSent(ctx context.Context, id string) error {
	plan, err := w.updatePlan(ctx, func(_ *vault.Tx, p *rotationPlan) (bool, error) {
		it := p.find(id)
		if it == nil || it.Target.Sent {
			return false, nil
		}
		it.Target.Sent = true
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// commitRevoked records the revocation in one transaction: every verified reached account still on the revoked
// connection is marked needs-reauth and audited, the item of each such connection moves to revoked, and one that
// no list named (connected after the removal) gets a reconnect item. Unverified siblings keep their own items.
func (w *rotationWalk) commitRevoked(ctx context.Context, it rotationEntry, reach []revokingConnectionID) error {
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		ctx := tx.Settle(ctx)
		if item := p.find(it.ID); item != nil && rotationRank[item.State] < rotationRank[rotationRevoked] {
			item.State = rotationRevoked
		}
		for _, r := range reach {
			if !r.Verified {
				continue
			}
			provider, alias, _ := strings.Cut(r.Account, ":")
			acct, err := tx.GetAccount(ctx, provider, alias)
			if errors.Is(err, vault.ErrNotFound) || err == nil && (acct.RecordID != r.Record || acct.ConnectionID != r.Connection) {
				continue
			}
			if err != nil {
				return false, err
			}
			if _, err := markNeedsReauth(ctx, tx, acct); err != nil {
				return false, err
			}
			key := accountKey(r.Record, r.Connection)
			entry := newRotationEntry(ExposureStep{target: rotationTarget{Key: key}})
			if existing := p.find(entry.ID); existing != nil {
				if rotationRank[existing.State] < rotationRank[rotationRevoked] {
					existing.State = rotationRevoked
				}
				existing.Target.Record, existing.Target.Connection, existing.Target.HadRefresh = r.Record, r.Connection, r.HadRefresh
				continue
			}
			added := reconnectEntry(acct, key)
			added.Target.HadRefresh = r.HadRefresh
			p.Items = append(p.Items, added)
		}
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// reconnectEntry is the item of an account a revocation signed out that no list named.
func reconnectEntry(acct vault.Account, key string) rotationEntry {
	ref := accountName(acct)
	entry := newRotationEntry(ExposureStep{Account: ref, Identity: acct.Identity, Action: ActionReconnect,
		Step:   "a revocation signed it out: reconnect with `" + reconnectCommand(nil, acct, vault.KindOAuth2) + "`",
		target: rotationTarget{Key: key, Provider: acct.Provider, Alias: acct.Alias, Record: acct.RecordID, Connection: acct.ConnectionID}})
	entry.State = rotationRevoked
	return entry
}

// revokeOldHome revokes the refresh token this device kept before the account's home moved. Under the writer
// lock it checks the token is still kept and superseded, and that its connection is not homed here again (a
// voided move hands the token back instead), and marks it revoking, so no rebuild hands it back while the request
// is out. A failed request takes the mark back and rebuilds, so a move voided meanwhile restores the token; a
// revoked one is dropped, and only if its own connection is homed here again does that account need a reconnect.
func (w *rotationWalk) revokeOldHome(ctx context.Context, it rotationEntry) error {
	conn := it.Target.Connection
	var kept vault.SupersededToken
	undone := false
	plan, err := w.updatePlan(ctx, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
		item := p.find(it.ID)
		if item == nil {
			return false, nil
		}
		_, homeHere, err := connectionHomedHere(ctx, tx, it.Target.Record, conn)
		if err != nil {
			return false, err
		}
		if homeHere {
			undone, item.State = true, rotationDone
			return true, tx.RestoreParked(ctx, conn)
		}
		t, found, err := tx.MarkParkedRevoking(ctx, conn)
		if err != nil {
			return false, err
		}
		if !found {
			undone, item.State = true, rotationDone
			return true, nil
		}
		kept, item.State = t, rotationRevoking
		return true, addLock(ctx, tx, item, vault.RevokeLock{Records: []string{t.Record}})
	})
	if err != nil {
		return err
	}
	w.plan = plan
	if undone {
		w.say("  The home move was undone, or the token is gone; nothing to revoke.\n")
		return nil
	}
	p, _ := w.c.Provider(kept.Provider)
	revokeErr := oauth.ErrRevokeUnsupported
	if p != nil && p.OAuth2 != nil && p.OAuth2.RevokesRefreshTokenAlone() {
		if w.s.d.BeforeRotationSend != nil {
			w.s.d.BeforeRotationSend()
		}
		if ctx.Err() == nil {
			revokeErr = oauth.Revoke(ctx, w.s.d.HTTPClient, p, kept.Token)
		}
	}
	if !oauth.Revoked(revokeErr) {
		settled := context.WithoutCancel(ctx)
		plan, err := w.updatePlan(settled, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
			if item := p.find(it.ID); item != nil {
				item.State = rotationPending
			}
			return true, tx.RestoreParked(settled, conn)
		})
		if err != nil {
			return err
		}
		w.plan = plan
		if ctx.Err() != nil {
			return interrupted()
		}
		w.failed++
		w.say("  Not revoked: %s\n", message(oauthError(revokeErr)))
		return nil
	}
	w.say("  Revoked the token this device kept.\n")
	if w.s.d.AfterRotationRevoke != nil {
		w.s.d.AfterRotationRevoke()
	}
	settled, stop := context.WithTimeout(context.WithoutCancel(ctx), settleTimeout) // the provider revoked it: record that
	defer stop()
	plan, err = w.updatePlan(settled, func(tx *vault.Tx, plan *rotationPlan) (bool, error) {
		ctx := settled
		if _, err := tx.DropSupersededRefreshToken(ctx, kept, true); err != nil {
			return false, err
		}
		if item := plan.find(it.ID); item != nil {
			item.State = rotationDone
		}
		acct, homeHere, err := connectionHomedHere(ctx, tx, kept.Record, kept.ConnectionID)
		if err != nil || !homeHere {
			return true, err
		}
		if _, err := markNeedsReauth(ctx, tx, acct); err != nil {
			return false, err
		}
		key := accountKey(acct.RecordID, acct.ConnectionID)
		if existing := plan.find(newRotationEntry(ExposureStep{target: rotationTarget{Key: key}}).ID); existing != nil {
			existing.State, existing.Action = rotationRevoked, ActionReconnect
		} else {
			added := reconnectEntry(acct, key)
			added.Target.HadRefresh = true
			plan.Items = append(plan.Items, added)
		}
		w.say("  The move was undone meanwhile, so %s needs a reconnect here.\n", accountName(acct))
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// connectionHomedHere finds the account of record on connection and reports whether its refresh token's home is
// this device: true only for that very connection, never a newer one under the same record.
func connectionHomedHere(ctx context.Context, tx *vault.Tx, record, connection string) (vault.Account, bool, error) {
	accounts, err := tx.ListAccounts(ctx, "")
	if err != nil {
		return vault.Account{}, false, err
	}
	for _, a := range accounts {
		if a.RecordID != record || a.ConnectionID != connection {
			continue
		}
		cred, err := tx.GetCredential(ctx, a.ID)
		if errors.Is(err, vault.ErrNotFound) {
			return a, false, nil
		}
		return a, err == nil && cred.Kind != vault.KindAPIKey && cred.RefreshHome == "", err
	}
	return vault.Account{}, false, nil
}

// onPage shows a provider page from the catalog and asks the person to confirm what they did there.
func (w *rotationWalk) onPage(url, prompt string) bool {
	if url != "" {
		w.say("  Opening %s\n", url)
		if w.s.d.OpenPage == nil || w.s.d.OpenPage(url) != nil {
			w.say("  Open it in your browser yourself.\n")
		}
	}
	return w.confirmed(prompt)
}

// reconnect connects the item's account again through the normal reconnect, on the planned connection: the
// record, its subject and its scopes stay. Another device's reconnect meanwhile counts as done.
func (w *rotationWalk) reconnect(ctx context.Context, it rotationEntry, method string) error {
	if latest := w.plan.find(it.ID); latest != nil {
		it = *latest // what the revocation recorded, such as whether a new refresh token is due
	}
	if it.Target.Alias == "" {
		w.say("  Reconnect it yourself with `addition connect %s --as <alias>` if you use it.\n", it.Target.Provider)
		return w.setState(ctx, rotationDone, []string{it.ID}, nil)
	}
	w.say("  Reconnecting %s:%s.\n", it.Target.Provider, it.Target.Alias)
	_, err := w.s.Connect(ctx, ConnectOptions{App: it.Target.Provider, Alias: it.Target.Alias, Method: method, Notices: w.tty,
		Expect: &ExpectedConnection{Record: it.Target.Record, Connection: it.Target.Connection}, RequireRefreshToken: it.Target.HadRefresh})
	var e *Error
	switch {
	case errors.As(err, &e) && e.Code == "account-changed":
		w.say("  It was reconnected or removed meanwhile; nothing more to do here.\n")
	case errors.As(err, &e) && e.Code == "no-refresh-token":
		page := ""
		if p, ok := w.c.Provider(it.Target.Provider); ok {
			page = appAccessPage(p)
		}
		w.say("  Not reconnected: the provider sent no new refresh token, and the revoked one is never reused. Remove the app's access %s so it asks for consent again, then run `addition sync rotate` again.\n",
			where(page, "account page"))
		return nil
	case err != nil:
		w.say("  Not reconnected: %s\n  Run `addition sync rotate` again to retry.\n", message(err))
		return nil
	default:
		w.say("  Reconnected.\n")
	}
	return w.setState(ctx, rotationDone, []string{it.ID}, nil)
}

// message is an error's text as addition shows it: a service error's message, which never holds a secret.
func message(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Message
	}
	return err.Error()
}
