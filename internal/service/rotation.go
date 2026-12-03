package service

import (
	"context"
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
	Key        string                 `json:"key"`
	Provider   string                 `json:"provider,omitempty"`
	Alias      string                 `json:"alias,omitempty"`
	Kind       string                 `json:"kind,omitempty"`
	Record     string                 `json:"record,omitempty"`
	Connection string                 `json:"connection,omitempty"`
	ClientOps  []syncengine.OpRef     `json:"client_ops,omitempty"`
	Home       bool                   `json:"home,omitempty"`
	Revoking   []revokingConnectionID `json:"revoking,omitempty"`
}

// revokingConnectionID is a connection a revocation in flight reaches: the item's own or a grant sibling's.
type revokingConnectionID struct {
	Account    string `json:"account"`
	Record     string `json:"record"`
	Connection string `json:"connection"`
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
		if readable != nil {
			if ops = readable.Clients[cl.Root+"\x00"+cl.ClientID]; len(ops) == 0 {
				continue
			}
		}
		p, _ := c.Provider(cl.Root)
		step := clientStep(p, cl.Root, cl.ClientID, cl.Current)
		step.Stored, step.target.ClientOps = cl.Current, ops
		out = append(out, step)
	}
	return out, nil
}

// accountStep is the step for one connection the history holds; cred is its stored credential, if stored.
func accountStep(p *catalog.Provider, h vault.HistoryEntry, stored, homedThere bool, cred vault.Credential) ExposureStep {
	ref := h.Provider + ":" + h.Alias
	reconnect := "`addition connect " + h.Provider + " --as " + h.Alias + "`"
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
		step.Step = "revoke the grant with `addition accounts remove " + ref + " --revoke --and-siblings` (it lists what it takes down), then reconnect each"
	default:
		step.Action = ActionRevoke
		step.Step = "`addition accounts remove " + ref + " --revoke`, then " + reconnect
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
		key := exposureKey(x)
		credential := x.Kind == string(vault.OpClient) || x.Kind == string(vault.OpConnection) && x.Connection != ""
		if !named[key] && credential && x.Provider != "" {
			out = append(out, stepFromExposure(c, x)) // the op never entered this device's history: its own body says what to rotate
			named[key] = true
		}
	}
	return out, nil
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
		if err != nil || !changed {
			return err
		}
		return saveRotationPlan(ctx, tx, plan)
	})
	if err != nil {
		return rotationPlan{}, commitError(err)
	}
	return plan, nil
}

func newRotationEntry(step ExposureStep) rotationEntry {
	sum := sha256.Sum256([]byte(step.target.Key))
	return rotationEntry{Target: step.target, RotationItem: RotationItem{
		ID: hex.EncodeToString(sum[:4]), Account: step.Account, Client: step.Client, ClientID: step.ClientID, Identity: step.Identity,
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
				existing.Target.ClientOps = mergeOps(existing.Target.ClientOps, step.target.ClientOps)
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
	return len(mergeOps(existing.Target.ClientOps, step.target.ClientOps)) > len(existing.Target.ClientOps)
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

// SyncRotate walks a person at the terminal through the rotation list of every removal, exposure and home move,
// running the steps addition can run, and remembers on this device how far it got. If a revocation failed, it
// still returns every item, with a revoke-failed error.
func (s *Service) SyncRotate(ctx context.Context) (*RotateResult, error) {
	if err := s.RequireHuman("sync rotate"); err != nil {
		return nil, err
	}
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	w := &rotationWalk{s: s, c: ss.catalog, st: ss.store, tty: tty}
	syncCtx, cancel := s.commandContext(ctx, false)
	_, err = ss.engine.Sync(syncCtx)
	cancel()
	switch {
	case err != nil && mailboxUnreachable(err) && ctx.Err() == nil:
		w.say("The sync mailbox could not be reached, so this list may miss what other devices know.\n")
	case err != nil:
		return nil, syncError(err)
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

// rotationWalk is one run of the walk-through.
type rotationWalk struct {
	s      *Service
	c      *catalog.Catalog
	st     *vault.Store
	tty    io.Writer
	plan   rotationPlan
	failed int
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
	for n, id := range ids {
		it := w.plan.find(id)
		if it == nil || it.State == rotationDone {
			continue
		}
		entry := *it
		w.say("\n[%d/%d] %s", n+1, len(ids), title(entry))
		if entry.Identity != "" {
			w.say(" (%s)", entry.Identity)
		}
		w.say("\n  %s\n", entry.Step)
		if entry.State == rotationRevoked {
			w.say("  Already revoked; what is left is the reconnect.\n")
		}
		answer, ok := w.ask("Do it now? y = yes, d = done already, s = skip for now, q = quit: ")
		switch {
		case !ok || answer == "q" || answer == "quit":
			return nil
		case answer == "d" || answer == "done":
			if err := w.finish(ctx, entry); err != nil {
				return err
			}
		case answer == "y" || answer == "yes":
			if err := w.perform(ctx, entry); err != nil {
				return err
			}
		}
	}
	return nil
}

func title(it rotationEntry) string {
	if it.Client != "" {
		return "client:" + it.Client
	}
	return it.Account
}

// setState moves the named items forward to state, with whatever more writes in the same transaction.
func (w *rotationWalk) setState(ctx context.Context, state string, ids []string, more func(*vault.Tx) error) error {
	plan, err := updateRotationPlan(ctx, w.st, func(tx *vault.Tx, p *rotationPlan) (bool, error) {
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
// the one in use, and a kept token is dropped with it.
func (w *rotationWalk) finish(ctx context.Context, it rotationEntry) error {
	if it.Action == ActionRotateClientSecret {
		current, err := w.clientStillExposed(ctx, it)
		if err != nil {
			return err
		}
		if current {
			w.say("  %s still uses the secret the removed device could read; add the new one with `addition client add %s --file client_secret.json`.\n",
				it.Client, it.Client)
			return nil
		}
	}
	var drop func(*vault.Tx) error
	if it.Target.Home {
		drop = func(tx *vault.Tx) error {
			t, found, err := tx.SupersededFor(ctx, it.Target.Connection)
			if err != nil || !found {
				return err
			}
			_, err = tx.DropSupersededRefreshToken(ctx, t, false)
			return err
		}
	}
	return w.setState(ctx, rotationDone, []string{it.ID}, drop)
}

func (w *rotationWalk) clientStillExposed(ctx context.Context, it rotationEntry) (bool, error) {
	for _, op := range it.Target.ClientOps {
		current, err := w.st.ClientOpIsCurrent(ctx, op.Author, op.Seq)
		if err != nil {
			return false, vaultError(err)
		}
		if current {
			return true, nil
		}
	}
	if len(it.Target.ClientOps) == 0 { // listed by exposure alone: the client id is all there is to compare
		client, err := w.st.GetOAuthClient(ctx, it.Client)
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
	case ActionRevokeOnPage, ActionRotateToken:
		if it.State != rotationRevoked {
			if !w.onPage(it.URL, "Type yes once it is revoked or rotated there: ") {
				return nil
			}
			if err := w.setState(ctx, rotationRevoked, []string{it.ID}, nil); err != nil {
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
		if path, ok := w.askExact("Path to the new client_secret.json to add it now (empty if it was added elsewhere): "); ok && path != "" {
			if _, err := w.s.AddClient(ctx, it.Client, ClientFile{Name: path, Read: func() ([]byte, error) { return os.ReadFile(path) }}); err != nil {
				w.say("  Not added: %s\n", message(err))
				return nil
			}
		}
		return w.finish(ctx, it)
	default:
		if w.onPage(it.URL, "Type yes once it is done there: ") {
			return w.finish(ctx, it)
		}
		return nil
	}
}

// pageInstead sends the person to the app-access page for an item whose planned connection is no longer the
// account's: whatever replaced it is not revoked.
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

// revoke revokes the item's planned connection by API, and with a grant-wide provider the siblings it lists and
// the person confirms. It records revoking before the request and revoked together with marking each reached
// account needs-reauth. It reports whether the revocation is recorded.
func (w *rotationWalk) revoke(ctx context.Context, it rotationEntry) (bool, error) {
	if w.s.d.BeforeRotationRevoke != nil {
		w.s.d.BeforeRotationRevoke()
	}
	p, _ := w.c.Provider(it.Target.Provider)
	acct, cred, hasCred, err := w.st.AccountWithCredential(ctx, it.Target.Provider, it.Target.Alias)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return false, vaultError(err)
	}
	planned := err == nil && hasCred && acct.RecordID == it.Target.Record && acct.ConnectionID == it.Target.Connection
	if it.State == rotationRevoking {
		return w.resumeRevoke(ctx, it, p, acct, cred, planned)
	}
	token := ""
	if planned && p != nil && p.OAuth2 != nil {
		token = p.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken)
	}
	if !planned || token == "" {
		return false, w.pageInstead(ctx, it)
	}
	reach := []revokingConnectionID{{Account: it.Account, Record: acct.RecordID, Connection: acct.ConnectionID}}
	if it.Action == ActionRevokeGrant {
		siblings, err := (&accountSession{catalog: w.c, store: w.st}).grantSiblings(ctx, acct, cred, true)
		if err != nil {
			return false, err
		}
		names := []string{accountName(acct)}
		for _, s := range siblings {
			names = append(names, accountName(s))
			reach = append(reach, revokingConnectionID{Account: accountName(s), Record: s.RecordID, Connection: s.ConnectionID})
		}
		w.say("  Revoking this grant signs out every account under it: %s.\n", strings.Join(names, ", "))
		if !w.confirmed("Type yes to revoke the grant of " + strings.Join(names, ", ") + ": ") {
			return false, nil
		}
	}
	err = w.setState(ctx, rotationRevoking, []string{it.ID}, func(tx *vault.Tx) error {
		now, err := tx.GetAccount(ctx, acct.Provider, acct.Alias)
		if err != nil || now.RecordID != acct.RecordID || now.ConnectionID != acct.ConnectionID {
			return errPlanChanged
		}
		return nil
	})
	if errors.Is(err, errPlanChanged) {
		return false, w.pageInstead(ctx, it)
	}
	if err != nil {
		return false, err
	}
	w.rememberReach(ctx, it.ID, reach)
	return w.send(ctx, it, p, token, reach, false)
}

var errPlanChanged = errors.New("the planned connection changed")

// unrevoked puts an item whose revocation the provider did not confirm back to pending.
func (w *rotationWalk) unrevoked(ctx context.Context, id string) error {
	plan, err := updateRotationPlan(ctx, w.st, func(_ *vault.Tx, p *rotationPlan) (bool, error) {
		it := p.find(id)
		if it == nil || it.State != rotationRevoking {
			return false, nil
		}
		it.State, it.Target.Revoking = rotationPending, nil
		return true, nil
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// rememberReach stores the connections a revocation in flight reaches, so a resumed run marks the same ones.
func (w *rotationWalk) rememberReach(ctx context.Context, id string, reach []revokingConnectionID) {
	plan, err := updateRotationPlan(ctx, w.st, func(_ *vault.Tx, p *rotationPlan) (bool, error) {
		if it := p.find(id); it != nil {
			it.Target.Revoking = reach
			return true, nil
		}
		return false, nil
	})
	if err == nil {
		w.plan = plan
	}
}

// resumeRevoke finishes a revocation an earlier run started: the request is sent again while the planned
// connection is still the account's, and an answer that the token is already gone confirms it. Once the account
// has moved on, the earlier request stands, since nothing newer may be revoked.
func (w *rotationWalk) resumeRevoke(ctx context.Context, it rotationEntry, p *catalog.Provider, acct vault.Account, cred vault.Credential, planned bool) (bool, error) {
	reach := it.Target.Revoking
	if !planned || p == nil || p.OAuth2 == nil {
		w.say("  The revocation started before an interruption, and the account has changed since; it is taken as sent.\n")
		return true, w.commitRevoked(ctx, it, reach)
	}
	return w.send(ctx, it, p, p.OAuth2.RevocableToken(cred.AccessToken, cred.RefreshToken), reach, true)
}

// send asks the provider to revoke token and records the answer.
func (w *rotationWalk) send(ctx context.Context, it rotationEntry, p *catalog.Provider, token string, reach []revokingConnectionID, resumed bool) (bool, error) {
	err := oauth.Revoke(ctx, w.s.d.HTTPClient, p, token)
	if w.s.d.AfterRotationRevoke != nil {
		w.s.d.AfterRotationRevoke()
	}
	if ctx.Err() != nil {
		return false, interrupted()
	}
	var answered *oauth.ProviderError
	alreadyGone := resumed && errors.As(err, &answered) && answered.Status == 400
	if err != nil && !alreadyGone {
		w.failed++
		w.say("  Not revoked: %s\n", message(oauthError(err)))
		return false, w.unrevoked(ctx, it.ID)
	}
	w.say("  Revoked %s.\n", it.Account)
	return true, w.commitRevoked(ctx, it, reach)
}

// commitRevoked records the revocation: every reached account still on the revoked connection is marked
// needs-reauth and audited, and every item for one of those connections moves to revoked, in one transaction.
func (w *rotationWalk) commitRevoked(ctx context.Context, it rotationEntry, reach []revokingConnectionID) error {
	ids := []string{it.ID}
	for _, r := range reach {
		if e := w.plan.find(newRotationEntry(ExposureStep{target: rotationTarget{Key: accountKey(r.Record, r.Connection)}}).ID); e != nil {
			ids = append(ids, e.ID)
		}
	}
	return w.setState(ctx, rotationRevoked, ids, func(tx *vault.Tx) error {
		ctx := tx.Settle(ctx)
		for _, r := range reach {
			provider, alias, _ := strings.Cut(r.Account, ":")
			acct, err := tx.GetAccount(ctx, provider, alias)
			if errors.Is(err, vault.ErrNotFound) || err == nil && (acct.RecordID != r.Record || acct.ConnectionID != r.Connection) {
				continue
			}
			if err != nil {
				return err
			}
			if _, err := markNeedsReauth(ctx, tx, acct); err != nil {
				return err
			}
		}
		return nil
	})
}

// revokeOldHome revokes the refresh token this device kept before the account's home moved, after checking
// under the writer lock that it is still kept and still superseded, then drops it.
func (w *rotationWalk) revokeOldHome(ctx context.Context, it rotationEntry) error {
	var kept vault.SupersededToken
	err := w.setState(ctx, rotationRevoking, []string{it.ID}, func(tx *vault.Tx) error {
		t, found, err := tx.SupersededFor(ctx, it.Target.Connection)
		if err == nil && !found {
			return errPlanChanged
		}
		kept = t
		return err
	})
	if errors.Is(err, errPlanChanged) {
		w.say("  The home move was undone, or the token is gone; nothing to revoke.\n")
		return w.setState(ctx, rotationDone, []string{it.ID}, nil)
	}
	if err != nil {
		return err
	}
	p, _ := w.c.Provider(kept.Provider)
	if p == nil || p.OAuth2 == nil || !p.OAuth2.RevokesRefreshTokenAlone() {
		return w.unrevoked(ctx, it.ID)
	}
	err = oauth.Revoke(ctx, w.s.d.HTTPClient, p, kept.Token)
	if ctx.Err() != nil {
		return interrupted()
	}
	var answered *oauth.ProviderError
	if err != nil && !errors.As(err, &answered) {
		w.failed++
		w.say("  Not revoked: %s\n", message(oauthError(err)))
		return w.unrevoked(ctx, it.ID)
	}
	if err != nil {
		w.say("  The provider no longer knows that token; dropping it.\n")
	} else {
		w.say("  Revoked the token this device kept.\n")
	}
	return w.setState(ctx, rotationDone, []string{it.ID}, func(tx *vault.Tx) error {
		_, err := tx.DropSupersededRefreshToken(tx.Settle(ctx), kept, err == nil)
		return err
	})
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
	if it.Target.Alias == "" {
		w.say("  Reconnect it yourself with `addition connect %s --as <alias>` if you use it.\n", it.Target.Provider)
		return w.setState(ctx, rotationDone, []string{it.ID}, nil)
	}
	w.say("  Reconnecting %s:%s.\n", it.Target.Provider, it.Target.Alias)
	_, err := w.s.Connect(ctx, ConnectOptions{App: it.Target.Provider, Alias: it.Target.Alias, Method: method, Notices: w.tty,
		Expect: &ExpectedConnection{Record: it.Target.Record, Connection: it.Target.Connection}})
	var e *Error
	switch {
	case errors.As(err, &e) && e.Code == "account-changed":
		w.say("  It was reconnected or removed meanwhile; nothing more to do here.\n")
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
