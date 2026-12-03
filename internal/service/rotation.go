package service

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// Rotation actions: what a step of the §5.4 list asks, and so what `sync rotate` can do for the person.
const (
	// ActionRevoke revokes the token by API, where the provider revokes token by token, then reconnects.
	ActionRevoke = "revoke-and-reconnect"
	// ActionRevokeGrant revokes the whole grant by API with --and-siblings, then reconnects each sibling.
	ActionRevokeGrant = "revoke-grant-and-reconnect"
	// ActionRevokeOnPage sends the person to the app-access page (no revoke endpoint, or a token kept on
	// the removed device), then reconnects.
	ActionRevokeOnPage = "revoke-on-page-and-reconnect"
	// ActionRotateToken sends the person to the token page, then connects the new token.
	ActionRotateToken = "rotate-token-and-reconnect"
	// ActionRevokeAppAccess revokes an app's access wholesale on the provider's page: the credential is gone here.
	ActionRevokeAppAccess = "revoke-app-access"
	// ActionDeleteTokens deletes every token ever connected on the provider's token page.
	ActionDeleteTokens = "delete-tokens"
	// ActionRotateClientSecret rotates an OAuth client's secret in the provider's console.
	ActionRotateClientSecret = "rotate-client-secret"
)

// Rotation states an item moves through on this device.
const (
	rotationPending = "pending"
	rotationRevoked = "revoked"
	rotationDone    = "done"
)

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
	// records are the account or client records the entry stands for.
	records []string
	// target is what the step acts on, for the walk-through.
	target rotationTarget
}

// rotationTarget names what a step acts on: a connection of an account, a client, or an exposed record.
type rotationTarget struct {
	Key        string `json:"key"`
	Provider   string `json:"provider,omitempty"`
	Alias      string `json:"alias,omitempty"`
	Kind       string `json:"kind,omitempty"`
	Connection string `json:"connection,omitempty"`
}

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

// exposureList is everything the group held, from the credential history and every OAuth client the op
// log ever set, with the provider's step for each (docs/sync-plan.md §5.4). removed are the devices cut off.
func exposureList(ctx context.Context, c *catalog.Catalog, st *vault.Store, removed map[string]bool) ([]ExposureStep, error) {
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
		acct, stored := current[h.ConnectionID]
		homedThere := stored && removed[snap.Credentials[acct.ID].RefreshHome]
		for _, home := range h.RefreshHomes {
			homedThere = homedThere || removed[home]
		}
		p, _ := c.Provider(h.Provider)
		step := accountStep(p, h, stored, homedThere)
		step.Identity, step.Stored, step.records = h.Identity, stored, []string{h.AccountRecordID}
		step.target = rotationTarget{Key: "connection\x00" + h.ConnectionID, Provider: h.Provider, Alias: h.Alias, Kind: h.Kind, Connection: h.ConnectionID}
		out = append(out, step)
	}
	clients, err := st.ClientHistory(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	for _, cl := range clients {
		p, _ := c.Provider(cl.Root)
		step := clientStep(p, cl.Root, cl.ClientID, cl.Current)
		step.Stored, step.records = cl.Current, cl.Records
		out = append(out, step)
	}
	return out, nil
}

// accountStep is the step for one connection the history holds.
func accountStep(p *catalog.Provider, h vault.HistoryEntry, stored, homedThere bool) ExposureStep {
	ref := h.Provider + ":" + h.Alias
	reconnect := "`addition connect " + h.Provider + " --as " + h.Alias + "`"
	step := ExposureStep{Account: ref}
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
	case p == nil || p.OAuth2 == nil || p.OAuth2.RevokeURL == "":
		step.Action, step.URL = ActionRevokeOnPage, appAccessPage(p)
		step.Step = "the provider has no revoke endpoint: revoke the app " + where(step.URL, "authorized-apps page") + ", then reconnect with " + reconnect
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
		target: rotationTarget{Key: "client\x00" + root + "\x00" + clientID, Provider: root}}
	if current {
		step.Step = "rotate the client secret " + where(step.URL, "console") + ", then `addition client add " + root + " --file client_secret.json` on any device; it syncs"
	} else {
		step.Step = "a replaced client whose secret the group held: rotate its secret " + where(step.URL, "console") + ", or delete the client there if nothing uses it"
	}
	return step
}

// stepFromExposure is the step for an exposed op that never entered this device's history: its own body says what to rotate.
func stepFromExposure(c *catalog.Catalog, x syncengine.Exposure) ExposureStep {
	p, _ := c.Provider(x.Provider)
	if x.Kind == string(vault.OpClient) {
		step := clientStep(p, x.Provider, x.ClientID, false)
		step.Step = "rotate this client's secret " + where(step.URL, "console") + ", or delete the client there if nothing uses it"
		return step
	}
	step := ExposureStep{Account: x.Provider, target: rotationTarget{Key: "exposed\x00" + x.Record, Provider: x.Provider, Alias: x.Alias, Kind: x.Credential}}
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

// rotationPlan is the walk-through's sealed, device-local record: the list taken once per removal and once
// per newly exposed record, so a reconnect made while following it never adds to it, and each item's state.
type rotationPlan struct {
	Removals []string        `json:"removals"`
	Exposed  []string        `json:"exposed"`
	Items    []rotationEntry `json:"items"`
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

// updateRotationPlan changes the stored plan under the writer lock and returns it as stored.
func updateRotationPlan(ctx context.Context, st *vault.Store, change func(*rotationPlan) bool) (rotationPlan, error) {
	var plan rotationPlan
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		var err error
		if plan, err = loadRotationPlan(ctx, tx); err != nil || !change(&plan) {
			return err
		}
		data, err := json.Marshal(plan)
		if err != nil {
			return err
		}
		return tx.SetSyncValue(ctx, rotationPlanKey, string(data))
	})
	if err != nil {
		return rotationPlan{}, vaultError(err)
	}
	return plan, nil
}

func newRotationEntry(source string, step ExposureStep) rotationEntry {
	sum := sha256.Sum256([]byte(source + "\x00" + step.target.Key))
	return rotationEntry{Target: step.target, RotationItem: RotationItem{
		ID: hex.EncodeToString(sum[:4]), Account: step.Account, Client: step.Client, ClientID: step.ClientID, Identity: step.Identity,
		Action: step.Action, URL: step.URL, Step: step.Step, State: rotationPending}}
}

// refreshRotationPlan adds the list of every removal and newly exposed record this device has not planned yet.
func refreshRotationPlan(ctx context.Context, c *catalog.Catalog, st *vault.Store, status syncengine.Status) (rotationPlan, error) {
	planned, err := loadRotationPlan(ctx, st)
	if err != nil {
		return rotationPlan{}, vaultError(err)
	}
	type removalList struct {
		change string
		steps  []ExposureStep
	}
	var lists []removalList
	for _, r := range status.Removals {
		if slices.Contains(planned.Removals, r.Change) {
			continue
		}
		removed := map[string]bool{}
		for _, d := range r.Devices {
			removed[d] = true
		}
		steps, err := exposureList(ctx, c, st, removed)
		if err != nil {
			return rotationPlan{}, err
		}
		lists = append(lists, removalList{r.Change, steps})
	}
	var fresh []syncengine.Exposure
	var records []string
	for _, x := range status.Exposed {
		if !slices.Contains(planned.Exposed, x.Record) {
			fresh, records = append(fresh, x), append(records, x.Record)
		}
	}
	var exposed []ExposureStep
	if len(fresh) > 0 {
		if exposed, err = exposedSteps(ctx, c, st, fresh); err != nil {
			return rotationPlan{}, err
		}
	}
	if len(lists) == 0 && len(fresh) == 0 {
		return planned, nil
	}
	return updateRotationPlan(ctx, st, func(plan *rotationPlan) bool {
		changed := false
		add := func(source string, steps []ExposureStep, skipPending bool) {
			for _, step := range steps {
				entry := newRotationEntry(source, step)
				dup := func(e rotationEntry) bool {
					return e.ID == entry.ID || skipPending && e.Target.Key == entry.Target.Key && e.State != rotationDone
				}
				if !slices.ContainsFunc(plan.Items, dup) {
					plan.Items, changed = append(plan.Items, entry), true
				}
			}
		}
		for _, l := range lists {
			if !slices.Contains(plan.Removals, l.change) {
				plan.Removals, changed = append(plan.Removals, l.change), true
				add(l.change, l.steps, false)
			}
		}
		if len(fresh) > 0 && !slices.Contains(plan.Exposed, records[0]) {
			plan.Exposed, changed = append(plan.Exposed, records...), true
			add("exposed\x00"+strings.Join(records, "\x00"), exposed, true)
		}
		return changed
	})
}

// settleMovedHomes handles the refresh tokens this device kept for accounts whose home moved elsewhere: it
// revokes each where the provider revokes token by token (never grant-wide, which would take the new home's
// token down too), then drops it. A token the provider could not be reached for stays for the next sync.
func (s *Service) settleMovedHomes(ctx context.Context, c *catalog.Catalog, st *vault.Store) {
	tokens, err := st.SupersededRefreshTokens(ctx)
	if err != nil {
		return
	}
	for _, t := range tokens {
		p, known := c.Provider(t.Provider)
		revoked := false
		if known && p.OAuth2 != nil && p.OAuth2.RevokeURL != "" && !p.OAuth2.RevokesGrant() {
			err := oauth.Revoke(ctx, s.d.HTTPClient, p, t.Token)
			var answered *oauth.ProviderError
			if err != nil && !errors.As(err, &answered) {
				continue
			}
			revoked = err == nil
		}
		_, _ = st.DropSupersededRefreshToken(ctx, t, revoked)
	}
}

// SyncRotate walks a person at the terminal through the rotation list of every removal and exposure, running
// the steps addition can run, and remembers on this device how far it got.
func (s *Service) SyncRotate(ctx context.Context) (*RotateResult, error) {
	if err := s.RequireHuman("sync rotate"); err != nil {
		return nil, err
	}
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	syncCtx, cancel := s.commandContext(ctx, false)
	if _, err := ss.engine.Sync(syncCtx); err == nil {
		s.settleMovedHomes(syncCtx, ss.catalog, ss.store)
	}
	cancel()
	status, err := ss.engine.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	plan, err := refreshRotationPlan(ctx, ss.catalog, ss.store, status)
	if err != nil {
		return nil, err
	}
	if plan.summary().Remaining == 0 {
		return plan.result(), nil
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	w := &rotationWalk{s: s, c: ss.catalog, st: ss.store, tty: tty, plan: plan}
	if err := w.run(ctx); err != nil {
		return nil, err
	}
	return w.plan.result(), nil
}

// rotationWalk is one run of the walk-through.
type rotationWalk struct {
	s    *Service
	c    *catalog.Catalog
	st   *vault.Store
	tty  io.Writer
	plan rotationPlan
}

func (w *rotationWalk) say(format string, args ...any) { _, _ = fmt.Fprintf(w.tty, format, args...) }

func (w *rotationWalk) ask(prompt string) (string, bool) {
	w.say("%s", prompt)
	answer, err := w.s.readLine()
	return strings.ToLower(strings.TrimSpace(answer)), err == nil
}

func (w *rotationWalk) run(ctx context.Context) error {
	var ids []string
	for _, it := range w.plan.Items {
		if it.State != rotationDone {
			ids = append(ids, it.ID)
		}
	}
	w.say("%d steps remain after removing a device. Each shows what to do; addition runs the ones it can.\n", len(ids))
	for n, id := range ids {
		it, ok := w.item(id)
		if !ok || it.State == rotationDone {
			continue
		}
		w.say("\n[%d/%d] %s", n+1, len(ids), title(it))
		if it.Identity != "" {
			w.say(" (%s)", it.Identity)
		}
		w.say("\n  %s\n", it.Step)
		if it.State == rotationRevoked {
			w.say("  Already revoked; what is left is the reconnect.\n")
		}
		answer, ok := w.ask("Do it now? y = yes, d = done already, s = skip for now, q = quit: ")
		switch {
		case !ok || answer == "q" || answer == "quit":
			return nil
		case answer == "d" || answer == "done":
			if err := w.setState(ctx, rotationDone, it.ID); err != nil {
				return err
			}
		case answer == "y" || answer == "yes":
			if err := w.perform(ctx, it); err != nil {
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

func (w *rotationWalk) item(id string) (rotationEntry, bool) {
	i := slices.IndexFunc(w.plan.Items, func(e rotationEntry) bool { return e.ID == id })
	if i < 0 {
		return rotationEntry{}, false
	}
	return w.plan.Items[i], true
}

// setState moves the named items forward to state; an item never goes back.
func (w *rotationWalk) setState(ctx context.Context, state string, ids ...string) error {
	rank := map[string]int{rotationPending: 0, rotationRevoked: 1, rotationDone: 2}
	plan, err := updateRotationPlan(ctx, w.st, func(p *rotationPlan) bool {
		changed := false
		for i := range p.Items {
			if slices.Contains(ids, p.Items[i].ID) && rank[p.Items[i].State] < rank[state] {
				p.Items[i].State, changed = state, true
			}
		}
		return changed
	})
	if err == nil {
		w.plan = plan
	}
	return err
}

// perform runs what addition can of one step: a revocation by API, a provider page, a reconnect.
func (w *rotationWalk) perform(ctx context.Context, it rotationEntry) error {
	switch it.Action {
	case ActionRevoke, ActionRevokeGrant:
		if it.State == rotationPending {
			revoked, err := w.revoke(ctx, it)
			if err != nil || !revoked {
				return err
			}
		}
		return w.reconnect(ctx, it, vault.KindOAuth2)
	case ActionRevokeOnPage, ActionRotateToken:
		if it.State == rotationPending {
			if !w.onPage(it.URL, "Type yes once it is revoked or rotated there: ") {
				return nil
			}
			if err := w.setState(ctx, rotationRevoked, it.ID); err != nil {
				return err
			}
		}
		method := vault.KindOAuth2
		if it.Action == ActionRotateToken {
			method = vault.KindAPIKey
		}
		return w.reconnect(ctx, it, method)
	default:
		if w.onPage(it.URL, "Type yes once it is done there: ") {
			return w.setState(ctx, rotationDone, it.ID)
		}
		return nil
	}
}

// revoke revokes the item's connection by API, and with it, where the provider revokes whole grants, its
// siblings, whose items then need only their reconnect. It reports whether the revocation happened.
func (w *rotationWalk) revoke(ctx context.Context, it rotationEntry) (bool, error) {
	ref := it.Target.Provider + ":" + it.Target.Alias
	acct, err := w.st.GetAccount(ctx, it.Target.Provider, it.Target.Alias)
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		return false, vaultError(err)
	}
	if err != nil || acct.ConnectionID != it.Target.Connection {
		w.say("  %s was removed or reconnected since this list was made, so its old grant is no longer stored here.\n", ref)
		page := ""
		if p, ok := w.c.Provider(it.Target.Provider); ok {
			page = appAccessPage(p)
		}
		if w.onPage(page, "Type yes once the app's access is revoked there: ") {
			return false, w.setState(ctx, rotationDone, it.ID)
		}
		return false, nil
	}
	res, err := w.s.RemoveAccount(ctx, ref, RemoveOptions{Revoke: true, AndSiblings: it.Action == ActionRevokeGrant, RequireRevoke: true})
	if err != nil {
		w.say("  Not revoked: %s\n", message(err))
		return false, nil
	}
	w.say("  Revoked %s.\n", ref)
	ids := []string{it.ID}
	if len(res.AlsoInvalidated) > 0 {
		w.say("  The grant also covered %s; each needs its reconnect.\n", strings.Join(res.AlsoInvalidated, ", "))
		for _, e := range w.plan.Items {
			if e.Action == ActionRevokeGrant && slices.Contains(res.AlsoInvalidated, e.Account) {
				ids = append(ids, e.ID)
			}
		}
	}
	return true, w.setState(ctx, rotationRevoked, ids...)
}

// onPage shows the provider page and asks the person to confirm what they did there.
func (w *rotationWalk) onPage(url, prompt string) bool {
	if url != "" {
		w.say("  Opening %s\n", url)
		if w.s.d.OpenPage == nil || w.s.d.OpenPage(url) != nil {
			w.say("  Open it in your browser yourself.\n")
		}
	}
	answer, ok := w.ask(prompt)
	return ok && (answer == "yes" || answer == "y")
}

// reconnect connects the item's account again on this device: a fresh consent, or the new token.
func (w *rotationWalk) reconnect(ctx context.Context, it rotationEntry, method string) error {
	if it.Target.Alias == "" {
		w.say("  Reconnect it yourself with `addition connect %s --as <alias>` if you use it.\n", it.Target.Provider)
		return w.setState(ctx, rotationDone, it.ID)
	}
	w.say("  Reconnecting %s:%s.\n", it.Target.Provider, it.Target.Alias)
	_, err := w.s.Connect(ctx, ConnectOptions{App: it.Target.Provider, Alias: it.Target.Alias, Method: method, Notices: w.tty})
	if err != nil {
		w.say("  Not reconnected: %s\n  Run `addition connect %s --as %s` later, or `addition sync rotate` again.\n",
			message(err), it.Target.Provider, it.Target.Alias)
		return nil
	}
	w.say("  Reconnected.\n")
	return w.setState(ctx, rotationDone, it.ID)
}

// message is an error's text as addition shows it: a service error's message, which never holds a secret.
func message(err error) string {
	var e *Error
	if errors.As(err, &e) {
		return e.Message
	}
	return err.Error()
}
