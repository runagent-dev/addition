package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/bundle"
	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/vault"
)

// maxBundleBytes bounds what `vault import` reads; a real bundle is a few kilobytes.
const maxBundleBytes = 16 << 20

// RequireHuman refuses unless a person is at the terminal, for commands an agent must never run.
func (s *Service) RequireHuman(what string) error {
	if s.d.Prompter == nil || !s.d.Prompter.Interactive() {
		return &Error{Code: "human-only", Exit: ExitPolicyDenied,
			Message: what + " needs a person at a terminal; run it yourself in a shell, not through an agent"}
	}
	return nil
}

// SkippedEntry is an account or client a bundle export or import left out, and why.
type SkippedEntry struct {
	Account string `json:"account,omitempty"`
	Client  string `json:"client,omitempty"`
	Reason  string `json:"reason"`
	Next    string `json:"next,omitempty"`
}

// ExportOptions are the flags of `vault export`; Output "-" writes the bundle to the given writer.
type ExportOptions struct {
	Output      string
	Only        []string
	ClientsOnly bool
	Choose      bool
	Force       bool
}

// ExportSummary reports a written bundle; its fields are in the order the CLI has always printed them.
type ExportSummary struct {
	Accounts int            `json:"accounts"`
	Clients  int            `json:"clients"`
	File     string         `json:"file"`
	Skipped  []SkippedEntry `json:"skipped"`
}

// ExportVault seals the OAuth clients and accounts into a passphrase-protected bundle, for a person at a
// terminal only. With Output "-" the bundle goes to w and the summary to the terminal, and no summary is
// returned; otherwise the bundle goes to the file and the summary is returned.
func (s *Service) ExportVault(ctx context.Context, o ExportOptions, w io.Writer) (*ExportSummary, error) {
	if err := s.RequireHuman("vault export"); err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	toStdout := o.Output == "-"
	if !toStdout {
		if err := outsideDataDir(s.d.Env, o.Output); err != nil {
			return nil, err
		}
	}
	if !toStdout && !o.Force {
		if _, err := os.Lstat(o.Output); err == nil {
			return nil, &Error{Code: "file-exists", Exit: ExitUsage, Message: o.Output + " exists; pass --force to replace it"}
		}
	}
	passphrase, generated, err := s.exportPassphrase(o.Choose)
	if err != nil {
		return nil, err
	}
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	snap, err := st.Snapshot(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	payload, skipped, err := buildPayload(c, snap, o)
	if err != nil {
		return nil, err
	}
	data, err := bundle.Seal(payload, passphrase, s.now())
	if err != nil {
		return nil, &Error{Code: "bundle", Message: "sealing the bundle: " + err.Error(), Exit: ExitInternal}
	}
	if len(data) > maxBundleBytes {
		return nil, &Error{Code: "bundle-too-large", Exit: ExitUsage, Message: fmt.Sprintf(
			"the bundle would be over %d MiB, more than import reads; export fewer accounts with --only", maxBundleBytes>>20)}
	}
	if err := st.Audit(ctx, vault.VaultExportEvent{Clients: len(payload.Clients), Accounts: len(payload.Accounts)}); err != nil {
		return nil, vaultError(err)
	}
	// The passphrase is shown before the bundle exists, so no bundle is left that nobody can open.
	if generated {
		if _, err := fmt.Fprintf(tty, "Passphrase (shown once; keep it apart from the file):\n\n    %s\n\n", passphrase); err != nil {
			return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the passphrase on the terminal; nothing was written"}
		}
	}
	if err := writeBundle(w, o, data); err != nil {
		return nil, err
	}
	file := o.Output
	if !toStdout {
		if abs, err := filepath.Abs(o.Output); err == nil {
			file = abs
		}
	}
	summary := ExportSummary{File: file, Clients: len(payload.Clients), Accounts: len(payload.Accounts), Skipped: skipped}
	if toStdout {
		return nil, writeJSON(tty, summary)
	}
	return &summary, nil
}

// outsideDataDir refuses an output path in addition's data dir, where --force could replace the vault or its key.
func outsideDataDir(env vault.Env, output string) error {
	home, err := vault.ResolveHome(env)
	if err != nil {
		return nil
	}
	dir, err := filepath.Abs(filepath.Dir(output))
	if err != nil {
		return nil
	}
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		dir = resolved
	}
	if resolved, err := filepath.EvalSymlinks(home); err == nil {
		home = resolved
	}
	if rel, err := filepath.Rel(home, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "the file cannot go in addition's data dir; write it somewhere else"}
	}
	return nil
}

func (s *Service) exportPassphrase(choose bool) (passphrase string, generated bool, err error) {
	if !choose {
		p, err := bundle.GeneratePassphrase()
		if err != nil {
			return "", false, &Error{Code: "bundle", Message: "generating a passphrase: " + err.Error(), Exit: ExitInternal}
		}
		return p, true, nil
	}
	first, err := s.readPassphrase("Passphrase for the bundle: ")
	if err != nil {
		return "", false, err
	}
	if err := bundle.CheckPassphrase(first); err != nil {
		return "", false, &Error{Code: "weak-passphrase", Exit: ExitUsage, Message: fmt.Sprintf(
			"that passphrase is too weak (need %d+ characters and about %d bits); leave out --passphrase to get a generated one",
			16, bundle.MinPassphraseBits)}
	}
	second, err := s.readPassphrase("Again: ")
	if err != nil {
		return "", false, err
	}
	if second != first {
		return "", false, &Error{Code: "passphrase-mismatch", Exit: ExitUsage, Message: "the two passphrases differ; nothing was written"}
	}
	return first, false, nil
}

func (s *Service) readPassphrase(prompt string) (string, error) {
	if tty, closeTTY, err := s.terminal(); err == nil {
		_, _ = fmt.Fprint(tty, prompt)
		closeTTY()
	}
	p, err := s.d.Prompter.ReadSecret()
	if err != nil {
		return "", &Error{Code: "no-passphrase", Exit: ExitUsage, Message: "could not read a passphrase from the terminal"}
	}
	return p, nil
}

// buildPayload chooses what the bundle carries. A rotating refresh token never leaves this device.
func buildPayload(c *catalog.Catalog, snap vault.Snapshot, o ExportOptions) (bundle.Payload, []SkippedEntry, error) {
	payload := bundle.Payload{Clients: []bundle.Client{}, Accounts: []bundle.Account{}, Defaults: map[string]string{}}
	skipped := []SkippedEntry{}
	if o.ClientsOnly {
		payload.ClientsOnly = true
		for _, cl := range snap.Clients {
			payload.Clients = append(payload.Clients, bundle.Client{Provider: cl.Provider, ClientID: cl.ClientID, ClientSecret: cl.ClientSecret})
		}
		return payload, skipped, nil
	}
	selected, err := selectAccounts(snap.Accounts, o.Only)
	if err != nil {
		return payload, nil, err
	}
	roots := map[string]bool{}
	for _, a := range selected {
		ref := a.Provider + ":" + a.Alias
		p, known := c.Provider(a.Provider)
		cred, hasCred := snap.Credentials[a.ID]
		if !known {
			skipped = append(skipped, SkippedEntry{Account: ref, Reason: "unknown-provider"})
			continue
		}
		if hasCred && cred.RefreshToken != "" && p.OAuth2 != nil && p.OAuth2.RotatesRefreshTokens() {
			skipped = append(skipped, SkippedEntry{Account: ref, Reason: "rotating-refresh-token",
				Next: fmt.Sprintf("addition connect %s --as %s", a.Provider, a.Alias)})
			continue
		}
		acct := bundle.Account{Provider: a.Provider, Alias: a.Alias, Identity: a.Identity, Subject: a.Subject, Scopes: a.Scopes, Status: a.Status}
		if hasCred {
			acct.Credential = &bundle.Credential{Kind: cred.Kind, AccessToken: cred.AccessToken, RefreshToken: cred.RefreshToken,
				TokenType: cred.TokenType, ExpiresAt: cred.ExpiresAt, IssuerClientID: cred.IssuerClientID}
			if cred.Kind != vault.KindAPIKey {
				roots[p.IdentityRoot] = true
			}
		}
		payload.Accounts = append(payload.Accounts, acct)
		if snap.Defaults[a.Provider] == a.Alias {
			payload.Defaults[a.Provider] = a.Alias
		}
	}
	for _, cl := range snap.Clients {
		if o.Only == nil || roots[cl.Provider] {
			payload.Clients = append(payload.Clients, bundle.Client{Provider: cl.Provider, ClientID: cl.ClientID, ClientSecret: cl.ClientSecret})
		}
	}
	return payload, skipped, nil
}

func selectAccounts(all []vault.Account, only []string) ([]vault.Account, error) {
	if only == nil {
		return all, nil
	}
	var out []vault.Account
	for n, ref := range only {
		i := slices.IndexFunc(all, func(a vault.Account) bool { return a.Provider+":"+a.Alias == ref })
		if i < 0 {
			// The entry is not repeated: a token pasted where an alias belongs must not reach stderr.
			return nil, &Error{Code: "unknown-account", Exit: ExitUsage, Message: fmt.Sprintf(
				"--only entry %d names no account here (see `addition accounts list`)", n+1)}
		}
		if !slices.ContainsFunc(out, func(a vault.Account) bool { return a.ID == all[i].ID }) {
			out = append(out, all[i])
		}
	}
	return out, nil
}

// writeBundle writes the bundle to w for "-", else to its file.
func writeBundle(w io.Writer, o ExportOptions, data []byte) error {
	if o.Output == "-" {
		_, err := w.Write(data)
		return err
	}
	return writePrivateFile(o.Output, o.Force, data)
}

// writePrivateFile writes data 0600. Without force it never replaces a file; with it the new file
// is renamed over the old one, so a failure leaves the old one whole.
func writePrivateFile(path string, force bool, data []byte) error {
	fail := func(err error) error {
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "writing " + path + ": " + err.Error()}
	}
	if !force {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return &Error{Code: "file-exists", Exit: ExitUsage, Message: path + " exists; pass --force to replace it"}
		}
		if err != nil {
			return fail(err)
		}
		created, statErr := f.Stat()
		if err := writeAndSync(f, data); err != nil {
			// Remove only the file this write created, never one swapped in at that path since.
			if now, err := os.Lstat(path); statErr == nil && err == nil && os.SameFile(created, now) {
				_ = os.Remove(path)
			}
			return fail(err)
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".addition-*")
	if err != nil {
		return fail(err)
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fail(err)
	}
	if err := writeAndSync(tmp, data); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fail(err)
	}
	return nil
}

func writeAndSync(f *os.File, data []byte) error {
	_, err := f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	return err
}

// ImportOptions are the flags of `vault import`.
type ImportOptions struct {
	SkipExisting bool
	Replace      bool
	KeyFile      bool
}

// ImportVault opens the bundle in file with a passphrase read from the terminal and adds its clients and
// accounts, creating the vault first if there is none; for a person at a terminal only.
func (s *Service) ImportVault(ctx context.Context, file string, o ImportOptions) (ImportSummary, error) {
	if err := s.RequireHuman("vault import"); err != nil {
		return ImportSummary{}, err
	}
	data, err := readBundleFile(file)
	if err != nil {
		return ImportSummary{}, err
	}
	passphrase, err := s.readPassphrase("Passphrase: ")
	if err != nil {
		return ImportSummary{}, err
	}
	payload, _, err := bundle.Open(data, passphrase)
	if err != nil {
		return ImportSummary{}, bundleError(err)
	}
	c, err := s.loadCatalog()
	if err != nil {
		return ImportSummary{}, err
	}
	st, err := s.openOrCreateVault(ctx, o.KeyFile)
	if err != nil {
		return ImportSummary{}, err
	}
	defer st.Close()
	var summary ImportSummary
	err = st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		plan, err := planImport(ctx, tx, c, payload, o)
		if err != nil {
			return err
		}
		summary, err = plan.apply(ctx, tx, c)
		if err != nil {
			return err
		}
		return tx.Audit(ctx, vault.VaultImportEvent{Clients: summary.Clients, Accounts: summary.Accounts})
	})
	if err != nil {
		var typed *Error
		if errors.As(err, &typed) {
			return ImportSummary{}, typed
		}
		return ImportSummary{}, vaultError(err)
	}
	return summary, nil
}

func readBundleFile(file string) ([]byte, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, &Error{Code: "bad-bundle", Exit: ExitUsage, Message: "reading " + file + ": " + err.Error()}
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBundleBytes+1))
	if err != nil || len(data) > maxBundleBytes {
		return nil, &Error{Code: "bad-bundle", Exit: ExitUsage, Message: file + " is not a readable bundle"}
	}
	return data, nil
}

func bundleError(err error) *Error {
	if errors.Is(err, bundle.ErrWrongPassphrase) {
		return &Error{Code: "wrong-passphrase", Exit: ExitUsage, Message: "wrong passphrase, or the bundle was changed; nothing was imported"}
	}
	return &Error{Code: "bad-bundle", Exit: ExitUsage, Message: err.Error()}
}

func (s *Service) openOrCreateVault(ctx context.Context, keyFile bool) (*vault.Store, error) {
	st, err := vault.Open(ctx, s.d.Env)
	if errors.Is(err, vault.ErrNotInitialized) {
		if _, err := vault.Init(ctx, s.d.Env, vault.InitOptions{KeyFile: keyFile}); err != nil {
			return nil, vaultError(err)
		}
		st, err = vault.Open(ctx, s.d.Env)
	}
	if err != nil {
		return nil, vaultError(err)
	}
	if err := s.classifyRefreshTokens(ctx, st); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// ImportSummary reports what an import added, skipped and replaced.
type ImportSummary struct {
	Clients     int            `json:"clients"`
	Accounts    int            `json:"accounts"`
	Skipped     []SkippedEntry `json:"skipped"`
	Replaced    []string       `json:"replaced"`
	NeedsReauth []string       `json:"needs_reauth"`
}

// importPlan is what an import will do, decided in full before anything is written.
type importPlan struct {
	clients     []bundle.Client
	accounts    []bundle.Account
	replace     []string // refs of existing accounts the bundle replaces
	needsReauth []vault.Account
	defaults    map[string]string
	skipped     []SkippedEntry
}

func planImport(ctx context.Context, tx *vault.Tx, c *catalog.Catalog, p bundle.Payload, o ImportOptions) (importPlan, error) {
	existingClients, err := tx.ListOAuthClients(ctx)
	if err != nil {
		return importPlan{}, err
	}
	existingAccounts, err := tx.ListAccounts(ctx, "")
	if err != nil {
		return importPlan{}, err
	}
	rootOf := func(provider string) string {
		root, err := c.IdentityRoot(provider)
		if err != nil {
			return ""
		}
		return root
	}
	tokenAccounts, neverRefreshed, err := credentialKinds(ctx, tx, existingAccounts)
	if err != nil {
		return importPlan{}, err
	}
	// usesClient reports whether a's credentials came from the OAuth client of root; a token account's never did.
	usesClient := func(a vault.Account, root string) bool { return rootOf(a.Provider) == root && !tokenAccounts[a.ID] }
	inBundle := map[string]bool{}
	for _, a := range p.Accounts {
		inBundle[a.Provider+":"+a.Alias] = true
	}
	plan := importPlan{defaults: p.Defaults, skipped: []SkippedEntry{}}
	var conflicts []string
	skippedRoots := map[string]bool{}

	for _, cl := range p.Clients {
		i := slices.IndexFunc(existingClients, func(e vault.OAuthClient) bool { return e.Provider == cl.Provider })
		if i < 0 || existingClients[i].ClientID == cl.ClientID && existingClients[i].ClientSecret == cl.ClientSecret {
			plan.clients = append(plan.clients, cl)
			continue
		}
		var stranded []string
		for _, a := range existingAccounts {
			if usesClient(a, cl.Provider) && !inBundle[a.Provider+":"+a.Alias] {
				stranded = append(stranded, a.Provider+":"+a.Alias)
			}
		}
		switch {
		case o.Replace && existingClients[i].ClientID == cl.ClientID:
			// Only the secret changed: the same client issued every refresh token there, so they all stay.
			plan.clients = append(plan.clients, cl)
		case o.SkipExisting:
			skippedRoots[cl.Provider] = true
			plan.skipped = append(plan.skipped, SkippedEntry{Client: cl.Provider, Reason: "exists"})
		case o.Replace && p.ClientsOnly:
			plan.clients = append(plan.clients, cl)
			for _, a := range existingAccounts {
				if usesClient(a, cl.Provider) && !neverRefreshed[a.ID] {
					plan.needsReauth = append(plan.needsReauth, a)
				}
			}
		case o.Replace && len(stranded) == 0:
			plan.clients = append(plan.clients, cl)
		case o.Replace:
			conflicts = append(conflicts, fmt.Sprintf("client %s (--replace needs every %s account here in the bundle; missing %s)",
				cl.Provider, cl.Provider, strings.Join(stranded, ", ")))
		default:
			conflicts = append(conflicts, "client "+cl.Provider)
		}
	}

	for _, a := range p.Accounts {
		ref := a.Provider + ":" + a.Alias
		if _, known := c.Provider(a.Provider); !known {
			plan.skipped = append(plan.skipped, SkippedEntry{Account: ref, Reason: "unknown-provider"})
			continue
		}
		if skippedRoots[rootOf(a.Provider)] {
			plan.skipped = append(plan.skipped, SkippedEntry{Account: ref, Reason: "client-exists"})
			continue
		}
		exists := slices.ContainsFunc(existingAccounts, func(e vault.Account) bool { return e.Provider == a.Provider && e.Alias == a.Alias })
		switch {
		case !exists:
		case o.SkipExisting:
			plan.skipped = append(plan.skipped, SkippedEntry{Account: ref, Reason: "exists"})
			continue
		case o.Replace:
			// Replacing the holder of an alias in conflict would hand the alias to the other claimant unseen.
			if conflict, err := tx.AliasInConflict(ctx, a.Provider, a.Alias); err != nil {
				return importPlan{}, err
			} else if conflict {
				return importPlan{}, aliasConflict(a.Provider, a.Alias)
			}
			plan.replace = append(plan.replace, ref)
		default:
			conflicts = append(conflicts, ref)
			continue
		}
		plan.accounts = append(plan.accounts, a)
	}
	if len(conflicts) > 0 {
		return importPlan{}, &Error{Code: "import-conflict", Exit: ExitUsage, Message: "already here: " + strings.Join(conflicts, "; ") +
			"; nothing was imported. Pass --skip-existing to keep them, or --replace to take the bundle's"}
	}
	return plan, nil
}

// credentialKinds reports which accounts hold a token the user created, and which hold an OAuth access token
// with no refresh token: neither depends on the OAuth client.
func credentialKinds(ctx context.Context, tx *vault.Tx, accounts []vault.Account) (apiKeys, neverRefreshed map[int64]bool, err error) {
	apiKeys, neverRefreshed = map[int64]bool{}, map[int64]bool{}
	for _, a := range accounts {
		cred, err := tx.GetCredential(ctx, a.ID)
		if errors.Is(err, vault.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		apiKeys[a.ID] = cred.Kind == vault.KindAPIKey
		neverRefreshed[a.ID] = cred.Kind != vault.KindAPIKey && cred.RefreshToken == ""
	}
	return apiKeys, neverRefreshed, nil
}

func (plan importPlan) apply(ctx context.Context, tx *vault.Tx, c *catalog.Catalog) (ImportSummary, error) {
	summary := ImportSummary{Skipped: plan.skipped, Replaced: []string{}, NeedsReauth: []string{}}
	for _, cl := range plan.clients {
		if err := tx.PutOAuthClient(ctx, vault.OAuthClient{Provider: cl.Provider, ClientID: cl.ClientID, ClientSecret: cl.ClientSecret}); err != nil {
			return summary, err
		}
		summary.Clients++
	}
	for _, a := range plan.needsReauth {
		a.Status = vault.AccountNeedsReauth
		if _, err := tx.UpdateAccount(ctx, a); err != nil {
			return summary, err
		}
		if err := forgetRefreshToken(ctx, tx, a.ID); err != nil {
			return summary, err
		}
		summary.NeedsReauth = append(summary.NeedsReauth, a.Provider+":"+a.Alias)
	}
	for _, a := range plan.accounts {
		ref := a.Provider + ":" + a.Alias
		if slices.Contains(plan.replace, ref) {
			if err := tx.RemoveAccount(ctx, a.Provider, a.Alias); err != nil {
				return summary, err
			}
			summary.Replaced = append(summary.Replaced, ref)
		}
		created, err := tx.CreateAccount(ctx, vault.Account{Provider: a.Provider, Alias: a.Alias, Identity: a.Identity,
			Subject: a.Subject, Scopes: a.Scopes, Status: a.Status})
		if err != nil {
			return summary, err
		}
		if a.Credential != nil {
			cred := vault.Credential{Kind: a.Credential.Kind, AccessToken: a.Credential.AccessToken, RefreshToken: a.Credential.RefreshToken,
				TokenType: a.Credential.TokenType, ExpiresAt: a.Credential.ExpiresAt, RefreshPortable: refreshPortable(c, a.Provider),
				IssuerClientID: a.Credential.IssuerClientID}
			if err := tx.PutCredential(ctx, created.ID, cred); err != nil {
				return summary, err
			}
		}
		summary.Accounts++
	}
	return summary, plan.applyDefaults(ctx, tx)
}

// applyDefaults runs after every account is in place, since replacing an account clears its default.
func (plan importPlan) applyDefaults(ctx context.Context, tx *vault.Tx) error {
	for _, a := range plan.accounts {
		if plan.defaults[a.Provider] != a.Alias {
			continue
		}
		if _, err := tx.DefaultAccount(ctx, a.Provider); errors.Is(err, vault.ErrNotFound) {
			if err := tx.SetDefaultAccount(ctx, a.Provider, a.Alias); err != nil {
				return err
			}
		}
	}
	return nil
}

// forgetRefreshToken drops a refresh token issued to a client that was replaced, with the access token it
// renewed: it can never refresh again, a reconnect that returns none must not fall back to it, and the
// access token, this device's cache, must not become the synced credential.
func forgetRefreshToken(ctx context.Context, tx *vault.Tx, accountID int64) error {
	cred, err := tx.GetCredential(ctx, accountID)
	if errors.Is(err, vault.ErrNotFound) || err == nil && cred.RefreshToken == "" {
		return nil
	}
	if err != nil {
		return err
	}
	cred.RefreshToken, cred.IssuerClientID, cred.AccessToken, cred.ExpiresAt = "", "", "", time.Time{}
	return tx.RefreshCredential(ctx, accountID, cred)
}

// refreshPortable reports whether the provider's refresh tokens may leave this device: it does not rotate them.
func refreshPortable(c *catalog.Catalog, provider string) bool {
	p, ok := c.Provider(provider)
	return ok && p.OAuth2 != nil && !p.OAuth2.RotatesRefreshTokens()
}
