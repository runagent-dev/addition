package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/bundle"
	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/vault"
)

// maxBundleBytes bounds what `vault import` reads; a real bundle is a few kilobytes.
const maxBundleBytes = 16 << 20

func newVaultCmd(d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vault",
		Short: "Move the vault between machines as a passphrase-sealed bundle",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newVaultExportCmd(d), newVaultImportCmd(d))
	return cmd
}

// requireHuman refuses unless a person is at the terminal: a bundle is every token behind a passphrase,
// so an agent must not be able to make or load one.
func requireHuman(d deps, what string) error {
	if d.prompter == nil || !d.prompter.Interactive() {
		return &Error{Code: "human-only", Exit: ExitPolicyDenied,
			Message: what + " needs a person at a terminal; run it yourself in a shell, not through an agent"}
	}
	return nil
}

type skippedEntry struct {
	Account string `json:"account,omitempty"`
	Client  string `json:"client,omitempty"`
	Reason  string `json:"reason"`
	Next    string `json:"next,omitempty"`
}

type exportOptions struct {
	output      string
	only        []string
	clientsOnly bool
	choose      bool
	force       bool
}

func newVaultExportCmd(d deps) *cobra.Command {
	var o exportOptions
	cmd := &cobra.Command{
		Use:   "export -o <file|-> [--only app:alias,...] [--clients-only] [--passphrase] [--force]",
		Short: "Write the OAuth clients and accounts to a passphrase-sealed bundle (human only)",
		Long: "Seal the OAuth clients, accounts and their credentials into one file, for `addition vault import`\n" +
			"on another machine or after a reinstall. A random passphrase is shown once on the terminal;\n" +
			"--passphrase asks for your own instead. Accounts whose refresh token rotates are skipped: connect\n" +
			"them again where you import. Needs a person at a terminal.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runExport(cmd, d, o) },
	}
	cmd.Flags().StringVarP(&o.output, "output", "o", "", "the bundle file to write, or - for stdout")
	cmd.Flags().StringSliceVar(&o.only, "only", nil, "export only these accounts (app:alias, comma-separated) and the clients they need")
	cmd.Flags().BoolVar(&o.clientsOnly, "clients-only", false, "export the OAuth clients and no account")
	cmd.Flags().BoolVar(&o.choose, "passphrase", false, "type your own random passphrase instead of getting a generated one (never a phrase or quotation)")
	cmd.Flags().BoolVar(&o.force, "force", false, "replace the file if it exists")
	_ = cmd.MarkFlagRequired("output")
	cmd.MarkFlagsMutuallyExclusive("only", "clients-only")
	return cmd
}

func runExport(cmd *cobra.Command, d deps, o exportOptions) error {
	if err := requireHuman(d, "vault export"); err != nil {
		return err
	}
	tty, closeTTY, err := d.terminal()
	if err != nil {
		return err
	}
	defer closeTTY()
	toStdout := o.output == "-"
	if !toStdout {
		if err := outsideDataDir(d.env, o.output); err != nil {
			return err
		}
	}
	if !toStdout && !o.force {
		if _, err := os.Lstat(o.output); err == nil {
			return &Error{Code: "file-exists", Exit: ExitUsage, Message: o.output + " exists; pass --force to replace it"}
		}
	}
	passphrase, generated, err := exportPassphrase(d, o.choose)
	if err != nil {
		return err
	}
	c, err := d.loadCatalog()
	if err != nil {
		return err
	}
	s, err := d.openVault(cmd.Context())
	if err != nil {
		return err
	}
	defer s.Close()
	snap, err := s.Snapshot(cmd.Context())
	if err != nil {
		return vaultError(err)
	}
	payload, skipped, err := buildPayload(c, snap, o)
	if err != nil {
		return err
	}
	data, err := bundle.Seal(payload, passphrase, d.now())
	if err != nil {
		return &Error{Code: "bundle", Message: "sealing the bundle: " + err.Error(), Exit: ExitInternal}
	}
	if len(data) > maxBundleBytes {
		return &Error{Code: "bundle-too-large", Exit: ExitUsage, Message: fmt.Sprintf(
			"the bundle would be over %d MiB, more than import reads; export fewer accounts with --only", maxBundleBytes>>20)}
	}
	if err := s.Audit(cmd.Context(), vault.VaultExportEvent{Clients: len(payload.Clients), Accounts: len(payload.Accounts)}); err != nil {
		return vaultError(err)
	}
	// The passphrase is shown before the bundle exists, so no bundle is left that nobody can open.
	if generated {
		if _, err := fmt.Fprintf(tty, "Passphrase (shown once; keep it apart from the file):\n\n    %s\n\n", passphrase); err != nil {
			return &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the passphrase on the terminal; nothing was written"}
		}
	}
	if err := writeBundle(cmd, o, data); err != nil {
		return err
	}
	file := o.output
	if !toStdout {
		if abs, err := filepath.Abs(o.output); err == nil {
			file = abs
		}
	}
	summary := map[string]any{"file": file, "clients": len(payload.Clients), "accounts": len(payload.Accounts), "skipped": skipped}
	if toStdout {
		return writeJSON(tty, summary)
	}
	return writeJSON(cmd.OutOrStdout(), summary)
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
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "the bundle cannot go in addition's data dir; write it somewhere else"}
	}
	return nil
}

func exportPassphrase(d deps, choose bool) (passphrase string, generated bool, err error) {
	if !choose {
		p, err := bundle.GeneratePassphrase()
		if err != nil {
			return "", false, &Error{Code: "bundle", Message: "generating a passphrase: " + err.Error(), Exit: ExitInternal}
		}
		return p, true, nil
	}
	first, err := readPassphrase(d, "Passphrase for the bundle: ")
	if err != nil {
		return "", false, err
	}
	if err := bundle.CheckPassphrase(first); err != nil {
		return "", false, &Error{Code: "weak-passphrase", Exit: ExitUsage, Message: fmt.Sprintf(
			"that passphrase is too weak (need %d+ characters and about %d bits); leave out --passphrase to get a generated one",
			16, bundle.MinPassphraseBits)}
	}
	second, err := readPassphrase(d, "Again: ")
	if err != nil {
		return "", false, err
	}
	if second != first {
		return "", false, &Error{Code: "passphrase-mismatch", Exit: ExitUsage, Message: "the two passphrases differ; nothing was written"}
	}
	return first, false, nil
}

func readPassphrase(d deps, prompt string) (string, error) {
	if tty, closeTTY, err := d.terminal(); err == nil {
		_, _ = fmt.Fprint(tty, prompt)
		closeTTY()
	}
	p, err := d.prompter.ReadSecret()
	if err != nil {
		return "", &Error{Code: "no-passphrase", Exit: ExitUsage, Message: "could not read a passphrase from the terminal"}
	}
	return p, nil
}

// buildPayload chooses what the bundle carries. A rotating refresh token never leaves this device.
func buildPayload(c *catalog.Catalog, snap vault.Snapshot, o exportOptions) (bundle.Payload, []skippedEntry, error) {
	payload := bundle.Payload{Clients: []bundle.Client{}, Accounts: []bundle.Account{}, Defaults: map[string]string{}}
	skipped := []skippedEntry{}
	if o.clientsOnly {
		payload.ClientsOnly = true
		for _, cl := range snap.Clients {
			payload.Clients = append(payload.Clients, bundle.Client{Provider: cl.Provider, ClientID: cl.ClientID, ClientSecret: cl.ClientSecret})
		}
		return payload, skipped, nil
	}
	selected, err := selectAccounts(snap.Accounts, o.only)
	if err != nil {
		return payload, nil, err
	}
	roots := map[string]bool{}
	for _, a := range selected {
		ref := a.Provider + ":" + a.Alias
		p, known := c.Provider(a.Provider)
		cred, hasCred := snap.Credentials[a.ID]
		if !known {
			skipped = append(skipped, skippedEntry{Account: ref, Reason: "unknown-provider"})
			continue
		}
		if hasCred && cred.RefreshToken != "" && p.OAuth2 != nil && p.OAuth2.RotatesRefreshTokens() {
			skipped = append(skipped, skippedEntry{Account: ref, Reason: "rotating-refresh-token",
				Next: fmt.Sprintf("addition connect %s --as %s", a.Provider, a.Alias)})
			continue
		}
		acct := bundle.Account{Provider: a.Provider, Alias: a.Alias, Identity: a.Identity, Subject: a.Subject, Scopes: a.Scopes, Status: a.Status}
		if hasCred {
			acct.Credential = &bundle.Credential{Kind: cred.Kind, AccessToken: cred.AccessToken, RefreshToken: cred.RefreshToken,
				TokenType: cred.TokenType, ExpiresAt: cred.ExpiresAt}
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
		if o.only == nil || roots[cl.Provider] {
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

// writeBundle writes the bundle 0600. Without --force it never replaces a file; with it the new file
// is renamed over the old one, so a failure leaves the old one whole.
func writeBundle(cmd *cobra.Command, o exportOptions, data []byte) error {
	if o.output == "-" {
		_, err := cmd.OutOrStdout().Write(data)
		return err
	}
	fail := func(err error) error {
		return &Error{Code: "bad-output", Exit: ExitUsage, Message: "writing " + o.output + ": " + err.Error()}
	}
	if !o.force {
		f, err := os.OpenFile(o.output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			return &Error{Code: "file-exists", Exit: ExitUsage, Message: o.output + " exists; pass --force to replace it"}
		}
		if err != nil {
			return fail(err)
		}
		created, statErr := f.Stat()
		if err := writeAndSync(f, data); err != nil {
			// Remove only the file this export created, never one swapped in at that path since.
			if now, err := os.Lstat(o.output); statErr == nil && err == nil && os.SameFile(created, now) {
				_ = os.Remove(o.output)
			}
			return fail(err)
		}
		return nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(o.output), ".addition-bundle-*")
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
	if err := os.Rename(tmp.Name(), o.output); err != nil {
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

type importOptions struct {
	skipExisting bool
	replace      bool
	keyFile      bool
}

func newVaultImportCmd(d deps) *cobra.Command {
	var o importOptions
	cmd := &cobra.Command{
		Use:   "import <file> [--skip-existing | --replace] [--key-file]",
		Short: "Load a bundle made by `addition vault export` (human only)",
		Long: "Open a bundle with its passphrase and add its OAuth clients and accounts to this vault, creating the\n" +
			"vault first if there is none (--key-file as for `addition init`). Nothing is written if any account\n" +
			"or client clashes, unless --skip-existing (keep what is here) or --replace (take the bundle's).\n" +
			"Needs a person at a terminal.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error { return runImport(cmd, d, args[0], o) },
	}
	cmd.Flags().BoolVar(&o.skipExisting, "skip-existing", false, "keep accounts and clients already here, and skip the bundle's")
	cmd.Flags().BoolVar(&o.replace, "replace", false, "replace accounts and clients already here with the bundle's")
	cmd.Flags().BoolVar(&o.keyFile, "key-file", false, "when this creates the vault, keep its master key in a 0600 file, as init --key-file does")
	cmd.MarkFlagsMutuallyExclusive("skip-existing", "replace")
	return cmd
}

func runImport(cmd *cobra.Command, d deps, file string, o importOptions) error {
	if err := requireHuman(d, "vault import"); err != nil {
		return err
	}
	data, err := readBundleFile(file)
	if err != nil {
		return err
	}
	passphrase, err := readPassphrase(d, "Passphrase: ")
	if err != nil {
		return err
	}
	payload, _, err := bundle.Open(data, passphrase)
	if err != nil {
		return bundleError(err)
	}
	c, err := d.loadCatalog()
	if err != nil {
		return err
	}
	s, err := openOrCreateVault(cmd.Context(), d, o.keyFile)
	if err != nil {
		return err
	}
	defer s.Close()
	var summary importSummary
	err = s.WithImmediateTx(cmd.Context(), func(tx *vault.Tx) error {
		plan, err := planImport(cmd.Context(), tx, c, payload, o)
		if err != nil {
			return err
		}
		summary, err = plan.apply(cmd.Context(), tx)
		if err != nil {
			return err
		}
		return tx.Audit(cmd.Context(), vault.VaultImportEvent{Clients: summary.Clients, Accounts: summary.Accounts})
	})
	if err != nil {
		var typed *Error
		if errors.As(err, &typed) {
			return typed
		}
		return vaultError(err)
	}
	return writeJSON(cmd.OutOrStdout(), summary)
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

func openOrCreateVault(ctx context.Context, d deps, keyFile bool) (*vault.Store, error) {
	s, err := vault.Open(ctx, d.env)
	if errors.Is(err, vault.ErrNotInitialized) {
		if _, err := vault.Init(ctx, d.env, vault.InitOptions{KeyFile: keyFile}); err != nil {
			return nil, vaultError(err)
		}
		s, err = vault.Open(ctx, d.env)
	}
	if err != nil {
		return nil, vaultError(err)
	}
	return s, nil
}

type importSummary struct {
	Clients     int            `json:"clients"`
	Accounts    int            `json:"accounts"`
	Skipped     []skippedEntry `json:"skipped"`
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
	skipped     []skippedEntry
}

func planImport(ctx context.Context, tx *vault.Tx, c *catalog.Catalog, p bundle.Payload, o importOptions) (importPlan, error) {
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
	tokenAccounts, err := apiKeyAccounts(ctx, tx, existingAccounts)
	if err != nil {
		return importPlan{}, err
	}
	// usesClient reports whether a's credentials came from the OAuth client of root; a token account's never did.
	usesClient := func(a vault.Account, root string) bool { return rootOf(a.Provider) == root && !tokenAccounts[a.ID] }
	inBundle := map[string]bool{}
	for _, a := range p.Accounts {
		inBundle[a.Provider+":"+a.Alias] = true
	}
	plan := importPlan{defaults: p.Defaults, skipped: []skippedEntry{}}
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
		case o.skipExisting:
			skippedRoots[cl.Provider] = true
			plan.skipped = append(plan.skipped, skippedEntry{Client: cl.Provider, Reason: "exists"})
		case o.replace && p.ClientsOnly:
			plan.clients = append(plan.clients, cl)
			for _, a := range existingAccounts {
				if usesClient(a, cl.Provider) {
					plan.needsReauth = append(plan.needsReauth, a)
				}
			}
		case o.replace && len(stranded) == 0:
			plan.clients = append(plan.clients, cl)
		case o.replace:
			conflicts = append(conflicts, fmt.Sprintf("client %s (--replace needs every %s account here in the bundle; missing %s)",
				cl.Provider, cl.Provider, strings.Join(stranded, ", ")))
		default:
			conflicts = append(conflicts, "client "+cl.Provider)
		}
	}

	for _, a := range p.Accounts {
		ref := a.Provider + ":" + a.Alias
		if _, known := c.Provider(a.Provider); !known {
			plan.skipped = append(plan.skipped, skippedEntry{Account: ref, Reason: "unknown-provider"})
			continue
		}
		if skippedRoots[rootOf(a.Provider)] {
			plan.skipped = append(plan.skipped, skippedEntry{Account: ref, Reason: "client-exists"})
			continue
		}
		exists := slices.ContainsFunc(existingAccounts, func(e vault.Account) bool { return e.Provider == a.Provider && e.Alias == a.Alias })
		switch {
		case !exists:
		case o.skipExisting:
			plan.skipped = append(plan.skipped, skippedEntry{Account: ref, Reason: "exists"})
			continue
		case o.replace:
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

func apiKeyAccounts(ctx context.Context, tx *vault.Tx, accounts []vault.Account) (map[int64]bool, error) {
	out := map[int64]bool{}
	for _, a := range accounts {
		cred, err := tx.GetCredential(ctx, a.ID)
		if errors.Is(err, vault.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out[a.ID] = cred.Kind == vault.KindAPIKey
	}
	return out, nil
}

func (plan importPlan) apply(ctx context.Context, tx *vault.Tx) (importSummary, error) {
	summary := importSummary{Skipped: plan.skipped, Replaced: []string{}, NeedsReauth: []string{}}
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
				TokenType: a.Credential.TokenType, ExpiresAt: a.Credential.ExpiresAt}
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

// forgetRefreshToken drops a refresh token issued to a client that was replaced: it can never refresh again,
// and a reconnect that returns none must not fall back to it.
func forgetRefreshToken(ctx context.Context, tx *vault.Tx, accountID int64) error {
	cred, err := tx.GetCredential(ctx, accountID)
	if errors.Is(err, vault.ErrNotFound) || err == nil && cred.RefreshToken == "" {
		return nil
	}
	if err != nil {
		return err
	}
	cred.RefreshToken = ""
	return tx.PutCredential(ctx, accountID, cred)
}
