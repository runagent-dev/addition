package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/crypto"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	checkOK   = "ok"
	checkWarn = "warn"
	checkFail = "fail"
	checkSkip = "skip"
)

const (
	codeLegacy         = "legacy"
	codeNeedsReauth    = "needs-reauth"
	codeNoCredential   = "no-credential"
	codeNoRefreshToken = "no-refresh-token"
	codeScopesMissing  = "scopes-missing"
)

const (
	fixInitVault = "addition init"
	fixHome      = "set ADDITION_HOME to an absolute path"
)

// DoctorCheck is one finding of doctor.
type DoctorCheck struct {
	ID      string `json:"id"`
	Status  string `json:"status"`
	Code    string `json:"code,omitempty"`
	Summary string `json:"summary"`
	Fix     string `json:"fix,omitempty"`
	Hint    string `json:"hint,omitempty"`
	// actionable marks a warning the user has to act on, which keeps the report from being ok.
	actionable bool
}

func (c DoctorCheck) blocking() bool { return c.Status == checkFail || c.actionable }

// DoctorReport is doctor's whole verdict.
type DoctorReport struct {
	OK      bool          `json:"ok"`
	Version string        `json:"version"`
	Home    string        `json:"home"`
	Checks  []DoctorCheck `json:"checks"`
	Next    *string       `json:"next"`
}

// DoctorOptions are the flags of `doctor`; Notices receives JSON notices from the live probes.
type DoctorOptions struct {
	Live    bool
	Notices io.Writer
}

// Doctor opens the vault like any other command and reports one snapshot of it: everything it says
// about clients, accounts and the key source comes from a single read transaction. A report that is
// not ok comes with a needs-action error; a nil report means doctor itself failed.
func (s *Service) Doctor(ctx context.Context, o DoctorOptions) (*DoctorReport, error) {
	cat, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	rep := DoctorReport{Version: s.d.Version, Checks: []DoctorCheck{}}
	if rep.Home, err = vault.ResolveHome(s.d.Env); err != nil {
		rep.Checks = append(rep.Checks, DoctorCheck{ID: "vault", Status: checkFail, Summary: "the data dir cannot be located", Fix: fixHome})
		return finishDoctor(rep)
	}
	if missing := databaseChecks(rep.Home); missing != nil {
		rep.Checks = append(rep.Checks, missing...)
		return finishDoctor(rep)
	}
	open := vault.Open
	if s.d.ReadOnly {
		open = vault.OpenReadOnly
	}
	store, err := open(ctx, s.d.Env)
	if err != nil {
		failed, ok := openFailureChecks(rep.Home, err)
		if !ok {
			return nil, vaultError(err)
		}
		rep.Checks = append(rep.Checks, failed...)
		return finishDoctor(rep)
	}
	defer store.Close()
	if !s.d.ReadOnly {
		if err := s.classifyRefreshTokens(ctx, store); err != nil {
			return nil, err
		}
	}
	snap, err := store.Snapshot(ctx)
	if err != nil {
		return nil, vaultError(err)
	}

	session := &accountSession{catalog: cat, store: store}
	clientIDs := map[string]string{}
	for _, c := range snap.Clients {
		clientIDs[c.Provider] = c.ClientID
	}
	accounts := session.accountChecks(ctx, snap, s.now())
	rep.Checks = append(rep.Checks,
		DoctorCheck{ID: "vault", Status: checkOK, Summary: fmt.Sprintf("the vault is initialised (schema %d)", vault.SchemaVersion)},
		DoctorCheck{ID: "master-key", Status: checkOK, Summary: fmt.Sprintf("the master key unlocks the vault (recorded source: %s)", snap.KeySource)},
	)
	notes, err := store.UpgradeNotes(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	if len(notes) > 0 {
		rep.Checks = append(rep.Checks, DoctorCheck{ID: "vault-upgrade", Status: checkWarn, actionable: true,
			Summary: "the upgrade for sync had to drop values too large to sync: " + strings.Join(notes, "; ")})
	}
	rep.Checks = append(rep.Checks, session.clientChecks(clientIDs, snap)...)
	rep.Checks = append(rep.Checks, accounts.checks...)
	rep.Checks = append(rep.Checks, session.cloudSetupChecks(snap, clientIDs)...)
	if o.Live {
		probes, err := session.liveChecks(ctx, s, o.Notices, accounts)
		if err != nil {
			return nil, err
		}
		rep.Checks = append(rep.Checks, probes...)
	}
	return finishDoctor(rep)
}

const databaseFile = "addition.db"

// databaseChecks stats the vault file without opening it, so a missing data dir or database creates nothing.
// It returns nil when the file is there.
func databaseChecks(home string) []DoctorCheck {
	_, err := os.Stat(filepath.Join(home, databaseFile))
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fs.ErrNotExist):
		return []DoctorCheck{
			{ID: "vault", Status: checkFail, Summary: "there is no vault in the data dir yet", Fix: fixInitVault},
			{ID: "master-key", Status: checkSkip, Summary: "there is no usable vault to unlock"},
		}
	}
	return []DoctorCheck{
		{ID: "vault", Status: checkFail, Summary: "the data dir cannot be read by this user", Fix: "make the data dir readable by your user only (chmod 700)"},
		{ID: "master-key", Status: checkSkip, Summary: "there is no readable vault to unlock"},
	}
}

// finishDoctor decides ok and next from the checks and, unless ok, adds a needs-action error with exit 3.
func finishDoctor(rep DoctorReport) (*DoctorReport, error) {
	rep.OK = true
	for _, c := range rep.Checks {
		if !c.blocking() {
			continue
		}
		rep.OK = false
		if rep.Next == nil && c.Fix != "" {
			rep.Next = &c.Fix
		}
	}
	if rep.OK {
		return &rep, nil
	}
	message := "addition found problems; see checks in the report"
	if rep.Next != nil {
		message = "addition found problems; run first: " + *rep.Next
	}
	return &rep, &Error{Code: "needs-action", Message: message, Exit: ExitNeedsConnect}
}

// openFailureChecks explains why the vault could not be opened; ok is false for a failure of addition itself.
func openFailureChecks(home string, err error) (checks []DoctorCheck, ok bool) {
	if file, named := errors.AsType[*vault.InsecureFileError](err); named && errors.Is(err, vault.ErrInsecureHome) {
		return []DoctorCheck{insecureFileCheck(home, file), {ID: "master-key", Status: checkSkip, Summary: "there is no usable vault to unlock"}}, true
	}
	for _, f := range openFailures {
		if !errors.Is(err, f.err) {
			continue
		}
		failed := DoctorCheck{ID: f.check, Status: checkFail, Summary: f.summary, Fix: f.fix}
		if f.check != "vault" {
			return []DoctorCheck{{ID: "vault", Status: checkOK, Summary: "the vault database is there"}, failed}, true
		}
		return []DoctorCheck{failed, {ID: "master-key", Status: checkSkip, Summary: "there is no usable vault to unlock"}}, true
	}
	return nil, false
}

// insecureFileCheck names the file the vault refused and the command that fixes it, not the data dir.
func insecureFileCheck(home string, file *vault.InsecureFileError) DoctorCheck {
	path := shellQuote(filepath.Join(home, file.Name))
	if file.TooPermissive {
		return DoctorCheck{ID: "vault", Status: checkFail, Summary: file.Name + " is readable by other users", Fix: "chmod 600 " + path}
	}
	return DoctorCheck{ID: "vault", Status: checkFail, Summary: file.Name + " is not a regular file owned by this user", Fix: "move " + path + " aside"}
}

var shellSafe = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

func shellQuote(path string) string {
	if shellSafe.MatchString(path) {
		return path
	}
	return "'" + strings.ReplaceAll(path, "'", `'\''`) + "'"
}

var openFailures = []struct {
	err            error
	check, summary string
	fix            string
}{
	{vault.ErrNotInitialized, "vault", "there is no vault in the data dir yet", fixInitVault},
	{vault.ErrCorrupt, "vault", "the vault database is corrupt or only partly initialised", "restore the vault from a backup, or move it aside and run `addition init`"},
	{vault.ErrSchemaTooNew, "vault", "the vault was written by a newer version of addition", "upgrade addition"},
	{vault.ErrNeedsUpgrade, "vault", "the vault needs an upgrade that addition ui applies when it starts", "run `addition doctor` in your terminal, which applies it"},
	{vault.ErrInsecureHome, "vault", "the data dir is not private to this user", "make the data dir accessible to your user only (chmod 700)"},
	{vault.ErrNoMasterKey, "master-key", "the master key is not available from its recorded source", "restore the master key (OS keychain entry, key file or ADDITION_MASTER_KEY)"},
	{vault.ErrWrongMasterKey, "master-key", "the master key does not match this vault", "set ADDITION_MASTER_KEY to the key this vault was created with"},
	{crypto.ErrInvalidKey, "master-key", "ADDITION_MASTER_KEY is not a valid key", "fix or unset ADDITION_MASTER_KEY"},
	{vault.ErrKeychainUnavailable, "master-key", "the OS keychain is unavailable", "unlock the OS keychain, or set ADDITION_MASTER_KEY to the vault's key"},
	{vault.ErrInsecureKeyFile, "master-key", "the key file is not a private regular file", "make the key file a regular file readable only by you (chmod 600)"},
	{vault.ErrKeyFileUnsupported, "master-key", "key files are not supported on Windows", "set ADDITION_MASTER_KEY to the vault's key"},
}

// clientRoots are the identity roots whose OAuth client doctor checks: those that say how to set one up.
func clientRoots(cat *catalog.Catalog) []string {
	var roots []string
	for _, p := range cat.Providers() {
		if p.IdentityRoot == p.ID && p.Doctor.ClientHint != "" && len(cat.Apps(p.ID)) > 0 {
			roots = append(roots, p.ID)
		}
	}
	return roots
}

// clientChecks reports the OAuth client of each root that needs one. A fresh vault is nudged towards the
// roots that say how to set one up; otherwise the roots are those of the stored OAuth credentials, so a
// vault of token accounts is never asked for a client, and a root without a hint is still reported.
func (a *accountSession) clientChecks(clientIDs map[string]string, snap vault.Snapshot) []DoctorCheck {
	var checks []DoctorCheck
	for _, id := range a.rootsNeedingAClient(snap) {
		check := DoctorCheck{ID: "oauth-client:" + id, Status: checkOK, Summary: "an OAuth client is stored for " + id + " apps"}
		if _, stored := clientIDs[id]; !stored {
			check = DoctorCheck{
				ID: check.ID, Status: checkWarn, actionable: true, Summary: "no OAuth client is stored for " + id + " apps",
				Fix: "addition client add " + id + " --file client_secret.json", Hint: a.provider(id).Doctor.ClientHint,
			}
		}
		checks = append(checks, check)
	}
	return checks
}

func (a *accountSession) rootsNeedingAClient(snap vault.Snapshot) []string {
	if len(snap.Accounts) == 0 {
		return clientRoots(a.catalog)
	}
	var roots []string
	for _, acct := range snap.Accounts {
		cred, found := snap.Credentials[acct.ID]
		p, known := a.catalog.Provider(acct.Provider)
		if found && cred.Kind == vault.KindOAuth2 && known && !slices.Contains(roots, p.IdentityRoot) {
			roots = append(roots, p.IdentityRoot)
		}
	}
	slices.Sort(roots)
	return roots
}

// checkedAccounts are the account checks plus the accounts that passed them, which are safe to probe.
type checkedAccounts struct {
	checks  []DoctorCheck
	all     []vault.Account
	healthy []vault.Account
}

func (a *accountSession) accountChecks(ctx context.Context, snap vault.Snapshot, now time.Time) checkedAccounts {
	out := checkedAccounts{all: snap.Accounts}
	for _, acct := range snap.Accounts {
		cred, found := snap.Credentials[acct.ID]
		check := a.accountCheck(ctx, acct, cred, found)
		out.checks = append(out.checks, check)
		if check.Code != checkOK {
			continue
		}
		out.healthy = append(out.healthy, acct)
		if age, aged := a.tokenAgeCheck(acct, cred, now); aged {
			out.checks = append(out.checks, age)
		}
	}
	return out
}

// accountCheck is the offline verdict of `accounts check` on one account, with the fix for what is wrong.
func (a *accountSession) accountCheck(ctx context.Context, acct vault.Account, cred vault.Credential, found bool) DoctorCheck {
	kind := credentialKind(cred, found)
	check := DoctorCheck{ID: "account:" + acct.Provider + ":" + acct.Alias, Status: checkFail, Fix: reconnectCommand(a.provider(acct.Provider), acct, kind)}
	status := a.statusOf(ctx, acct, cred, found)
	if status == statusLegacy {
		check.Code, check.Summary = codeLegacy, legacyAccountError(a.catalog, acct).Message
		check.Fix = fmt.Sprintf("addition accounts remove %s:%s", acct.Provider, acct.Alias)
		return check
	}
	if acct.Status == vault.AccountActive && status != vault.AccountActive {
		check.Code, check.Summary = "client-changed", "the account was connected with an OAuth client that has since been replaced; it must be reconnected"
		return check
	}
	if status != vault.AccountActive {
		check.Code, check.Summary = codeNeedsReauth, "the provider refused this account's tokens; it must be reconnected"
		return check
	}
	switch _, missing := readiness(a.catalog, acct, kind); {
	case !found:
		check.Code, check.Summary = codeNoCredential, "no tokens are stored for this account"
	case cred.RefreshToken == "" && kind != vault.KindAPIKey:
		check.Code, check.Summary = codeNoRefreshToken, "no refresh token is stored, so the account stops working when its access token expires"
	case len(missing) > 0:
		check.Code, check.Summary = codeScopesMissing, fmt.Sprintf("the account lacks scopes the app needs: %v", missing)
	default:
		check.Status, check.Code, check.Summary, check.Fix = checkOK, checkOK, "tokens and scopes are in place", ""
		if kind == vault.KindAPIKey {
			check.Summary = "the token is in place"
		}
	}
	return check
}

// tokenAgeCheck warns when a connection is old enough that the provider may have expired its refresh token.
func (a *accountSession) tokenAgeCheck(acct vault.Account, cred vault.Credential, now time.Time) (DoctorCheck, bool) {
	p, found := a.catalog.Provider(acct.Provider)
	if !found || p.Doctor.TokenAgeWarnDays == 0 || cred.Kind == vault.KindAPIKey {
		return DoctorCheck{}, false
	}
	age := now.Sub(acct.UpdatedAt)
	if age < time.Duration(p.Doctor.TokenAgeWarnDays)*24*time.Hour {
		return DoctorCheck{}, false
	}
	return DoctorCheck{
		ID: "account:" + acct.Provider + ":" + acct.Alias + ":token-age", Status: checkWarn,
		Summary: fmt.Sprintf("this account was connected %d days ago", int(age/(24*time.Hour))), Hint: p.Doctor.TokenAgeHint,
	}, true
}

const activationBase = "https://console.developers.google.com/apis/api/"

var projectNumberPattern = regexp.MustCompile(`^[0-9]{6,20}$`)

// projectNumber is the Cloud project number a Google OAuth client id starts with, or "" for any other shape.
func projectNumber(clientID string) string {
	number, _, dashed := strings.Cut(clientID, "-")
	if dashed && projectNumberPattern.MatchString(number) {
		return number
	}
	return ""
}

// activationURL is where the user enables service; the project is left out when it is not known.
// Nothing a provider sent goes into it: only the catalog's service and the stored client id.
func activationURL(service, clientID string) string {
	link := activationBase + service + "/overview"
	if project := projectNumber(clientID); project != "" {
		link += "?project=" + project
	}
	return link
}

// cloudSetupChecks lists, once per connected app, the cloud API its account needs enabled.
// Token accounts have no Cloud project, so they get none.
func (a *accountSession) cloudSetupChecks(snap vault.Snapshot, clientIDs map[string]string) []DoctorCheck {
	var apps []string
	for _, acct := range snap.Accounts {
		if snap.Credentials[acct.ID].Kind == vault.KindAPIKey {
			continue
		}
		if p, ok := a.catalog.Provider(acct.Provider); ok && a.catalog.Connectable(p.ID) && p.API.Service != "" && !slices.Contains(apps, p.ID) {
			apps = append(apps, p.ID)
		}
	}
	slices.Sort(apps)
	var checks []DoctorCheck
	for _, id := range apps {
		p := a.provider(id)
		checks = append(checks, DoctorCheck{
			ID: "cloud-setup:" + id, Status: checkWarn, Summary: p.API.Service + " must be enabled in the OAuth client's Cloud project",
			Hint: "Enable the " + p.API.Service + " API in the Cloud project that owns your OAuth client: " + activationURL(p.API.Service, clientIDs[p.IdentityRoot]),
		})
	}
	return checks
}

func (a *accountSession) provider(id string) *catalog.Provider {
	p, _ := a.catalog.Provider(id)
	return p
}
