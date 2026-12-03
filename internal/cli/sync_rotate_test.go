package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	githubOAuthToken = "gho_rotate_test_token_0001"
	acmeConnections  = "https://acme.example/connections"
	acmeConsole      = "https://acme.example/console"
	googleConsole    = "https://console.developers.google.com/auth/clients"
	githubApps       = "https://github.com/settings/applications"
)

// acmeYAML is an OAuth provider served by the fake Google's endpoints under its own identity root: its refresh
// tokens rotate, and revoking one reaches that token alone (revokeScope "token") or the whole grant ("grant").
func acmeYAML(id, fakeURL, revokeScope string) string {
	host := strings.TrimPrefix(fakeURL, "http://")
	return fmt.Sprintf(`id: %q
name: "Acme"
auth_type: "oauth2"
oauth2:
  authorize_url: "%[2]s/authorize"
  token_url: "%[2]s/token"
  revoke_url: "%[2]s/revoke"
  revoke_scope: %[3]q
  refresh_supported: true
  refresh_token_rotates: true
  pkce_supported: true
  pkce_required: false
  default_scopes: ["openid", "%[1]s.read"]
  scopes_delimiter: "space"
  authorize_params: {}
  token_params: {}
  token_response_format: "json"
  client_auth_method: "body"
  identity:
    url: "%[2]s/userinfo"
    field: "email"
    subject_field: "sub"
api:
  base_url: "https://api.acme.example"
  allowed_hosts: ["api.acme.example", %[4]q]
  auth_header: "Authorization"
  auth_prefix: "Bearer"
rotation:
  app_access_url: %[5]q
  client_console_url: %[6]q
`, id, fakeURL, revokeScope, host, acmeConnections, acmeConsole)
}

// rotateHarness is a primary holding one credential of every kind §5.4 names, a second machine paired with it,
// and a browser that records the provider pages addition opens instead of visiting them.
type rotateHarness struct {
	*syncHarness
	token *tokenHarness

	mu     sync.Mutex
	pages  []string
	issued map[string][]string // app -> refresh tokens in the order the fake issued them
	tokens int                 // how many grants the fake answered, so every token it issues is distinct
}

// newRotateHarness is a fresh rotate harness for a test that runs in parallel with the others like it.
func newRotateHarness(t *testing.T) *rotateHarness {
	t.Helper()
	markParallel(t)
	return rotateHarnessOn(t, true)
}

// rotateHarnessOn builds the harness on an injected environment; with setup it connects every kind of
// credential, without it the data dirs are left for a snapshot to fill.
func rotateHarnessOn(t *testing.T, setup bool) *rotateHarness {
	t.Helper()
	home, env := isolatedEnv(t)
	th := tokenHarnessOn(t, buildHarness(t, home, env, setup))
	h := th.harness
	r := &rotateHarness{token: th, issued: map[string][]string{}}
	fake := h.google.srv.URL
	h.deps.catalogFS = withProviderFile(t, h.deps.catalogFS, "acme", acmeYAML("acme", fake, "token"))
	h.deps.catalogFS = withProviderFile(t, h.deps.catalogFS, "acmegrant", acmeYAML("acmegrant", fake, "grant"))
	h.google.tokenFor = func(granted []string) (string, string) {
		app := "google"
		for _, id := range []string{"acme", "acmegrant"} {
			if slices.Contains(granted, id+".read") {
				app = id
			}
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.tokens++
		refresh := fmt.Sprintf("%s-%s-%d", fakeRefreshToken, app, r.tokens)
		r.issued[app] = append(r.issued[app], refresh)
		return fmt.Sprintf("%s-%d", fakeAccessToken, r.tokens), refresh
	}
	h.deps.openPage = func(url string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.pages = append(r.pages, url)
		return nil
	}
	th.accept(pastedToken, secondToken)
	h.secrets = append(h.secrets, githubOAuthToken)
	if setup {
		h.addClient()
		h.mustRun("client", "add", "acme", "--file", writeClientFile(t, "installed"))
		h.mustRun("client", "add", "acmegrant", "--file", writeClientFile(t, "installed"))
		h.connect("work", "gmail")
		h.connect("work", "google-drive")
		h.connect("work", "acme")
		th.mustConnectToken("main", pastedToken)
		th.accept(pastedToken, secondToken)
		h.seedAccount("github", "old", "7", vault.Credential{AccessToken: githubOAuthToken})
	}

	b := &bundleHarness{harness: h, tty: &bytes.Buffer{}}
	h.deps.tty = b.tty
	b.atTerminal()
	zero := time.Duration(0)
	b.deps.syncWait = &zero
	r.syncHarness = &syncHarness{bundleHarness: b, folder: privateTempDir(t), other: b.elsewhere()}
	return r
}

func (r *rotateHarness) openedPages() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.pages)
}

func (r *rotateHarness) revoked() []string {
	r.google.mu.Lock()
	defer r.google.mu.Unlock()
	return slices.Clone(r.google.revoked)
}

// removeOther pairs the second machine, gives it a rotating account of its own, and removes it.
func (r *rotateHarness) removeOther() {
	r.t.Helper()
	r.initSync()
	r.pairOther()
	if res := r.runAt(r.other, "connect", "acme", "--as", "home"); res.code != ExitOK {
		r.t.Fatalf("connect on the other machine: %s %s", res.stdout, res.stderr)
	}
	r.runAt(r.other, "sync")
	r.mustRun("sync")
	other := decodeSummary(r.t, r.runAt(r.other, "sync", "status").stdout)["device"].(string)
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
}

// person answers the walk-through's prompts: by the item the terminal last showed, and the fixed prompts
// inside a step (a provider page, the grant's sibling list, a token, a new client file) as the test says.
type person struct {
	tty     *bytes.Buffer
	read    int
	title   string
	answers map[string]string
	// grant answers the confirmation of a grant's sibling list; paths are new client files by item title.
	grant string
	paths map[string]string
	asked []string
	// page answers "Type yes once …" (yes when empty); onGrant runs when the grant's list is shown.
	page    string
	onGrant func()
	// onAsk runs before each answer with what the terminal asked.
	onAsk func(asked string)
}

func (p *person) Interactive() bool { return true }

func (p *person) ReadSecret() (string, error) {
	text := p.tty.String()
	asked := text[p.read:]
	p.read = len(text)
	p.asked = append(p.asked, asked)
	if t := itemTitle(asked); t != "" {
		p.title = t
	}
	if p.onAsk != nil {
		p.onAsk(asked)
	}
	var a string
	switch {
	case strings.Contains(asked, "Paste the token"):
		a = secondToken
	case strings.Contains(asked, "Type yes to revoke the grant"):
		if p.onGrant != nil {
			p.onGrant()
		}
		a = p.grant
	case strings.Contains(asked, "Type yes once"):
		if a = p.page; a == "" {
			a = "yes"
		}
	case strings.Contains(asked, "Path to the new client_secret.json"):
		if a = p.paths[p.title]; a == "" {
			a = " "
		}
	default:
		if a = p.answers[p.title]; a == "" {
			a = p.answers["*"]
		}
	}
	if a == "" {
		return "", fmt.Errorf("unexpected prompt: %q", asked)
	}
	return a, nil
}

// itemTitle is the name on the last item header in text, "[i/n] <name> …".
func itemTitle(text string) string {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if _, rest, ok := strings.Cut(lines[i], "] "); ok && strings.HasPrefix(lines[i], "[") {
			return strings.Fields(rest)[0]
		}
	}
	return ""
}

// walk runs `sync rotate` with a person who answers each item by its title and confirms grants.
func (r *syncHarness) walk(answers map[string]string) (result, *person) {
	r.t.Helper()
	return r.walkWith(context.Background(), &person{answers: answers, grant: "yes"})
}

func (r *syncHarness) walkWith(ctx context.Context, p *person) (result, *person) {
	r.t.Helper()
	r.tty.Reset()
	p.tty = r.tty
	r.deps.prompter = p
	return r.runContext(ctx, nil, "sync", "rotate"), p
}

type rotationRow struct {
	ID      string `json:"id"`
	Account string `json:"account"`
	Client  string `json:"client"`
	Action  string `json:"action"`
	URL     string `json:"url"`
	Step    string `json:"step"`
	State   string `json:"state"`
}

type rotationOut struct {
	Items     []rotationRow `json:"items"`
	Remaining int           `json:"remaining"`
}

func (o rotationOut) state(name string) string {
	for _, it := range o.Items {
		if it.Account == name || it.Client == name {
			return it.State
		}
	}
	return "missing"
}

func (o rotationOut) item(name string) rotationRow {
	for _, it := range o.Items {
		if it.Account == name || it.Client == name {
			return it
		}
	}
	return rotationRow{}
}

// statusRotation is `sync status`'s rotation block at home, the primary's when home is empty.
func (s *syncHarness) statusRotation(home string) rotationOut {
	s.t.Helper()
	r := s.run("sync", "status")
	if home != "" {
		r = s.runAt(home, "sync", "status")
	}
	var out struct {
		Rotation struct {
			Remaining int           `json:"remaining"`
			Steps     []rotationRow `json:"steps"`
		} `json:"rotation"`
		Warnings []string `json:"warnings"`
	}
	if err := json.Unmarshal([]byte(r.stdout), &out); err != nil {
		s.t.Fatalf("status: %v %s %s", err, r.stdout, r.stderr)
	}
	return rotationOut{Items: out.Rotation.Steps, Remaining: out.Rotation.Remaining}
}

// newClientFile is a client file for the fake client id with a new secret, as a rotation in the console gives.
func (s *syncHarness) newClientFile(secret string) string {
	return s.clientFileFor(fakeClientID, secret)
}

func (s *syncHarness) clientFileFor(clientID, secret string) string {
	s.t.Helper()
	s.secrets = append(s.secrets, secret)
	data, _ := json.Marshal(map[string]any{"installed": map[string]any{"client_id": clientID, "client_secret": secret,
		"redirect_uris": []string{"http://localhost"}}})
	path := filepath.Join(s.t.TempDir(), "client_secret.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		s.t.Fatal(err)
	}
	return path
}

func (s *syncHarness) account(home, provider, alias string) vault.Account {
	s.t.Helper()
	if home == "" {
		home = s.home
	}
	acct, err := openVaultAt(s.t, s.deps.env, home).GetAccount(context.Background(), provider, alias)
	if err != nil {
		s.t.Fatalf("%s:%s: %v", provider, alias, err)
	}
	return acct
}

func TestSyncRotateNeedsAPersonAtATerminal(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.deps.prompter = &scriptedPrompter{}
	s.wantError(s.run("sync", "rotate"), ExitPolicyDenied, "human-only")
}

func TestSyncRotateWithNothingRemovedHasNothingToDo(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.atTerminal()
	out := decodeJSON[rotationOut](t, s.mustRun("sync", "rotate"))
	if out.Remaining != 0 || len(out.Items) != 0 {
		t.Errorf("rotate before any removal = %+v", out)
	}
}

// The walk-through gives each credential type its step, runs the automatable ones against the providers,
// remembers how far it got, and resumes there.
func TestTheRemovalWalkThroughRunsEachStepAndResumes(t *testing.T) {
	r := removedRotateHarness(t)

	status := decodeSummary(t, r.mustRun("sync", "status").stdout)
	rotation, _ := status["rotation"].(map[string]any)
	if rotation == nil || rotation["remaining"].(float64) < 8 {
		t.Fatalf("status rotation = %v", status["rotation"])
	}
	if !strings.Contains(fmt.Sprint(status["warnings"]), "addition sync rotate") {
		t.Errorf("status warnings do not point at the walk-through: %v", status["warnings"])
	}
	gmailToken, acmeToken := r.issued["google"][0], r.issued["acme"][0]

	first, p := r.walk(map[string]string{
		"gmail:work": "y", "google-drive:work": "y", "acme:work": "y", "tokenapp:main": "y",
		"github:old": "y", "acme:home": "q",
	})
	if first.code != ExitOK {
		t.Fatalf("rotate: exit %d %s %s (asked %q)", first.code, first.stdout, first.stderr, p.asked)
	}
	out := decodeJSON[rotationOut](t, first)
	for name, want := range map[string]string{
		"gmail:work": "done", "google-drive:work": "done", "acme:work": "done", "tokenapp:main": "done",
		"github:old": "revoked", "acme:home": "pending", "google": "pending", "acme": "pending", "acmegrant": "pending",
	} {
		if got := out.state(name); got != want {
			t.Errorf("%s is %q after the first run, want %q", name, got, want)
		}
	}
	if out.Remaining != 5 {
		t.Errorf("remaining = %d, want 5", out.Remaining)
	}
	for name, want := range map[string][2]string{
		"gmail:work": {"revoke-grant-and-reconnect", ""}, "google-drive:work": {"revoke-grant-and-reconnect", ""},
		"acme:work": {"revoke-and-reconnect", ""}, "acme:home": {"revoke-on-page-and-reconnect", acmeConnections},
		"github:old": {"revoke-on-page-and-reconnect", githubApps}, "tokenapp:main": {"rotate-token-and-reconnect", createURL},
	} {
		if it := out.item(name); it.Action != want[0] || it.URL != want[1] {
			t.Errorf("%s: %+v, want action %s url %q", name, it, want[0], want[1])
		}
	}
	// The grant was revoked once for gmail and its sibling, acme's token by itself; nothing else was sent.
	if got := r.revoked(); !slices.Equal(got, []string{gmailToken, acmeToken}) {
		t.Errorf("revoked = %q, want gmail's grant then acme:work's token", got)
	}
	if pages := r.openedPages(); !slices.Equal(pages, []string{createURL, githubApps}) {
		t.Errorf("pages opened = %q", pages)
	}
	rows := decodeJSON[[]accountRow](t, r.mustRun("accounts", "list"))
	for _, row := range rows {
		if (row.Provider == "gmail" || row.Provider == "google-drive" || row.Provider == "acme" && row.Alias == "work") && row.Status != "active" {
			t.Errorf("%s:%s is %s after its reconnect", row.Provider, row.Alias, row.Status)
		}
	}

	// The second run starts where the first stopped: github:old only needs its reconnect, nothing is revoked
	// again. A client is done only once its exposed secret is replaced: acme's is not, acmegrant is only said to be.
	second, p := r.walkWith(context.Background(), &person{grant: "yes", answers: map[string]string{
		"github:old": "d", "acme:home": "y", "client:google": "y", "client:acme": "y", "client:acmegrant": "d",
	}, paths: map[string]string{"client:google": r.newClientFile("GOCSPX-rotated-google-0002")}})
	if second.code != ExitOK {
		t.Fatalf("second rotate: exit %d %s %s (asked %q)", second.code, second.stdout, second.stderr, p.asked)
	}
	for _, asked := range p.asked {
		for _, done := range []string{"gmail:work", "google-drive:work", "acme:work", "tokenapp:main"} {
			if itemTitle(asked) == done {
				t.Errorf("the resumed walk asked about %s again: %q", done, asked)
			}
		}
	}
	out = decodeJSON[rotationOut](t, second)
	for name, want := range map[string]string{"google": "done", "acme": "pending", "acmegrant": "pending", "acme:home": "done", "github:old": "done"} {
		if got := out.state(name); got != want {
			t.Errorf("%s is %q after the second run, want %q", name, got, want)
		}
	}
	if got := r.revoked(); len(got) != 2 {
		t.Errorf("the resumed walk revoked again: %q", got)
	}
	third, p := r.walkWith(context.Background(), &person{answers: map[string]string{"*": "y"}, paths: map[string]string{
		"client:acme": r.newClientFile("GOCSPX-rotated-acme-0002"), "client:acmegrant": r.newClientFile("GOCSPX-rotated-acmegrant-0002"),
	}})
	if out := decodeJSON[rotationOut](t, third); out.Remaining != 0 {
		t.Errorf("remaining after the third run = %d: %+v (asked %q)", out.Remaining, out.Items, p.asked)
	}
	if pages := r.openedPages(); !slices.Contains(pages, acmeConnections) || !slices.Contains(pages, acmeConsole) || !slices.Contains(pages, googleConsole) {
		t.Errorf("pages opened = %q", pages)
	}
	if rot := r.statusRotation(""); rot.Remaining != 0 {
		t.Errorf("status still lists %+v", rot)
	}

	terminal := r.tty.String()
	for _, secret := range append(slices.Concat(r.issued["google"], r.issued["acme"]), fakeClientSecret, pastedToken, secondToken, githubOAuthToken) {
		if strings.Contains(terminal, secret) {
			t.Errorf("the terminal showed a secret: %q", secret)
		}
	}
}

// A grant-wide revocation names every account it takes down, fresh, and goes ahead only on a yes to that list.
func TestAGrantRevocationListsItsSiblingsAndNeedsAYes(t *testing.T) {
	r := removedRotateHarness(t)
	r.walkWith(context.Background(), &person{grant: "y", answers: map[string]string{"gmail:work": "y", "*": "q"}})
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("a y revoked the grant: %q", got)
	}
	_, p := r.walkWith(context.Background(), &person{grant: "no", answers: map[string]string{"gmail:work": "y", "*": "q"}})
	listed := false
	for _, asked := range p.asked {
		if strings.Contains(asked, "Type yes to revoke the grant") {
			listed = strings.Contains(asked, "gmail:work") && strings.Contains(asked, "google-drive:work")
		}
	}
	if !listed {
		t.Errorf("the grant's siblings were not listed before asking: %q", p.asked)
	}
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("a declined grant was revoked: %q", got)
	}
	if rot := r.statusRotation(""); rot.item("gmail:work").State != "pending" || rot.item("google-drive:work").State != "pending" {
		t.Errorf("after a no: %+v", rot.Items)
	}
}

// The walk-through revokes the connection it planned and nothing newer: a reconnect just before the revocation
// sends the person to the app-access page instead.
func TestAReconnectBeforeTheRevocationIsNeverRevoked(t *testing.T) {
	r := removedRotateHarness(t)
	once := false
	r.deps.beforeRotationRevoke = func() {
		if !once {
			once = true
			r.connect("work", "gmail")
		}
	}
	res, p := r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	if res.code != ExitOK {
		t.Fatalf("rotate: exit %d %s %s (asked %q)", res.code, res.stdout, res.stderr, p.asked)
	}
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("revoked = %q after the connection changed, want nothing", got)
	}
	if pages := r.openedPages(); !slices.Equal(pages, []string{"https://myaccount.google.com/linkedapps"}) {
		t.Errorf("pages = %q, want Google's app-access page", pages)
	}
	if out := decodeJSON[rotationOut](t, res); out.state("gmail:work") != "done" {
		t.Errorf("gmail:work = %q", out.state("gmail:work"))
	}
	for _, row := range decodeJSON[[]accountRow](t, r.mustRun("accounts", "list")) {
		if row.Provider == "gmail" && row.Status != "active" {
			t.Errorf("the new gmail connection is %s", row.Status)
		}
	}
}

// An interruption after the request leaves the item revoking; the next run sends it again for the same
// connection and carries on, never falling back to the page.
func TestARevocationInterruptedAfterItsRequestResumes(t *testing.T) {
	r := removedRotateHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	r.deps.afterRotationRevoke = cancel
	first, _ := r.walkWith(ctx, &person{grant: "yes", answers: map[string]string{"gmail:work": "y", "*": "q"}})
	if first.code == ExitOK {
		t.Fatalf("the interrupted run succeeded: %s", first.stdout)
	}
	if rot := r.statusRotation(""); rot.item("gmail:work").State != "revoking" {
		t.Fatalf("after the interruption gmail:work is %q", rot.item("gmail:work").State)
	}
	r.deps.afterRotationRevoke = nil
	second, p := r.walk(map[string]string{"gmail:work": "y", "google-drive:work": "y", "*": "q"})
	if second.code != ExitOK {
		t.Fatalf("resumed: exit %d %s %s (asked %q)", second.code, second.stdout, second.stderr, p.asked)
	}
	out := decodeJSON[rotationOut](t, second)
	if out.state("gmail:work") != "done" || out.state("google-drive:work") != "done" {
		t.Errorf("after resuming: gmail %s, drive %s", out.state("gmail:work"), out.state("google-drive:work"))
	}
	if pages := r.openedPages(); len(pages) != 0 {
		t.Errorf("the resumed revocation fell back to a page: %q", pages)
	}
}

// The reconnect is the normal one on the planned connection: the record, subject and scopes stay, and a consent by
// another account is refused.
func TestTheWalkThroughReconnectsThroughTheNormalReconnect(t *testing.T) {
	r := newRotateHarness(t)
	ctx := context.Background()
	st := openVaultAt(t, r.deps.env, r.home)
	acct, _ := st.GetAccount(ctx, "gmail", "work")
	acct.Scopes = append(acct.Scopes, scopeGmailLabels)
	if _, err := st.UpdateAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	r.removeOther()
	r.google.mu.Lock()
	r.google.subject, r.google.identity = "2002", "someone@else.example"
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	if out := decodeJSON[rotationOut](t, res); out.state("gmail:work") != "revoked" {
		t.Errorf("after a consent by another account gmail:work is %q", out.state("gmail:work"))
	}
	if !strings.Contains(r.tty.String(), "another account") {
		t.Errorf("the identity mismatch was not shown: %q", r.tty.String())
	}
	r.google.mu.Lock()
	r.google.subject, r.google.identity = workSubject, workIdentity
	r.google.mu.Unlock()
	r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	after := r.account("", "gmail", "work")
	if after.RecordID != acct.RecordID || !slices.Contains(after.Scopes, scopeGmailLabels) || after.Status != "active" {
		t.Errorf("after the reconnect gmail:work = %+v, want record %s with %s", after, acct.RecordID, scopeGmailLabels)
	}
}

// Slack answers 200 whatever happened and auth.revoke takes access tokens only: the walk-through sends the access
// token, counts only "revoked": true, and exits 5 with every item listed when a revocation failed.
func TestSlackRevocationIsConfirmedByItsAdapterAndGetsTheAccessToken(t *testing.T) {
	s := newParallelSyncHarness(t)
	var mu sync.Mutex
	var sent []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		mu.Lock()
		sent = append(sent, r.PostForm.Get("token"))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true,"revoked":false}`))
	}))
	t.Cleanup(fake.Close)
	slackYAML, _ := fs.ReadFile(s.deps.catalogFS, "providers/slack.yaml")
	s.deps.catalogFS = withProviderFile(t, s.deps.catalogFS, "slack",
		strings.Replace(string(slackYAML), "https://slack.com/api/auth.revoke", fake.URL+"/api/auth.revoke", 1))
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])

	res, _ := s.walk(map[string]string{"slack:team": "y", "*": "s"})
	if res.code != ExitUpstreamServer {
		t.Fatalf("exit = %d, want 5\nstdout: %s\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	if env := decodeError(t, lastLine(res.stderr)); env.Error.Code != "revoke-failed" {
		t.Errorf("error = %+v", env.Error)
	}
	out := decodeJSON[rotationOut](t, res)
	if out.state("slack:team") != "pending" || len(out.Items) < 3 {
		t.Errorf("items = %+v", out.Items)
	}
	mu.Lock()
	defer mu.Unlock()
	if !slices.Equal(sent, []string{slackAccess}) {
		t.Errorf("auth.revoke received %q, want the access token alone", sent)
	}
}

// Only a mailbox that cannot be reached lets the walk-through go on, saying the list may be stale; any other sync
// failure stops it with its code.
func TestTheWalkThroughStopsOnSyncFailuresButAnUnreachableMailbox(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])

	s.deps.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
		box, err := mailbox.OpenFolderContext(ctx, location)
		return listFails{box, mailbox.ErrCorrupt}, err
	}
	res, _ := s.walk(map[string]string{"*": "q"})
	s.wantError(res, ExitInternal, "sync")

	s.deps.syncCommandTimeout, s.deps.syncTimeout = 100*time.Millisecond, 100*time.Millisecond
	s.deps.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
		box, err := mailbox.OpenFolderContext(ctx, location)
		return listFails{Mailbox: box}, err
	}
	res, _ = s.walk(map[string]string{"*": "q"})
	if res.code != ExitOK || !strings.Contains(s.tty.String(), "could not be reached") {
		t.Errorf("an unreachable mailbox: exit %d %s, terminal %q", res.code, res.stderr, s.tty.String())
	}
}

// listFails is a mailbox whose List fails with err, or stalls until the deadline when err is nil.
type listFails struct {
	mailbox.Mailbox
	err error
}

func (l listFails) List(ctx context.Context, _, _ string) ([]string, string, error) {
	if l.err != nil {
		return nil, "", l.err
	}
	<-ctx.Done()
	return nil, "", ctx.Err()
}

// A device turned away at the words never held a group key: its removal lists nothing to rotate.
func TestRemovingAPendingDeviceQueuesNoRotation(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.tty.Reset()
	s.atTerminal()
	s.mustRun("sync", "invite")
	code := inviteCodeText.FindString(s.tty.String())
	s.secrets = append(s.secrets, code)
	s.atTerminal(code)
	s.runAt(s.other, "sync", "join", "--mailbox", s.folder, "--key-file")
	s.atTerminal()
	s.mustRun("sync", "approve")
	s.atTerminal("yes")
	s.runAt(s.other, "sync", "join", "--mailbox", s.folder)
	s.atTerminal("no")
	s.wantError(s.run("sync", "approve"), ExitPolicyDenied, "words-mismatch")
	if rot := s.statusRotation(""); rot.Remaining != 0 {
		t.Errorf("a pending device's removal queued %+v", rot.Items)
	}
	status := decodeSummary(t, s.mustRun("sync", "status").stdout)
	if steps, _ := status["exposed_steps"].([]any); len(steps) != 0 {
		t.Errorf("exposed_steps = %v", steps)
	}
}

// Names and identities come from synced ops; the terminal gets them without control sequences.
func TestTheWalkThroughNeverPrintsControlSequences(t *testing.T) {
	s := newParallelSyncHarness(t)
	ctx := context.Background()
	st := openVaultAt(t, s.deps.env, s.home)
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: "clickup", Alias: "evil", Identity: "x\x1b]8;;https://evil.example\x07click\x1b[2J‮", Subject: "666"})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(ctx, acct.ID, vaultAPIKey("pk_9001_EVIL_TOKEN_0003")); err != nil {
		t.Fatal(err)
	}
	s.secrets = append(s.secrets, "pk_9001_EVIL_TOKEN_0003")
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	s.walk(map[string]string{"*": "s"})
	if strings.ContainsAny(s.tty.String(), "\x1b\x07‮") {
		t.Errorf("the terminal got control characters: %q", s.tty.String())
	}
	if !strings.Contains(s.tty.String(), "clickup:evil") {
		t.Errorf("the item was not shown: %q", s.tty.String())
	}
}

// threeMachines is the primary with two more machines paired; the third is removed while the second is away.
func threeMachines(t *testing.T) (*syncHarness, string) {
	s := newParallelSyncHarness(t)
	third := s.elsewhere()
	s.initSync()
	s.pairOther()
	s.pairAt(third)
	s.mustRun("sync")
	s.runAt(s.other, "sync")
	gone := decodeSummary(t, s.runAt(third, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", gone[:8])
	return s, gone
}

func listsAccount(rot rotationOut, ref string) bool {
	return slices.ContainsFunc(rot.Items, func(r rotationRow) bool { return r.Account == ref })
}

// A device that catches up after a removal lists only what the removed device could read: a credential first
// sealed under the new epoch is not on it.
func TestARemovalListsOnlyWhatTheRemovedDeviceCouldRead(t *testing.T) {
	s, _ := threeMachines(t)
	s.connect("late", "gmail")
	s.runAt(s.other, "sync")
	rot := s.statusRotation(s.other)
	if listsAccount(rot, "gmail:late") {
		t.Errorf("gmail:late, connected after the removal, is on its list: %+v", rot.Items)
	}
	if !listsAccount(rot, "gmail:work") {
		t.Errorf("gmail:work, which the removed device held, is missing: %+v", rot.Items)
	}
}

// A device that learned of the removal through the pull before a read never puts a later connect on its list.
func TestAConnectAfterAnImplicitPullIsNotOnTheRemovalList(t *testing.T) {
	s, _ := threeMachines(t)
	s.clock.Advance(6 * time.Minute)
	s.runAt(s.other, "accounts", "list")
	if r := s.runAt(s.other, "connect", "gmail", "--as", "fresh"); r.code != ExitOK {
		t.Fatalf("connect on the second machine: %s %s", r.stdout, r.stderr)
	}
	rot := s.statusRotation(s.other)
	if listsAccount(rot, "gmail:fresh") {
		t.Errorf("gmail:fresh, connected after the removal was known, is on its list: %+v", rot.Items)
	}
	if !listsAccount(rot, "gmail:work") {
		t.Errorf("gmail:work is missing: %+v", rot.Items)
	}
}

// A home move seen from a peer revokes nothing by itself: the old token stays parked and unusable, and becomes
// a rotation item that `sync rotate` revokes on a yes, where the provider revokes a refresh token alone.
func TestAHomeMoveIsRevokedOnlyByAPersonAndOnlyPerToken(t *testing.T) {
	r := newRotateHarness(t)
	r.connect("work", "acmegrant")
	r.initSync()
	r.pairOther()
	for _, ref := range []string{"acme:work", "acmegrant:work"} {
		if res := r.runAt(r.other, "sync", "home", ref); res.code != ExitOK {
			t.Fatalf("sync home %s: %s %s", ref, res.stdout, res.stderr)
		}
	}
	r.mustRun("sync")
	if got := r.revoked(); len(got) != 0 {
		t.Fatalf("a home move seen from a peer revoked %q by itself", got)
	}
	rot := r.statusRotation("")
	if it := rot.item("acme:work"); it.Action != "revoke-old-home-token" {
		t.Errorf("acme:work's old token: %+v", it)
	}
	if it := rot.item("acmegrant:work"); it.Action != "revoke-app-access" || it.URL != acmeConnections {
		t.Errorf("acmegrant:work, revoked only grant-wide: %+v", it)
	}
	res, p := r.walk(map[string]string{"acme:work": "y", "acmegrant:work": "y", "*": "s"})
	if res.code != ExitOK {
		t.Fatalf("rotate: %d %s %s (asked %q)", res.code, res.stdout, res.stderr, p.asked)
	}
	if got := r.revoked(); !slices.Equal(got, []string{r.issued["acme"][0]}) {
		t.Errorf("revoked = %q, want acme:work's old token alone", got)
	}
	st := openVaultAt(t, r.deps.env, r.home)
	if left, err := st.SupersededRefreshTokens(context.Background()); err != nil || len(left) != 0 {
		t.Errorf("superseded tokens still parked = %d, %v", len(left), err)
	}
	if res := r.runAt(r.other, "accounts", "check", "acme:work", "--live"); res.code != ExitOK {
		t.Errorf("the new home's own token stopped working: %s %s", res.stdout, res.stderr)
	}
}

// A move later voided hands the old home its token back, since nothing dropped it on sight.
func TestAVoidedHomeMoveStillFindsItsTokenAtTheOldHome(t *testing.T) {
	r, other := movedRotateHarness(t)
	ctx := context.Background()
	st := openVaultAt(t, r.deps.env, r.home)
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if _, err := tx.DropOps(ctx, other, func(int64) bool { return true }); err != nil {
			return err
		}
		return tx.Rebuild(ctx)
	})
	if err != nil {
		t.Fatal(err)
	}
	acct, _ := st.GetAccount(ctx, "acme", "work")
	if cred, err := st.GetCredential(ctx, acct.ID); err != nil || cred.RefreshToken != r.issued["acme"][0] || cred.RefreshHome != "" {
		t.Errorf("after the move was voided the old home holds %v, %v", cred.RefreshHome, err)
	}
	r.walk(map[string]string{"*": "y"})
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("a voided move's token was revoked: %q", got)
	}
}

// Only a confirmed revocation, or a refusal that says the token is already gone, moves an item on; every other
// answer keeps it to do and makes the run exit 5.
func TestOnlyAConfirmedOrAlreadyGoneRevocationCounts(t *testing.T) {
	r := removedRotateHarness(t)
	for _, tc := range []struct {
		name, body string
		status     int
	}{
		{"rate limited", `{"error":"rate_limited"}`, 429},
		{"server error", ``, 503},
		{"refused client", `{"error":"invalid_client"}`, 400},
		{"malformed request", `{"error":"invalid_request"}`, 400},
		{"network", ``, 0},
	} {
		r.google.mu.Lock()
		r.google.revokeReply = func() (int, string) { return tc.status, tc.body }
		r.google.mu.Unlock()
		res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
		out := decodeJSON[rotationOut](t, res)
		if res.code != ExitUpstreamServer || out.state("acme:work") != "pending" {
			t.Errorf("%s: exit %d, acme:work %s; want 5 and pending\n%s", tc.name, res.code, out.state("acme:work"), res.stderr)
		}
		if acct := r.account("", "acme", "work"); acct.Status != "active" {
			t.Errorf("%s: a revocation that did not happen marked the account %s", tc.name, acct.Status)
		}
	}
	r.google.mu.Lock()
	r.google.revokeReply = func() (int, string) { return 400, `{"error":"invalid_token"}` }
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if out := decodeJSON[rotationOut](t, res); res.code != ExitOK || out.state("acme:work") != "done" {
		t.Errorf("already gone: exit %d, acme:work %s; want it revoked and reconnected", res.code, out.state("acme:work"))
	}
}

// A resumed revocation and an old home's revocation follow the same rule.
func TestAResumedOrOldHomeRevocationThatFailsStaysToDo(t *testing.T) {
	r := removedRotateHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	r.deps.afterRotationRevoke = cancel
	r.walkWith(ctx, &person{answers: map[string]string{"acme:work": "y", "*": "s"}})
	r.deps.afterRotationRevoke = nil
	r.google.mu.Lock()
	r.google.revokeReply = func() (int, string) { return 503, "" }
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if out := decodeJSON[rotationOut](t, res); res.code != ExitUpstreamServer || out.state("acme:work") != "pending" {
		t.Errorf("a failed resumed revocation: exit %d, acme:work %s", res.code, out.state("acme:work"))
	}

	h, _ := snapshotOrBuild(t, "moved", (*rotateHarness).movedHome)
	h.google.mu.Lock()
	h.google.revokeReply = func() (int, string) { return 429, `{"error":"slow_down"}` }
	h.google.mu.Unlock()
	res, _ = h.walk(map[string]string{"acme:work": "y", "*": "s"})
	if res.code != ExitUpstreamServer {
		t.Errorf("a failed old-home revocation: exit %d", res.code)
	}
	st := openVaultAt(t, h.deps.env, h.home)
	if left, _ := st.SupersededRefreshTokens(context.Background()); len(left) != 1 {
		t.Errorf("the old token is gone after a failed revocation: %d parked", len(left))
	}
	if rot := h.statusRotation(""); rot.item("acme:work").State != "pending" {
		t.Errorf("old home item = %+v", rot.item("acme:work"))
	}
}

// The grant's sibling set is the one the person confirmed: a sibling reconnected while they decide makes the
// walk ask again before anything is sent, and the new connection, which no list named, gets a reconnect item.
func TestAGrantWhoseSiblingsChangeWhileAskingIsAskedAgain(t *testing.T) {
	r := removedRotateHarness(t)
	once := false
	p := &person{grant: "yes", answers: map[string]string{"gmail:work": "y", "google-drive:work": "y", "*": "q"}, onGrant: func() {
		if !once {
			once = true
			r.connect("work", "google-drive")
		}
	}}
	res, p := r.walkWith(context.Background(), p)
	if res.stdout == "" {
		t.Fatalf("rotate: exit %d %s", res.code, res.stderr)
	}
	grants := 0
	for _, asked := range p.asked {
		if strings.Contains(asked, "Type yes to revoke the grant") {
			grants++
		}
	}
	if grants != 2 {
		t.Errorf("the grant was confirmed %d times, want 2 (asked %q)", grants, p.asked)
	}
	if got := r.revoked(); len(got) != 1 {
		t.Errorf("revoked = %q, want the grant once", got)
	}
	out := decodeJSON[rotationOut](t, res)
	reconnects := 0
	for _, it := range out.Items {
		if it.Account == "google-drive:work" && it.Action == "reconnect" {
			reconnects++
		}
	}
	if reconnects != 1 {
		t.Errorf("the reconnected sibling has %d reconnect items: %+v", reconnects, out.Items)
	}
}

// A sibling stamped by another OAuth client is listed as unverified and keeps its own item and status.
func TestASiblingFromAnotherClientIsUnverified(t *testing.T) {
	r := newRotateHarness(t)
	r.seedAccountWithScopes("google-drive", "other", workSubject, []string{scopeDrive},
		vault.Credential{AccessToken: fakeAccessToken + "-other", RefreshToken: fakeRefreshToken + "-other", IssuerClientID: "another-client.apps.googleusercontent.com"})
	r.removeOther()
	res, p := r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	unverified := false
	for _, asked := range p.asked {
		unverified = unverified || strings.Contains(asked, "Unverified") && strings.Contains(asked, "google-drive:other")
	}
	if !unverified {
		t.Errorf("google-drive:other was not listed as unverified: %q", p.asked)
	}
	out := decodeJSON[rotationOut](t, res)
	if out.state("google-drive:other") != "pending" || out.state("google-drive:work") != "revoked" {
		t.Errorf("drive:other %s, drive:work %s", out.state("google-drive:other"), out.state("google-drive:work"))
	}
	if acct := r.account("", "google-drive", "other"); acct.Status != "active" {
		t.Errorf("an unverified sibling was marked %s", acct.Status)
	}
}

// A sibling first connected after the removal is not on its list, but a grant revocation signs it out: it gets
// a reconnect item, followed in the same run.
func TestASiblingConnectedAfterTheRemovalGetsAReconnectItem(t *testing.T) {
	r := removedRotateHarness(t)
	r.connect("work", "google-calendar")
	if listsAccount(r.statusRotation(""), "google-calendar:work") {
		t.Fatal("a connection made after the removal is on its list")
	}
	res, p := r.walk(map[string]string{"gmail:work": "y", "google-calendar:work": "y", "*": "s"})
	out := decodeJSON[rotationOut](t, res)
	if it := out.item("google-calendar:work"); it.Action != "reconnect" || it.State != "done" {
		t.Errorf("google-calendar:work = %+v (asked %q)", it, p.asked)
	}
	if acct := r.account("", "google-calendar", "work"); acct.Status != "active" {
		t.Errorf("google-calendar:work is %s after its reconnect", acct.Status)
	}
}

// A run stopped before the request leaves no proof it was sent: once the account has moved on, the item is the
// app-access page step, still to do until the person confirms, never taken as revoked.
func TestARevocationInterruptedBeforeItsRequestIsNotTakenAsSent(t *testing.T) {
	r := removedRotateHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	r.deps.beforeRotationSend = cancel
	first, _ := r.walkWith(ctx, &person{grant: "yes", answers: map[string]string{"acme:work": "y", "*": "s"}})
	if first.code == ExitOK {
		t.Fatal("the interrupted run succeeded")
	}
	r.deps.beforeRotationSend = nil
	if rot := r.statusRotation(""); rot.item("acme:work").State != "revoking" {
		t.Fatalf("acme:work = %q", rot.item("acme:work").State)
	}
	if res := r.run("connect", "acme", "--as", "work"); res.code != ExitUsage {
		t.Errorf("a connect while the revocation is unsettled: exit %d, want 2 revocation-in-progress", res.code)
	}
	r.mustRun("accounts", "remove", "acme:work")
	res, _ := r.walkWith(context.Background(), &person{page: "no", answers: map[string]string{"acme:work": "y", "*": "s"}})
	if out := decodeJSON[rotationOut](t, res); out.state("acme:work") != "pending" {
		t.Errorf("acme:work = %q, want pending", out.state("acme:work"))
	}
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("revoked = %q", got)
	}
	if pages := r.openedPages(); !slices.Equal(pages, []string{acmeConnections}) {
		t.Errorf("pages = %q", pages)
	}
}

// A pull that voids the home move while the old home's revocation is out cannot hand the token back: it stays
// dropped, and the account here needs a reconnect, which the walk lists.
func TestAMoveVoidedDuringTheOldHomeRevocationLeavesAReconnect(t *testing.T) {
	r, other := movedRotateHarness(t)
	r.deps.beforeRotationSend = func() {
		ctx := context.Background()
		st := openVaultAt(t, r.deps.env, r.home)
		err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
			if _, err := tx.DropOps(ctx, other, func(int64) bool { return true }); err != nil {
				return err
			}
			return tx.Rebuild(ctx)
		})
		if err != nil {
			t.Error(err)
		}
	}
	res, p := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if got := r.revoked(); !slices.Equal(got, []string{r.issued["acme"][0]}) {
		t.Errorf("revoked = %q", got)
	}
	out := decodeJSON[rotationOut](t, res)
	if !slices.ContainsFunc(out.Items, func(it rotationRow) bool { return it.Account == "acme:work" && it.Action == "reconnect" }) {
		t.Errorf("no reconnect item for acme:work: %+v (asked %q)", out.Items, p.asked)
	}
	ctx := context.Background()
	st := openVaultAt(t, r.deps.env, r.home)
	acct, _ := st.GetAccount(ctx, "acme", "work")
	if cred, _ := st.GetCredential(ctx, acct.ID); cred.RefreshToken == r.issued["acme"][0] {
		t.Error("the revoked token was handed back to the account")
	}
}

// A client rotated after one removal opens again when a later removal exposes the secret it was rotated to.
func TestARotatedClientReopensWhenItsNewSecretIsExposed(t *testing.T) {
	s, _ := threeMachines(t)
	res, p := s.walkWith(context.Background(), &person{answers: map[string]string{"client:google": "y", "*": "s"},
		paths: map[string]string{"client:google": s.newClientFile("GOCSPX-rotated-google-0003")}})
	if out := decodeJSON[rotationOut](t, res); out.state("google") != "done" {
		t.Fatalf("client:google = %s after its rotation (asked %q)", out.state("google"), p.asked)
	}
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	if rot := s.statusRotation(""); rot.item("google").State != "pending" {
		t.Errorf("client:google after its new secret was exposed = %+v", rot.item("google"))
	}
}

// A removed device's own op past its cutoff is refused, but it wrote it: what it holds is listed.
func TestARemovedDevicesOwnLateOpIsListed(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.pairOther()
	if r := s.runAt(s.other, "connect", "gmail", "--as", "late"); r.code != ExitOK {
		t.Fatalf("connect on the other machine: %s %s", r.stdout, r.stderr)
	}
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	s.mustRun("sync")
	if !listsAccount(s.statusRotation(""), "gmail:late") {
		t.Errorf("gmail:late, written by the removed device past its cutoff, is not listed: %+v", s.statusRotation("").Items)
	}
}

// Only the root's current client is added from a file, and a file of another client id needs a typed yes;
// a retired client gets the console step alone.
func TestOnlyTheCurrentClientIsAddedFromAFile(t *testing.T) {
	r := newRotateHarness(t)
	r.mustRun("client", "add", "google", "--file", r.clientFileFor("retired-client.apps.googleusercontent.com", "GOCSPX-retired-0001"))
	r.addClient()
	r.removeOther()
	res, p := r.walkWith(context.Background(), &person{answers: map[string]string{"client:google": "y", "*": "s"},
		paths: map[string]string{"client:google": r.clientFileFor("third-client.apps.googleusercontent.com", "GOCSPX-third-0001")}})
	paths, replace := 0, 0
	for _, asked := range p.asked {
		if strings.Contains(asked, "Path to the new client_secret.json") {
			paths++
		}
		if strings.Contains(asked, "Type yes to replace the client") {
			replace++
		}
	}
	if paths != 1 || replace != 1 {
		t.Errorf("path prompts %d, replace prompts %d; want 1 and 1 (asked %q)", paths, replace, p.asked)
	}
	out := decodeJSON[rotationOut](t, res)
	for _, it := range out.Items {
		if it.Client == "google" {
			want := "pending"
			if strings.Contains(it.Step, "replaced client") {
				want = "done"
			}
			if it.State != want {
				t.Errorf("%+v, want %s", it, want)
			}
		}
	}
	clients := decodeJSON[[]map[string]any](t, r.mustRun("client", "list"))
	if fmt.Sprint(clients) == "" || !strings.Contains(fmt.Sprint(clients), fakeClientID) {
		t.Errorf("the current client was replaced without a yes: %v", clients)
	}
}

// With the mailbox folder gone or stalled the walk still runs on the plan this device has, saying it may be stale.
func TestTheWalkRunsOfflineOnTheLocalPlan(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	if err := os.Rename(s.folder, s.folder+"-unmounted"); err != nil {
		t.Fatal(err)
	}
	res, _ := s.walk(map[string]string{"*": "q"})
	if res.code != ExitOK || !strings.Contains(s.tty.String(), "could not be reached") || len(decodeJSON[rotationOut](t, res).Items) == 0 {
		t.Errorf("missing folder: exit %d %s, terminal %q", res.code, res.stderr, s.tty.String())
	}
	_ = os.Rename(s.folder+"-unmounted", s.folder)
	s.deps.syncCommandTimeout, s.deps.syncTimeout = 100*time.Millisecond, 100*time.Millisecond
	s.deps.openMailbox = func(ctx context.Context, _ string) (mailbox.Mailbox, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	res, _ = s.walk(map[string]string{"*": "q"})
	if res.code != ExitOK || !strings.Contains(s.tty.String(), "could not be reached") {
		t.Errorf("stalled folder: exit %d %s, terminal %q", res.code, res.stderr, s.tty.String())
	}
}

// A revocation the provider refused leaves no sent marker, even when the run is interrupted right after: once
// the account moves on, the item is the page step, never taken as revoked.
func TestARefusedInterruptedRevocationIsNeverTakenAsSent(t *testing.T) {
	r := removedRotateHarness(t)
	r.google.mu.Lock()
	r.google.revokeReply = func() (int, string) { return 503, "" }
	r.google.mu.Unlock()
	ctx, cancel := context.WithCancel(context.Background())
	r.deps.afterRotationRevoke = cancel
	r.walkWith(ctx, &person{answers: map[string]string{"acme:work": "y", "*": "s"}})
	r.deps.afterRotationRevoke = nil
	if state := r.statusRotation("").item("acme:work").State; state != "pending" {
		t.Fatalf("after a refused, interrupted revocation acme:work is %q", state)
	}
	r.google.mu.Lock()
	r.google.revokeReply = nil
	r.google.mu.Unlock()
	r.connect("work", "acme")
	res, _ := r.walkWith(context.Background(), &person{page: "no", answers: map[string]string{"acme:work": "y", "*": "s"}})
	if out := decodeJSON[rotationOut](t, res); out.state("acme:work") != "pending" {
		t.Errorf("acme:work = %q, want the page step still to do", out.state("acme:work"))
	}
	if got := r.revoked(); len(got) != 1 {
		t.Errorf("revoked = %q, want only the refused attempt", got)
	}
}

// A resumed grant revocation whose siblings changed since they were confirmed asks again, never sending the old list.
func TestAResumedGrantWithNewSiblingsIsConfirmedAgain(t *testing.T) {
	r := removedRotateHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	r.deps.beforeRotationSend = cancel
	r.walkWith(ctx, &person{grant: "yes", answers: map[string]string{"gmail:work": "y", "*": "q"}})
	r.deps.beforeRotationSend = nil
	r.mustRun("accounts", "remove", "google-drive:work") // the grant's siblings change while the attempt is unsettled
	_, p := r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	confirmed := false
	for _, asked := range p.asked {
		confirmed = confirmed || strings.Contains(asked, "Type yes to revoke the grant") && !strings.Contains(asked, "google-drive:work")
	}
	if !confirmed {
		t.Errorf("the changed grant was not confirmed again: %q", p.asked)
	}
	if got := r.revoked(); len(got) != 1 {
		t.Errorf("revoked = %q", got)
	}
}

// While a revocation is out, a connect of an account it reaches is refused with its own code.
func TestAConnectRacingTheRevocationIsRefused(t *testing.T) {
	r := removedRotateHarness(t)
	var raced result
	r.deps.beforeRotationSend = func() {
		r.deps.beforeRotationSend = nil
		raced = r.run("connect", "acme", "--as", "work")
	}
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if raced.code != ExitUsage || !strings.Contains(raced.stderr, "revocation-in-progress") {
		t.Errorf("the racing connect: exit %d %s", raced.code, raced.stderr)
	}
	if out := decodeJSON[rotationOut](t, res); out.state("acme:work") != "done" {
		t.Errorf("acme:work = %q", out.state("acme:work"))
	}
	r.mustRun("connect", "acme", "--as", "work")
}

// `sync remove` lists what the walk lists: the removed device's own credentials past its cutoff included.
func TestSyncRemoveListsTheRemovedDevicesOwnLateCredentials(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.pairOther()
	if r := s.runAt(s.other, "connect", "gmail", "--as", "late"); r.code != ExitOK {
		t.Fatalf("connect on the other machine: %s %s", r.stdout, r.stderr)
	}
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	s.mustRun("sync")
	s.atTerminal()
	out := decodeSummary(t, s.mustRun("sync", "remove", other[:8]).stdout)
	if !strings.Contains(fmt.Sprint(out["exposed"]), "gmail:late") {
		t.Errorf("sync remove does not list gmail:late: %v", out["exposed"])
	}
}

// A reconnect after a revocation must bring a new refresh token; the revoked one is never kept.
func TestTheReconnectMustBringANewRefreshToken(t *testing.T) {
	r := removedRotateHarness(t)
	r.google.mu.Lock()
	r.google.noRefreshToken = true
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if out := decodeJSON[rotationOut](t, res); out.state("acme:work") != "revoked" {
		t.Errorf("acme:work = %q, want revoked and still to reconnect", out.state("acme:work"))
	}
	if !strings.Contains(r.tty.String(), "no new refresh token") {
		t.Errorf("the terminal does not say why: %q", r.tty.String())
	}
	if acct := r.account("", "acme", "work"); acct.Status != "needs-reauth" {
		t.Errorf("acme:work is %s with its revoked token", acct.Status)
	}
}

// voidMoves drops every op of device on the old home and rebuilds, as a takeover that voids its writes would.
func (r *rotateHarness) voidMoves(device string) {
	ctx := context.Background()
	st := openVaultAt(r.t, r.deps.env, r.home)
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if _, err := tx.DropOps(ctx, device, func(int64) bool { return true }); err != nil {
			return err
		}
		return tx.Rebuild(ctx)
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rotateHarness) movedHome() string {
	r.t.Helper()
	r.initSync()
	r.pairOther()
	if res := r.runAt(r.other, "sync", "home", "acme:work"); res.code != ExitOK {
		r.t.Fatalf("sync home: %s %s", res.stdout, res.stderr)
	}
	r.mustRun("sync")
	return decodeSummary(r.t, r.runAt(r.other, "sync", "status").stdout)["device"].(string)
}

func (r *rotateHarness) acmeRefresh() string {
	ctx := context.Background()
	st := openVaultAt(r.t, r.deps.env, r.home)
	acct, _ := st.GetAccount(ctx, "acme", "work")
	cred, _ := st.GetCredential(ctx, acct.ID)
	return cred.RefreshToken
}

// A failed old-home revocation during which the move was voided gives the token back to the account.
func TestAFailedOldHomeRevocationRestoresAVoidedMove(t *testing.T) {
	r, other := movedRotateHarness(t)
	r.google.mu.Lock()
	r.google.revokeReply = func() (int, string) { return 503, "" }
	r.google.mu.Unlock()
	r.deps.beforeRotationSend = func() { r.voidMoves(other) }
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if res.code != ExitUpstreamServer {
		t.Errorf("exit %d", res.code)
	}
	if got := r.acmeRefresh(); got != r.issued["acme"][0] {
		t.Errorf("acme:work holds %q after the failed revocation, want its own token back", got)
	}
}

// Home moved away and back: revoking the first home's old token leaves the newer connection alone.
func TestRevokingAnOldHomeTokenLeavesANewerConnectionAlone(t *testing.T) {
	r, _ := movedRotateHarness(t)
	if res := r.run("sync", "home", "acme:work"); res.code != ExitOK {
		t.Fatalf("sync home back: %s %s", res.stdout, res.stderr)
	}
	res, _ := r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if got := r.revoked(); !slices.Contains(got, r.issued["acme"][0]) {
		t.Errorf("revoked = %q, want the first home's old token", got)
	}
	for _, it := range decodeJSON[rotationOut](t, res).Items {
		if it.Action == "reconnect" {
			t.Errorf("the newer connection was signed out: %+v", it)
		}
	}
	if acct := r.account("", "acme", "work"); acct.Status != "active" {
		t.Errorf("the newer connection is %s", acct.Status)
	}
}

// A walk stopped mid old-home revocation, then a voided move: the next run hands the token back, revoking nothing.
func TestAStaleOldHomeItemNeverRevokesAnActiveToken(t *testing.T) {
	r, other := movedRotateHarness(t)
	r.deps.beforeRotationSend = func() { runtime.Goexit() } // the process dies with the request about to leave
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.walkWith(context.Background(), &person{answers: map[string]string{"acme:work": "y", "*": "s"}})
	}()
	<-done
	r.deps.beforeRotationSend = nil
	r.voidMoves(other)
	r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("revoked = %q", got)
	}
	if got := r.acmeRefresh(); got != r.issued["acme"][0] {
		t.Errorf("acme:work holds %q, want its own token back", got)
	}
}

// The client file is read once and stored only while the root's client is the one it was checked against.
func TestTheClientFileIsReadOnceAndStoredOnlyOnTheCheckedClient(t *testing.T) {
	r := removedRotateHarness(t)
	file := r.newClientFile("GOCSPX-rotated-google-0004")
	concurrent := r.clientFileFor("concurrent-client.apps.googleusercontent.com", "GOCSPX-concurrent-0001")
	swapped, _ := os.ReadFile(r.clientFileFor("swapped-client.apps.googleusercontent.com", "GOCSPX-swapped-0001"))
	r.deps.beforeRotationClientAdd = func() {
		r.deps.beforeRotationClientAdd = nil
		_ = os.WriteFile(file, swapped, 0o600)
		r.mustRun("client", "add", "google", "--file", concurrent)
	}
	r.walkWith(context.Background(), &person{answers: map[string]string{"client:google": "y", "*": "s"},
		paths: map[string]string{"client:google": file}})
	if !strings.Contains(r.tty.String(), "changed meanwhile") {
		t.Errorf("the concurrent change was not noticed: %q", r.tty.String())
	}
	clients := fmt.Sprint(decodeJSON[[]map[string]any](t, r.mustRun("client", "list")))
	if strings.Contains(clients, "swapped-client") || !strings.Contains(clients, "concurrent-client") {
		t.Errorf("clients = %s", clients)
	}
}

// No sync command repeats a stray positional argument, which may be a pasted secret.
func TestSyncCommandsNeverEchoAStrayArgument(t *testing.T) {
	s := newParallelSyncHarness(t)
	s.initSync()
	s.atTerminal()
	const stray = "xoxp-stray-argument-0001"
	for _, args := range [][]string{{"sync", stray}, {"sync", "rotate", stray}, {"sync", "status", stray}, {"sync", "devices", stray},
		{"sync", "conflicts", stray}, {"sync", "invite", stray}, {"sync", "init", stray}, {"sync", "join", stray}} {
		res := s.run(args...)
		if res.code != ExitUsage || strings.Contains(res.stdout+res.stderr, stray) {
			t.Errorf("addition %v: exit %d, output %s %s", args[:len(args)-1], res.code, res.stdout, res.stderr)
		}
	}
}

// One walk at a time on a vault: a second `sync rotate` while the first runs is refused with its own code.
func TestASecondWalkWhileOneRunsIsRefused(t *testing.T) {
	r := removedRotateHarness(t)
	var second result
	r.deps.beforeRotationSend = func() {
		r.deps.beforeRotationSend = nil
		second = r.run("sync", "rotate")
	}
	r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if second.code != ExitUsage || !strings.Contains(second.stderr, "rotate-in-progress") {
		t.Errorf("the second walk: exit %d %s", second.code, second.stderr)
	}
	if res, _ := r.walk(map[string]string{"*": "q"}); res.code != ExitOK {
		t.Errorf("a walk after the first finished: exit %d %s", res.code, res.stderr)
	}
}

// A lock lives only while its item is revoking: answering d to an unsettled item releases it, and a lock no
// item owns is swept by the next walk.
func TestNoRevocationLockOutlivesItsItem(t *testing.T) {
	r := removedRotateHarness(t)
	r.deps.beforeRotationSend = func() { runtime.Goexit() } // the process dies with the request about to leave
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.walkWith(context.Background(), &person{answers: map[string]string{"acme:work": "y", "*": "s"}})
	}()
	<-done
	r.deps.beforeRotationSend = nil
	if res := r.run("connect", "acme", "--as", "work"); res.code != ExitUsage {
		t.Fatalf("a connect while the attempt is unsettled: exit %d", res.code)
	}
	ctx := context.Background()
	st := openVaultAt(t, r.deps.env, r.home)
	gmail, _ := st.GetAccount(ctx, "gmail", "work")
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		locks, err := tx.RevokeLocks(ctx)
		if err != nil {
			return err
		}
		return tx.SetRevokeLocks(ctx, append(locks, vault.RevokeLock{Attempt: "orphan", Records: []string{gmail.RecordID}}))
	})
	if err != nil {
		t.Fatal(err)
	}
	r.walk(map[string]string{"acme:work": "d", "*": "s"})
	if locks, err := st.RevokeLocks(ctx); err != nil || len(locks) != 0 {
		t.Errorf("locks left after the walk: %+v, %v", locks, err)
	}
	r.mustRun("connect", "acme", "--as", "work")
	r.mustRun("connect", "gmail", "--as", "work")
}

// A grant sibling moved to revoked must also come back with a new refresh token.
func TestASiblingsReconnectMustBringANewRefreshToken(t *testing.T) {
	r := removedRotateHarness(t)
	r.google.mu.Lock()
	r.google.noRefreshToken = true
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"gmail:work": "y", "google-drive:work": "y", "*": "s"})
	if out := decodeJSON[rotationOut](t, res); out.state("google-drive:work") != "revoked" {
		t.Errorf("google-drive:work = %q, want revoked until a reconnect brings a new refresh token", out.state("google-drive:work"))
	}
}

// While a grant revocation is out, a grant for the same person under the same root is refused, under any alias.
func TestAFreshAliasUnderARevokingGrantIsRefused(t *testing.T) {
	r := removedRotateHarness(t)
	var fresh result
	r.deps.beforeRotationSend = func() {
		r.deps.beforeRotationSend = nil
		fresh = r.run("connect", "gmail", "--as", "fresh")
	}
	r.walk(map[string]string{"gmail:work": "y", "*": "q"})
	if fresh.code != ExitUsage || !strings.Contains(fresh.stderr, "revocation-in-progress") {
		t.Errorf("a fresh alias during the grant revocation: exit %d %s", fresh.code, fresh.stderr)
	}
}

// While a revocation is out, its token is not refreshed: a call that would refresh it is refused.
func TestARefreshRacingTheRevocationIsRefused(t *testing.T) {
	r := removedRotateHarness(t)
	var call result
	r.deps.beforeRotationSend = func() {
		r.deps.beforeRotationSend = nil
		r.clock.Advance(2 * time.Hour)
		call = r.run("call", "acme", "-a", "work", "GET", "/v1/me")
	}
	r.google.mu.Lock()
	before := len(r.google.refreshes)
	r.google.mu.Unlock()
	r.walk(map[string]string{"acme:work": "y", "*": "s"})
	if call.code != ExitUsage || !strings.Contains(call.stderr, "revocation-in-progress") {
		t.Errorf("the racing call: exit %d %s", call.code, call.stderr)
	}
	r.google.mu.Lock()
	defer r.google.mu.Unlock()
	if len(r.google.refreshes) != before {
		t.Errorf("the token was refreshed during its revocation")
	}
}

// A client given a new secret under the same id while the walk checks its file is checked again.
func TestAClientSecretChangedMeanwhileIsCheckedAgain(t *testing.T) {
	r := removedRotateHarness(t)
	file := r.newClientFile("GOCSPX-rotated-google-0005")
	sameID := r.newClientFile("GOCSPX-concurrent-same-id-0001")
	r.deps.beforeRotationClientAdd = func() {
		r.deps.beforeRotationClientAdd = nil
		r.mustRun("client", "add", "google", "--file", sameID)
	}
	r.walkWith(context.Background(), &person{answers: map[string]string{"client:google": "y", "*": "s"},
		paths: map[string]string{"client:google": file}})
	if !strings.Contains(r.tty.String(), "changed meanwhile") {
		t.Errorf("the same-id secret change was not noticed: %q", r.tty.String())
	}
	st := openVaultAt(t, r.deps.env, r.home)
	if c, err := st.GetOAuthClient(context.Background(), "google"); err != nil || c.ClientSecret != "GOCSPX-rotated-google-0005" {
		t.Errorf("the google client after the walk is not the walk's file: %v", err)
	}
}

// A prompt that outlives this run's claim acts on nothing: another walk took over meanwhile.
func TestAPromptThatOutlivesTheClaimActsOnNothing(t *testing.T) {
	r := removedRotateHarness(t)
	took := false
	p := &person{answers: map[string]string{"acme:work": "y", "*": "s"}, onAsk: func(asked string) {
		if took || itemTitle(asked) != "acme:work" {
			return
		}
		took = true
		r.clock.Advance(16 * time.Minute)
		saved := r.deps.prompter
		r.deps.prompter = &scriptedPrompter{interactive: true, answers: []string{"q"}}
		if res := r.run("sync", "rotate"); res.code != ExitOK {
			t.Errorf("the walk that took over: exit %d %s", res.code, res.stderr)
		}
		r.deps.prompter = saved
	}}
	res, _ := r.walkWith(context.Background(), p)
	if res.code != ExitUsage || !strings.Contains(res.stderr, "rotate-in-progress") {
		t.Errorf("the outlived walk: exit %d %s", res.code, res.stderr)
	}
	if got := r.revoked(); len(got) != 0 {
		t.Errorf("the outlived walk revoked %q", got)
	}
}

// A pull while a grant revocation is out holds back a new alias for the same person under that root.
func TestAPullHoldsBackANewAliasUnderARevokingGrant(t *testing.T) {
	s, _ := threeMachines(t)
	s.deps.beforeRotationSend = func() {
		s.deps.beforeRotationSend = nil
		if r := s.runAt(s.other, "connect", "gmail", "--as", "fresh"); r.code != ExitOK {
			t.Errorf("connect on the other machine: %s %s", r.stdout, r.stderr)
		}
		s.mustRun("sync")
		if listsRow(decodeJSON[[]accountRow](t, s.mustRun("accounts", "list")), "gmail", "fresh") {
			t.Error("a pull applied a new alias under the grant being revoked")
		}
	}
	s.walk(map[string]string{"gmail:work": "y", "*": "q"})
	s.mustRun("sync")
	if !listsRow(decodeJSON[[]accountRow](t, s.mustRun("accounts", "list")), "gmail", "fresh") {
		t.Error("the held-back alias never arrived once the revocation settled")
	}
}

func listsRow(rows []accountRow, provider, alias string) bool {
	return slices.ContainsFunc(rows, func(r accountRow) bool { return r.Provider == provider && r.Alias == alias })
}

// A client item is judged done in the transaction that marks it: the exposed secret back in use keeps it to do.
func TestAClientIsJudgedDoneWhereItIsMarked(t *testing.T) {
	r := removedRotateHarness(t)
	r.deps.beforeRotationFinish = func() {
		r.deps.beforeRotationFinish = nil
		r.mustRun("client", "add", "google", "--file", writeClientFile(t, "installed"))
	}
	res, _ := r.walkWith(context.Background(), &person{answers: map[string]string{"client:google": "y", "*": "s"},
		paths: map[string]string{"client:google": r.newClientFile("GOCSPX-rotated-google-0006")}})
	if out := decodeJSON[rotationOut](t, res); out.state("google") != "pending" {
		t.Errorf("client:google = %q with the exposed secret back in use", out.state("google"))
	}
}

// A revocation the person made on the provider's page is recorded like one by API: the reconnect must bring a new
// refresh token.
func TestARevocationOnThePageNeedsANewRefreshToken(t *testing.T) {
	r := newRotateHarness(t)
	page := strings.NewReplacer("  revoke_url: \""+r.google.srv.URL+"/revoke\"\n", "", "  revoke_scope: \"token\"\n", "",
		"refresh_token_rotates: true", "refresh_token_rotates: false").Replace(acmeYAML("acmepage", r.google.srv.URL, "token"))
	r.deps.catalogFS = withProviderFile(t, r.deps.catalogFS, "acmepage", page)
	r.mustRun("client", "add", "acmepage", "--file", writeClientFile(t, "installed"))
	r.connect("work", "acmepage")
	r.removeOther()
	r.google.mu.Lock()
	r.google.noRefreshToken = true
	r.google.mu.Unlock()
	res, _ := r.walk(map[string]string{"acmepage:work": "y", "*": "s"})
	out := decodeJSON[rotationOut](t, res)
	if it := out.item("acmepage:work"); it.Action != "revoke-on-page-and-reconnect" || it.State != "revoked" {
		t.Errorf("acmepage:work = %+v, want revoked until a reconnect brings a new refresh token", it)
	}
}

// An old home's revocation the provider confirmed is recorded even when the run is cancelled right after.
func TestAConfirmedOldHomeRevocationIsRecordedThroughACancel(t *testing.T) {
	r, _ := movedRotateHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	called := false
	r.deps.afterRotationRevoke = func() { called = true; cancel() }
	r.walkWith(ctx, &person{answers: map[string]string{"acme:work": "y", "*": "s"}})
	if !called {
		t.Fatal("the old home's revocation has no point after the provider's answer")
	}
	if got := r.revoked(); !slices.Equal(got, []string{r.issued["acme"][0]}) {
		t.Errorf("revoked = %q", got)
	}
	st := openVaultAt(t, r.deps.env, r.home)
	if left, _ := st.SupersededRefreshTokens(context.Background()); len(left) != 0 {
		t.Errorf("the revoked token is still parked: %d", len(left))
	}
	if it := r.statusRotation("").item("acme:work"); it.State != "" && it.State != "done" {
		t.Errorf("acme:work = %+v", it)
	}
}

// A client item names its client id on the terminal, stripped of control characters.
func TestClientItemsShowTheirClientID(t *testing.T) {
	r := removedRotateHarness(t)
	r.walk(map[string]string{"*": "s"})
	if !strings.Contains(r.tty.String(), "client:google (client "+fakeClientID+")") {
		t.Errorf("the client id is not shown: %q", r.tty.String())
	}
}
