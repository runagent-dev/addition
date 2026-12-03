package cli

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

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
}

func newRotateHarness(t *testing.T) *rotateHarness {
	t.Helper()
	th := newTokenHarness(t)
	h := th.harness
	r := &rotateHarness{token: th, issued: map[string][]string{}}
	fake := h.google.srv.URL
	h.deps.catalogFS = withProviderFile(t, h.deps.catalogFS, "acme", acmeYAML("acme", fake, "token"))
	h.deps.catalogFS = withProviderFile(t, h.deps.catalogFS, "acmegrant", acmeYAML("acmegrant", fake, "grant"))
	n := 0
	h.google.tokenFor = func(granted []string) (string, string) {
		n++
		app := "google"
		for _, id := range []string{"acme", "acmegrant"} {
			if slices.Contains(granted, id+".read") {
				app = id
			}
		}
		refresh := fmt.Sprintf("%s-%s-%d", fakeRefreshToken, app, n)
		r.mu.Lock()
		r.issued[app] = append(r.issued[app], refresh)
		r.mu.Unlock()
		return fmt.Sprintf("%s-%d", fakeAccessToken, n), refresh
	}
	h.deps.openPage = func(url string) error {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.pages = append(r.pages, url)
		return nil
	}
	h.addClient()
	h.mustRun("client", "add", "acme", "--file", writeClientFile(t, "installed"))
	h.mustRun("client", "add", "acmegrant", "--file", writeClientFile(t, "installed"))
	h.connect("work", "gmail")
	h.connect("work", "google-drive")
	h.connect("work", "acme")
	th.mustConnectToken("main", pastedToken)
	th.accept(pastedToken, secondToken)
	h.seedAccount("github", "old", "7", vault.Credential{AccessToken: githubOAuthToken})
	h.secrets = append(h.secrets, githubOAuthToken)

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

// person answers the walk-through's prompts by what the terminal last asked about.
type person struct {
	tty    *bytes.Buffer
	read   int
	answer func(asked string) string
	asked  []string
}

func (p *person) Interactive() bool { return true }

func (p *person) ReadSecret() (string, error) {
	text := p.tty.String()
	asked := text[p.read:]
	p.read = len(text)
	p.asked = append(p.asked, asked)
	a := p.answer(asked)
	if a == "" {
		return "", fmt.Errorf("unexpected prompt: %q", asked)
	}
	return a, nil
}

// itemTitle is the name on the last item header the terminal showed, "[i/n] <name> …".
func itemTitle(text string) string {
	lines := strings.Split(text, "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if _, rest, ok := strings.Cut(lines[i], "] "); ok && strings.HasPrefix(lines[i], "[") {
			return strings.Fields(rest)[0]
		}
	}
	return ""
}

// walk runs `sync rotate` with a person who answers each item by its title.
func (r *rotateHarness) walk(answers map[string]string) (result, *person) {
	r.t.Helper()
	r.tty.Reset()
	p := &person{tty: r.tty}
	p.answer = func(asked string) string {
		switch {
		case strings.Contains(asked, "Paste the token"):
			return secondToken
		case strings.Contains(asked, "Type yes once"):
			return "yes"
		}
		return answers[itemTitle(asked)]
	}
	r.deps.prompter = p
	return r.run("sync", "rotate"), p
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

func TestSyncRotateNeedsAPersonAtATerminal(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.deps.prompter = &scriptedPrompter{}
	s.wantError(s.run("sync", "rotate"), ExitPolicyDenied, "human-only")
}

func TestSyncRotateWithNothingRemovedHasNothingToDo(t *testing.T) {
	s := newSyncHarness(t)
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
	r := newRotateHarness(t)
	r.removeOther()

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
	for _, it := range out.Items {
		switch it.Account {
		case "gmail:work", "google-drive:work":
			if it.Action != "revoke-grant-and-reconnect" {
				t.Errorf("%s action = %q", it.Account, it.Action)
			}
		case "acme:work":
			if it.Action != "revoke-and-reconnect" {
				t.Errorf("acme:work action = %q", it.Action)
			}
		case "acme:home":
			if it.Action != "revoke-on-page-and-reconnect" || it.URL != acmeConnections {
				t.Errorf("acme:home, homed on the removed device: %+v", it)
			}
		case "github:old":
			if it.Action != "revoke-on-page-and-reconnect" || it.URL != githubApps {
				t.Errorf("github:old, no revoke endpoint: %+v", it)
			}
		case "tokenapp:main":
			if it.Action != "rotate-token-and-reconnect" || it.URL != createURL {
				t.Errorf("tokenapp:main, an API token: %+v", it)
			}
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

	// The second run starts where the first stopped: github:old only needs its reconnect, nothing is revoked again.
	second, p := r.walk(map[string]string{
		"github:old": "d", "acme:home": "y", "client:google": "y", "client:acme": "y", "client:acmegrant": "d",
	})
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
	if out := decodeJSON[rotationOut](t, second); out.Remaining != 0 {
		t.Errorf("remaining after the second run = %d: %+v", out.Remaining, out.Items)
	}
	if got := r.revoked(); len(got) != 2 {
		t.Errorf("the resumed walk revoked again: %q", got)
	}
	if pages := r.openedPages(); !slices.Contains(pages, acmeConnections) || !slices.Contains(pages, acmeConsole) || !slices.Contains(pages, googleConsole) {
		t.Errorf("pages opened = %q", pages)
	}
	status = decodeSummary(t, r.mustRun("sync", "status").stdout)
	if rotation := status["rotation"].(map[string]any); rotation["remaining"].(float64) != 0 {
		t.Errorf("status still lists %v", rotation)
	}

	terminal := r.tty.String()
	for _, secret := range append(slices.Concat(r.issued["google"], r.issued["acme"]), fakeClientSecret, pastedToken, secondToken, githubOAuthToken) {
		if strings.Contains(terminal, secret) {
			t.Errorf("the terminal showed a secret: %q", secret)
		}
	}
}

// When another device takes over a rotating account, the old home revokes its own superseded token where the
// provider revokes token by token, and only drops it where revoking would take down the whole grant.
func TestTheOldHomeRevokesItsTokenOnlyWhereTheProviderRevokesPerToken(t *testing.T) {
	r := newRotateHarness(t)
	r.connect("work", "acmegrant")
	r.initSync()
	r.pairOther()
	before := len(r.revoked())
	for _, ref := range []string{"acme:work", "acmegrant:work"} {
		if res := r.runAt(r.other, "sync", "home", ref); res.code != ExitOK {
			t.Fatalf("sync home %s: %s %s", ref, res.stdout, res.stderr)
		}
	}
	r.mustRun("sync")
	got := r.revoked()[before:]
	if !slices.Equal(got, []string{r.issued["acme"][0]}) {
		t.Errorf("revoked on the old home = %q, want acme:work's old token alone", got)
	}
	st := openVaultAt(t, r.deps.env, r.home)
	if left, err := st.SupersededRefreshTokens(context.Background()); err != nil || len(left) != 0 {
		t.Errorf("superseded tokens still parked = %d, %v", len(left), err)
	}
	if res := r.runAt(r.other, "accounts", "check", "acme:work", "--live"); res.code != ExitOK {
		t.Errorf("the new home's own token stopped working: %s %s", res.stdout, res.stderr)
	}
}
