package uiserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

// callbackPath is where a provider sends the browser back after consent: the path the CLI's loopback flow
// uses, so a client registered for the CLI works unchanged. The UI server itself takes the redirect, and
// answers callbackAliasPath the same way.
const (
	callbackPath      = "/callback"
	callbackAliasPath = "/oauth/callback"
)

// accountRoutes are the routes under /api/v1/accounts/: <app>:<alias>, <app>:<alias>/check and <app>/default.
func (s *Server) accountRoutes(path string) (map[string]handler, bool) {
	rest, ok := strings.CutPrefix(path, "/api/v1/accounts/")
	parts := strings.Split(rest, "/")
	if !ok || slices.Contains(parts, "") {
		return nil, false
	}
	switch {
	case len(parts) == 1:
		return map[string]handler{http.MethodDelete: s.removeAccount(parts[0])}, true
	case len(parts) == 2 && parts[1] == "check":
		return map[string]handler{http.MethodPost: s.checkAccount(parts[0])}, true
	case len(parts) == 2 && parts[1] == "default":
		return map[string]handler{http.MethodPut: s.setDefault(parts[0])}, true
	}
	return nil, false
}

// decodeBody reads a body that is exactly one JSON object, with only v's fields, into v; it answers 400 itself.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	var raw json.RawMessage
	err := dec.Decode(&raw)
	if errors.As(err, new(*http.MaxBytesError)) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "body-too-large", "the request body is larger than 64 KiB")
		return false
	}
	if err == nil && (len(raw) == 0 || raw[0] != '{' || dec.Decode(&struct{}{}) != io.EOF) {
		err = errors.New("not exactly one JSON object")
	}
	if err == nil {
		strict := json.NewDecoder(bytes.NewReader(raw))
		strict.DisallowUnknownFields()
		err = strict.Decode(v)
	}
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad-request", "the request body must be one JSON object with only this route's fields")
		return false
	}
	return true
}

// privateChannel reports whether a request could not have been read on the network: it came over TLS, or over
// loopback either to a loopback name or from the HTTPS proxy the launcher named. Secrets travel only then.
func (s *Server) privateChannel(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	remote, _, err := net.SplitHostPort(r.RemoteAddr)
	addr, perr := netip.ParseAddr(remote)
	if err != nil || perr != nil || !addr.Unmap().IsLoopback() {
		return false
	}
	host := hostname(r.Host)
	return host == "127.0.0.1" || host == "::1" || host == "localhost" || (s.cfg.HTTPSProxy && s.proxyNames[host])
}

func refuseCleartext(w http.ResponseWriter) {
	writeAPIError(w, http.StatusForbidden, "cleartext-refused", "this page reaches addition over plain http on the network, "+
		"where a token or client secret could be read on the way, so nothing was sent on; open addition ui through an SSH "+
		"forward to loopback, or behind an HTTPS proxy with --https-proxy")
}

// setupAnswer is the vault's setup state, and whether this page may send a secret over its connection.
type setupAnswer struct {
	service.SetupStatus
	SecretsAllowed bool `json:"secrets_allowed"`
}

// setup answers without the scrubber, which needs the vault open; its text is addition's own, as doctor's
// vault and key checks are.
func (s *Server) setup(w http.ResponseWriter, r *http.Request, _ string) {
	status, err := s.svc.Setup(r.Context())
	respond(w, setupAnswer{SetupStatus: status, SecretsAllowed: s.privateChannel(r)}, err)
}

// initVault runs `addition init`: the key goes to the OS keychain, or with key_file to master.key.
func (s *Server) initVault(w http.ResponseWriter, r *http.Request, _ string) {
	var req struct {
		KeyFile bool `json:"key_file"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	res, err := s.svc.Init(r.Context(), vault.InitOptions{KeyFile: req.KeyFile})
	s.respondRedacted(w, r, res, err)
}

func (s *Server) listApps(w http.ResponseWriter, r *http.Request, _ string) {
	apps, err := s.svc.Apps()
	s.respondRedacted(w, r, apps, err)
}

func (s *Server) listClients(w http.ResponseWriter, r *http.Request, _ string) {
	clients, err := s.svc.ListClients(r.Context())
	s.respondRedacted(w, r, clients, err)
}

// addClient stores an uploaded client_secret.json; the answer names the client, never its secret.
func (s *Server) addClient(w http.ResponseWriter, r *http.Request, _ string) {
	if !s.privateChannel(r) {
		refuseCleartext(w)
		return
	}
	var req struct {
		Provider string `json:"provider"`
		FileName string `json:"file_name"`
		Content  string `json:"content"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	name := req.FileName
	if name == "" {
		name = "the uploaded file"
	}
	content := []byte(req.Content)
	added, err := s.svc.AddClient(r.Context(), req.Provider, service.ClientFile{Name: name, Read: func() ([]byte, error) { return content, nil }})
	s.respondRedacted(w, r, added, err)
}

// connectRequest connects App as Alias: with Method api_key and the Token the person created, or else
// through the provider's consent page.
type connectRequest struct {
	App    string `json:"app"`
	Alias  string `json:"alias"`
	Method string `json:"method"`
	Token  string `json:"token"`
}

type startedAuthorization struct {
	AuthorizeURL string `json:"authorize_url"`
	ExpiresAt    string `json:"expires_at"`
	RedirectURI  string `json:"redirect_uri"`
	// State names the authorization to its status route.
	State string `json:"state"`
}

type connectAnswer struct {
	Account       *service.ConnectResult `json:"account,omitempty"`
	Authorization *startedAuthorization  `json:"authorization,omitempty"`
}

// connect verifies and stores a token, or starts an authorization that only this session can complete, from
// the redirect coming back to this server or pasted back. The token is never part of an answer.
func (s *Server) connect(w http.ResponseWriter, r *http.Request, session string) {
	var req connectRequest
	if !decodeBody(w, r, &req) {
		return
	}
	token := req.Token
	req.Token = ""
	opts := service.ConnectOptions{App: req.App, Alias: req.Alias, Method: req.Method}
	if req.Method == catalog.MethodAPIKey || token != "" {
		if !s.privateChannel(r) {
			refuseCleartext(w)
			return
		}
		opts.Token = func(context.Context) (string, error) { return token, nil }
	} else {
		opts.NoBrowser = true
		opts.RedirectURI = callbackURI(r)
	}
	out, err := s.svc.Connect(r.Context(), opts)
	answer := connectAnswer{Account: out.Result}
	if out.Pending != nil {
		state := callbackState(out.Pending.AuthorizeURL)
		expires, _ := time.Parse(time.RFC3339, out.Pending.ExpiresAt)
		s.authorizations.start(state, session, expires)
		answer.Authorization = &startedAuthorization{
			AuthorizeURL: out.Pending.AuthorizeURL, ExpiresAt: out.Pending.ExpiresAt, RedirectURI: out.Pending.RedirectURI, State: state,
		}
	}
	s.respondRedacted(w, r, answer, err, token)
}

// callbackState is the state parameter of an authorize or redirect URL, or "" when it has none.
func callbackState(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return u.Query().Get("state")
}

// callbackURI is the loopback redirect that reaches this server from the person's browser. When the browser
// reached the UI on a loopback name, it is that name and port (an SSH forward keeps the port), so the callback
// page is same-origin with the session and its cookie. Otherwise it is the loopback address the server
// listens on, if any; empty means there is none, and the redirect is pasted back.
func callbackURI(r *http.Request) string {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, ""
	}
	switch h := hostname(host); h {
	case "localhost", "127.0.0.1", "::1":
		return loopbackCallback(h, port)
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && addr.IP.IsLoopback() {
		ip := "127.0.0.1"
		if addr.IP.To4() == nil {
			ip = "::1"
		}
		return loopbackCallback(ip, strconv.Itoa(addr.Port))
	}
	return ""
}

// loopbackCallback is the callback URL on host and port, leaving out http's default port 80.
func loopbackCallback(host, port string) string {
	if port == "" || port == "80" {
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return "http://" + host + callbackPath
	}
	return "http://" + net.JoinHostPort(host, port) + callbackPath
}

// completeConnect finishes an authorization from its redirect URL, which the callback page's script posts
// or the person pastes, only for the session that started it.
func (s *Server) completeConnect(w http.ResponseWriter, r *http.Request, session string) {
	var req struct {
		URL string `json:"url"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	state := callbackState(req.URL)
	if state != "" && !s.authorizations.startedBy(state, session) {
		writeAPIError(w, http.StatusForbidden, "authorization-not-yours", "this sign-in was not started from this addition ui session; "+
			"start the connection again from the Accounts page")
		return
	}
	result, err := s.svc.CompleteConnect(r.Context(), req.URL)
	if state != "" {
		s.authorizations.finish(state, result, s.scrubError(r, err, nil))
	}
	s.respondRedacted(w, r, connectAnswer{Account: result}, err)
}

// connectionStatus says what became of an authorization this session started: pending, connected or failed.
func (s *Server) connectionStatus(state string) handler {
	return func(w http.ResponseWriter, r *http.Request, session string) {
		status, ok := s.authorizations.status(state, session)
		if !ok {
			writeAPIError(w, http.StatusNotFound, "not-found", "this session started no such authorization")
			return
		}
		s.respondRedacted(w, r, status, nil)
	}
}

// oauthCallback is where the provider sends the browser back. The page does not complete anything itself: its
// script posts the address to completeConnect, same-origin, so the session cookie goes along and only the
// session that started the authorization can complete it.
func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method-not-allowed", "the provider sends the browser back with a GET")
		return
	}
	if r.URL.Path == callbackScriptPath {
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(callbackScript))
		return
	}
	writeHTML(w, http.StatusOK, []byte(callbackPage))
}

const callbackScriptPath = "/oauth/callback.js"

const callbackPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
	`<title>Addition</title><h1 id="title">Finishing the connection…</h1><p id="text"></p><p><code id="address" hidden></code></p>` +
	`<noscript><p>Open your addition ui link, go to Accounts, and paste this page's address there.</p></noscript>` +
	`<script src="/oauth/callback.js"></script>`

// callbackScript completes the sign-in through the session's API, or asks for the address to be pasted into
// the app when this browser holds no session that started it.
const callbackScript = `(async () => {
  const address = location.href;
  history.replaceState(null, "", location.pathname);
  const title = document.getElementById("title");
  const text = document.getElementById("text");
  const shown = document.getElementById("address");
  const paste = (why) => {
    title.textContent = "Paste this address into Addition";
    text.textContent = why + " Open your addition ui link, go to Accounts, and paste this address there:";
    shown.textContent = address;
    shown.hidden = false;
  };
  try {
    const response = await fetch("/api/v1/connections/complete", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-Addition-Request": "1" },
      body: JSON.stringify({ url: address }),
    });
    const body = await response.json().catch(() => null);
    if (response.ok && body && body.account) {
      title.textContent = "Connected " + body.account.provider + ":" + body.account.alias;
      text.textContent = "You can close this tab; Addition shows the account.";
      return;
    }
    const error = (body && body.error) || {};
    if (response.status === 401 || error.code === "authorization-not-yours") {
      paste("This browser has no addition ui session that started this sign-in.");
      return;
    }
    title.textContent = "Addition could not connect this account";
    text.textContent = (error.message || "HTTP " + response.status) + " Start the connection again from the Accounts page.";
  } catch {
    paste("Addition did not answer.");
  }
})();
`

// checkAccount asks the provider whether the account's credential works, as `accounts check --live` does.
func (s *Server) checkAccount(ref string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		rows, err := s.svc.CheckAccounts(r.Context(), service.CheckOptions{Refs: []string{ref}, Live: true})
		var row *service.AccountCheck
		if err == nil && len(rows) == 1 {
			row = &rows[0]
		}
		s.respondRedacted(w, r, row, err)
	}
}

// setDefault makes the alias in the body the account a call of app uses when it names none.
func (s *Server) setDefault(app string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		var req struct {
			Alias string `json:"alias"`
		}
		if !decodeBody(w, r, &req) {
			return
		}
		res, err := s.svc.SetDefaultAccount(r.Context(), app+":"+req.Alias)
		s.respondRedacted(w, r, res, err)
	}
}

// removeAccount deletes the account; ?revoke=true and ?and_siblings=true are `accounts remove --revoke --and-siblings`.
// The query is parsed strictly, so a malformed one removes nothing.
func (s *Server) removeAccount(ref string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		opts, err := removeOptions(r.URL.RawQuery)
		if err != nil {
			writeAPIError(w, http.StatusBadRequest, "bad-request", err.Error())
			return
		}
		res, err := s.svc.RemoveAccount(r.Context(), ref, opts)
		s.respondRedacted(w, r, res, err)
	}
}

func removeOptions(rawQuery string) (service.RemoveOptions, error) {
	var opts service.RemoveOptions
	query, err := url.ParseQuery(rawQuery)
	if err != nil {
		return opts, errors.New("the query is malformed")
	}
	for key, values := range query {
		if len(values) != 1 || (values[0] != "true" && values[0] != "false") {
			return opts, errors.New(key + " takes true or false, once")
		}
		switch key {
		case "revoke":
			opts.Revoke = values[0] == "true"
		case "and_siblings":
			opts.AndSiblings = values[0] == "true"
		default:
			return opts, errors.New("removing takes only revoke and and_siblings")
		}
	}
	return opts, nil
}
