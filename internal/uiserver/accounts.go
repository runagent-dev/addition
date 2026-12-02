package uiserver

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

// callbackPath is where a provider sends the browser back after consent. Desktop app clients allow any
// http://127.0.0.1:<port>/<path>, so the UI server itself takes the redirect.
const callbackPath = "/oauth/callback"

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

// decodeBody reads the request's one JSON object into v, refusing unknown fields; it answers 400 itself.
func decodeBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("more than one JSON value")
	}
	if errors.As(err, new(*http.MaxBytesError)) {
		writeAPIError(w, http.StatusRequestEntityTooLarge, "body-too-large", "the request body is larger than 64 KiB")
		return false
	}
	if err != nil {
		writeAPIError(w, http.StatusBadRequest, "bad-request", "the request body must be one JSON object with only this route's fields")
		return false
	}
	return true
}

func (s *Server) setup(w http.ResponseWriter, _ *http.Request, _ string) {
	status, err := s.svc.Setup()
	respond(w, status, err)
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
}

type connectAnswer struct {
	Account       *service.ConnectResult `json:"account,omitempty"`
	Authorization *startedAuthorization  `json:"authorization,omitempty"`
}

// connect verifies and stores a token, or starts an authorization whose redirect comes back to this server
// (or, where the browser cannot reach it, is pasted back). The token is never part of an answer.
func (s *Server) connect(w http.ResponseWriter, r *http.Request, _ string) {
	var req connectRequest
	if !decodeBody(w, r, &req) {
		return
	}
	token := req.Token
	req.Token = ""
	opts := service.ConnectOptions{App: req.App, Alias: req.Alias, Method: req.Method}
	if req.Method == catalog.MethodAPIKey || token != "" {
		opts.Token = func(context.Context) (string, error) { return token, nil }
	} else {
		opts.NoBrowser = true
		opts.RedirectURI = callbackURI(r)
	}
	out, err := s.svc.Connect(r.Context(), opts)
	answer := connectAnswer{Account: out.Result}
	if out.Pending != nil {
		answer.Authorization = &startedAuthorization{
			AuthorizeURL: out.Pending.AuthorizeURL, ExpiresAt: out.Pending.ExpiresAt, RedirectURI: out.Pending.RedirectURI,
		}
	}
	s.respondRedacted(w, r, answer, err, token)
}

// callbackURI is the loopback redirect that reaches this server from the person's browser: the port the
// browser uses when it reached the UI on loopback (an SSH forward keeps it), else the port the server
// listens on, if that is 127.0.0.1. Empty means no such address exists, and the redirect is pasted back.
func callbackURI(r *http.Request) string {
	if host, port, err := net.SplitHostPort(r.Host); err == nil && port != "" {
		if h := hostname(host); h == "127.0.0.1" || h == "localhost" {
			return "http://127.0.0.1:" + port + callbackPath
		}
	}
	if addr, ok := r.Context().Value(http.LocalAddrContextKey).(*net.TCPAddr); ok && addr.IP.To4() != nil && addr.IP.IsLoopback() {
		return "http://127.0.0.1:" + strconv.Itoa(addr.Port) + callbackPath
	}
	return ""
}

// completeConnect finishes an authorization from the redirect URL the person pasted.
func (s *Server) completeConnect(w http.ResponseWriter, r *http.Request, _ string) {
	var req struct {
		URL string `json:"url"`
	}
	if !decodeBody(w, r, &req) {
		return
	}
	result, err := s.svc.CompleteConnect(r.Context(), req.URL)
	s.respondRedacted(w, r, connectAnswer{Account: result}, err)
}

// oauthCallback finishes an authorization when the provider sends the browser back. It needs no session:
// the browser arrives from the provider's site, which a SameSite=Strict cookie never accompanies, and the
// single-use state, checked against the pending authorization in the vault, is what ties it to its start.
func (s *Server) oauthCallback(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method-not-allowed", "the provider sends the browser back with a GET")
		return
	}
	result, err := s.svc.CompleteConnect(r.Context(), "http://"+r.Host+r.URL.RequestURI())
	redact := func(text string) string { return text }
	if stored, rerr := s.svc.Redactor(r.Context()); rerr == nil {
		redact = stored
	}
	if err != nil {
		typed, ok := errors.AsType[*service.Error](err)
		if !ok {
			typed = &service.Error{Code: "internal", Message: "the UI server failed", Exit: service.ExitInternal}
		}
		writeHTML(w, httpStatus(typed), []byte(callbackPage("Addition could not connect this account",
			redact(typed.Message)+" ("+typed.Code+")", typed.Code)))
		return
	}
	name := result.Provider + ":" + result.Alias
	writeHTML(w, http.StatusOK, []byte(callbackPage("Connected "+name,
		redact("Connected "+name+" as "+result.Identity+". You can close this tab; Addition shows the account."), "")))
}

func callbackPage(title, text, code string) string {
	page := `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
		`<title>Addition</title><h1>` + html.EscapeString(title) + `</h1><p>` + html.EscapeString(text) + `</p>`
	if code != "" {
		page += `<p>Start the connection again from the Accounts page of Addition.</p>`
	}
	return page
}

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
func (s *Server) removeAccount(ref string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		var opts service.RemoveOptions
		for key, values := range r.URL.Query() {
			on, err := strconv.ParseBool(values[0])
			switch {
			case err != nil || len(values) != 1:
				writeAPIError(w, http.StatusBadRequest, "bad-request", key+" takes true or false")
				return
			case key == "revoke":
				opts.Revoke = on
			case key == "and_siblings":
				opts.AndSiblings = on
			default:
				writeAPIError(w, http.StatusBadRequest, "bad-request", "removing takes only revoke and and_siblings")
				return
			}
		}
		res, err := s.svc.RemoveAccount(r.Context(), ref, opts)
		s.respondRedacted(w, r, res, err)
	}
}
