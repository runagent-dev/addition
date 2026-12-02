// Package uiserver serves `addition ui`: the embedded web app and its /api/v1 JSON API over the service layer,
// on loopback, to browsers holding a session opened with a single-use login link.
package uiserver

import (
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/service"
)

const (
	cookieName         = "addition_session"
	defaultIdleTimeout = 30 * time.Minute
	defaultCodeTTL     = 5 * time.Minute
)

// Config is one UI server. The server never decides who is human: whoever launches it holds its secret and
// hands out login links.
type Config struct {
	// Service is the edges the server's service uses; local files and terminal prompts are always turned off.
	Service service.Deps
	// Host is the IP to listen on (default 127.0.0.1) and Port its port (0 picks one).
	Host string
	Port int
	// AllowHosts are the names, besides loopback and Host, that browsers may use to reach the server.
	AllowHosts  []string
	IdleTimeout time.Duration
	CodeTTL     time.Duration
	// Assets is the built web app; nil means the one embedded in the binary.
	Assets fs.FS
}

func (c Config) withDefaults() Config {
	if c.Host == "" {
		c.Host = "127.0.0.1"
	}
	if c.IdleTimeout == 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	if c.CodeTTL == 0 {
		c.CodeTTL = defaultCodeTTL
	}
	if c.Service.Env.Now == nil {
		c.Service.Env.Now = time.Now
	}
	c.Service.LocalFiles = false
	c.Service.Prompter = nil
	c.Service.Terminal = nil
	c.Service.OpenBrowser = nil
	return c
}

// Server is the UI's HTTP handler.
type Server struct {
	cfg      Config
	svc      *service.Service
	sessions *sessions
	hosts    map[string]bool
	app      http.Handler
	now      func() time.Time
}

// NewServer builds the handler for one launch; secret signs its login codes.
func NewServer(cfg Config, secret []byte) (*Server, error) {
	if len(secret) < 32 {
		return nil, errors.New("the UI session secret must be at least 32 bytes")
	}
	cfg = cfg.withDefaults()
	s := &Server{
		cfg:      cfg,
		svc:      service.New(cfg.Service),
		sessions: newSessions(secret, cfg.IdleTimeout, cfg.CodeTTL),
		hosts:    map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, hostname(cfg.Host): true},
		now:      cfg.Service.Env.Now,
	}
	for _, h := range cfg.AllowHosts {
		s.hosts[hostname(h)] = true
	}
	assets := cfg.Assets
	if assets == nil {
		assets = embeddedApp()
	}
	s.app = appHandler(assets)
	return s, nil
}

// hostname is the lower-case name in a Host header or allow-list entry, without port, brackets or trailing dot.
func hostname(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	return strings.ToLower(host)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())
	if !s.hosts[hostname(r.Host)] {
		writeAPIError(w, http.StatusForbidden, "host-not-allowed", "this server answers only on its own address; start addition ui with --allow-host for another name")
		return
	}
	if changesState(r.Method) && !s.allowedOrigin(r.Header.Get("Origin")) {
		writeAPIError(w, http.StatusForbidden, "origin-not-allowed", "a request that changes something must come from the UI's own page")
		return
	}
	switch {
	case r.URL.Path == "/login":
		s.login(w, r)
	case r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/"):
		s.api(w, r)
	case r.Method != http.MethodGet && r.Method != http.MethodHead:
		writeAPIError(w, http.StatusMethodNotAllowed, "method-not-allowed", "the app's pages are only read")
	default:
		s.app.ServeHTTP(w, r)
	}
}

func changesState(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

func (s *Server) allowedOrigin(origin string) bool {
	u, err := url.Parse(origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return false
	}
	return s.hosts[hostname(u.Host)]
}

func setSecurityHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; connect-src 'self'; "+
		"frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'")
}

// login trades a single-use code for a session cookie and sends the browser to the app.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		writeAPIError(w, http.StatusMethodNotAllowed, "method-not-allowed", "open the login link in a browser")
		return
	}
	id, err := s.sessions.redeem(r.URL.Query().Get("code"), s.now())
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(loginFailedPage))
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: overHTTPS(r),
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// overHTTPS is true for TLS and for a proxy in front, such as tailscale serve, that says it took HTTPS.
func overHTTPS(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

const loginFailedPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
	`<title>Addition</title><p>This login link has expired or was already used.</p>` +
	`<p>Run <code>addition ui</code> in your terminal for a new one.</p>`
