// Package uiserver serves `addition ui`: the embedded web app and its /api/v1 JSON API over the service layer,
// on loopback, to browsers holding a session opened with a single-use login link.
package uiserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	// maxRequestBody bounds a request body; the largest a route takes is an uploaded client_secret.json.
	maxRequestBody     = 64 << 10
	cookiePrefix       = "addition_session_"
	defaultIdleTimeout = 30 * time.Minute
	defaultCodeTTL     = 5 * time.Minute
)

// requestReadTimeout bounds how long a client may take to send a request; a variable for tests.
var requestReadTimeout = 10 * time.Second

// Config is one UI server. The server never decides who is human: whoever launches it holds its secret and
// hands out login links.
type Config struct {
	// Service is the edges the server's service uses; local files and terminal prompts are always turned off.
	Service service.Deps
	// Host is the IP to listen on (default 127.0.0.1) and Port its port (0 picks one).
	Host string
	Port int
	// AllowHosts are the names, besides loopback and Host, that browsers may use to reach the server.
	AllowHosts []string
	// OnlyHost answers to Host's name alone, so the session cookie is set for no other.
	OnlyHost bool
	// HTTPSProxy says an HTTPS proxy on an AllowHosts name, such as tailscale serve, fronts the server: pages come
	// from https origins and cookies are Secure. Forwarded headers are never trusted either way.
	HTTPSProxy  bool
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
	c.Service.ReadOnly = true
	c.Service.Sync = false
	c.Service.Prompter = nil
	c.Service.Terminal = nil
	c.Service.OpenBrowser = nil
	c.Service.OpenPage = nil
	c.Service.Caller = uiCaller
	return c
}

// Server is the UI's HTTP handler.
type Server struct {
	cfg        Config
	svc        *service.Service
	sessions   *sessions
	hosts      map[string]bool
	proxyNames map[string]bool
	app        http.Handler
	now        func() time.Time
	// instanceID names this launch to a second `addition ui`; cookieName keeps its session apart from other launches'.
	instanceID string
	cookieName string
	// home holds the login pages handed to the browser launcher; empty when the data dir cannot be located.
	home           string
	authorizations *authorizations
	// streams counts the open event streams, each holding a vault watcher, so stopping can wait for them.
	streams     atomic.Int64
	streamsDone sync.WaitGroup
	// calls counts the "Try it" calls in flight; stopping ends when the server does, and ends them.
	calls     sync.WaitGroup
	stopping  context.Context
	stopCalls context.CancelFunc
	// digestKey signs preview digests, so only this launch's preview can issue one.
	digestKey []byte
	// lastCallLogRow reads the newest call-log row's id; tests make it fail.
	lastCallLogRow func(context.Context) (int64, error)
}

// NewServer builds the handler for one launch; secret signs its login codes.
func NewServer(cfg Config, secret []byte) (*Server, error) {
	if len(secret) < 32 {
		return nil, errors.New("the UI session secret must be at least 32 bytes")
	}
	cfg = cfg.withDefaults()
	s := &Server{
		cfg:        cfg,
		svc:        service.New(cfg.Service),
		sessions:   newSessions(secret, cfg.IdleTimeout, cfg.CodeTTL, cfg.Service.Env.Now),
		hosts:      map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true, hostname(cfg.Host): true},
		proxyNames: map[string]bool{},
		now:        cfg.Service.Env.Now,
		instanceID: instanceID(secret),
	}
	s.authorizations = newAuthorizations(s.now)
	s.stopping, s.stopCalls = context.WithCancel(context.Background())
	s.digestKey = make([]byte, sha256.Size)
	_, _ = rand.Read(s.digestKey) // never fails
	s.lastCallLogRow = s.svc.LastCallLogRow
	// Reads never upgrade the vault, so the server does it once now; one that fails shows on the pages.
	_ = s.svc.PrepareVault(context.Background())
	s.cookieName = cookiePrefix + s.instanceID[:12]
	s.home, _ = vault.ResolveHome(cfg.Service.Env)
	for _, h := range cfg.AllowHosts {
		s.hosts[hostname(h)] = true
		s.proxyNames[hostname(h)] = true
	}
	if cfg.OnlyHost {
		s.hosts, s.proxyNames = map[string]bool{hostname(cfg.Host): true}, map[string]bool{}
	}
	assets := cfg.Assets
	if assets == nil {
		assets = embeddedApp()
	}
	s.app = appHandler(assets)
	return s, nil
}

// Close ends the calls in flight and releases what the server's service keeps open between requests.
func (s *Server) Close() {
	s.stopCalls()
	s.svc.Close()
}

// hostname is the canonical name in a Host header or allow-list entry: lower case, without port, brackets or
// trailing dot, and an IP in its compressed form.
func hostname(hostport string) string {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().String()
	}
	return strings.ToLower(host)
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	setSecurityHeaders(w.Header())
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBody)
	// A client slow to send its request is cut off; only an accepted event stream lifts this.
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(requestReadTimeout))
	if !s.hosts[hostname(r.Host)] {
		writeAPIError(w, http.StatusForbidden, "host-not-allowed", "this server answers only on its own address; start addition ui with --allow-host for another name")
		return
	}
	if changesState(r.Method) && !s.allowedOrigin(r) {
		writeAPIError(w, http.StatusForbidden, "origin-not-allowed", "a request that changes something must come from the UI's own page")
		return
	}
	switch {
	case r.URL.Path == "/api/v1/instance" && r.Method == http.MethodGet:
		respond(w, map[string]string{"instance": s.instanceID}, nil)
	case r.URL.Path == "/login":
		s.login(w, r)
	case r.URL.Path == callbackPath || r.URL.Path == callbackAliasPath || r.URL.Path == callbackScriptPath:
		s.oauthCallback(w, r)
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

// allowedOrigin accepts only the page's own origin: the scheme the browser used and the very host and port the
// request came to. Behind --https-proxy that is https on an --allow-host name.
func (s *Server) allowedOrigin(r *http.Request) bool {
	u, err := url.Parse(r.Header.Get("Origin"))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == s.pageScheme(r) && strings.EqualFold(u.Host, r.Host) && s.hosts[hostname(u.Host)]
}

// pageScheme is the scheme the browser used: https over TLS, or behind --https-proxy on an --allow-host name;
// loopback beside the proxy stays plain http, so the local link keeps working.
func (s *Server) pageScheme(r *http.Request) string {
	if r.TLS != nil || (s.cfg.HTTPSProxy && s.proxyNames[hostname(r.Host)]) {
		return "https"
	}
	return "http"
}

// instanceID is a public name for the launch that reveals nothing about its secret.
func instanceID(secret []byte) string {
	sum := sha256.Sum256(append([]byte("addition-ui-instance\x00"), secret...))
	return hex.EncodeToString(sum[:12])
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
	sweepLoginPages(s.home, s.sessions.secret, s.now())
	id, nonce, err := s.sessions.redeem(r.URL.Query().Get("code"))
	if err != nil {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(loginFailedPage))
		return
	}
	removeLoginPage(s.home, s.sessions.secret, nonce)
	http.SetCookie(w, &http.Cookie{
		Name: s.cookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: s.pageScheme(r) == "https",
	})
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

const loginFailedPage = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width">` +
	`<title>Addition</title><p>This login link has expired or was already used.</p>` +
	`<p>Run <code>addition ui</code> in your terminal for a new one.</p>`
