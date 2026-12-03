// Package netserve holds what addition's network listeners share: where they may listen, TLS, connection caps,
// per-client rate limits and which address a request counts against.
package netserve

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ListenOptions are where the server listens. Like `addition ui`, it listens on loopback unless told an IP
// and the names clients use; off loopback it also needs TLS (its own certificate, or PlainHTTP behind a TLS
// proxy or on a network that encrypts, such as a tailnet).
type ListenOptions struct {
	Host       string
	Port       int
	AllowHosts []string
	TLSCert    string
	TLSKey     string
	PlainHTTP  bool
	// MaxConns and MaxConnsPerIP cap open connections, in all and from one address (an IPv6 /64); zero takes the default.
	MaxConns      int
	MaxConnsPerIP int
	// WriteTimeout bounds a request from its headers to its answer's last byte; zero takes a minute.
	WriteTimeout time.Duration
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidHostName accepts an IP or a DNS name made of letter-digit-hyphen labels.
func ValidHostName(h string) bool {
	if net.ParseIP(h) != nil {
		return true
	}
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Normalize checks the options and puts the host in its canonical form.
func (o *ListenOptions) Normalize() error {
	if o.Host == "" {
		o.Host = "127.0.0.1"
	}
	addr, err := netip.ParseAddr(o.Host)
	if err != nil || addr.Zone() != "" {
		return errors.New("--host takes an IP address, such as a tailnet IP; names go in --allow-host")
	}
	addr = addr.Unmap()
	o.Host = addr.String()
	tls := o.TLSCert != "" || o.TLSKey != ""
	switch {
	case addr.IsUnspecified():
		return errors.New("--host must be one address, not every interface")
	case o.Port < 0 || o.Port > 65535:
		return errors.New("--port takes a number from 0 to 65535")
	case tls && (o.TLSCert == "" || o.TLSKey == ""):
		return errors.New("--tls-cert and --tls-key go together")
	case tls && o.PlainHTTP:
		return errors.New("--plain-http and a certificate exclude each other")
	case !addr.IsLoopback() && len(o.AllowHosts) == 0:
		return errors.New("--host off loopback needs --allow-host <name> for each name devices use to reach it")
	case !addr.IsLoopback() && !tls && !o.PlainHTTP:
		return errors.New("off loopback it needs --tls-cert and --tls-key, or --plain-http behind a TLS proxy or on an encrypted network")
	}
	for _, h := range o.AllowHosts {
		if !ValidHostName(h) {
			return errors.New("--allow-host takes a host name or IP without a port, such as box.tailnet.ts.net")
		}
	}
	return nil
}

// Listening is a running server's address.
type Listening struct {
	URL string
}

// Serve listens and serves handler until ctx ends; ready gets the address once the socket is open. The HTTP
// server's own error lines go to errorLog as fixed lines.
func Serve(ctx context.Context, handler http.Handler, errorLog io.Writer, now func() time.Time, o ListenOptions, ready func(Listening)) error {
	if err := o.Normalize(); err != nil {
		return err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if o.TLSCert != "" {
		cert, err := tls.LoadX509KeyPair(o.TLSCert, o.TLSKey)
		if err != nil {
			return errors.New("cannot load the TLS certificate and key")
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(o.Host, strconv.Itoa(o.Port)))
	if err != nil {
		return err
	}
	scheme := "http"
	if o.TLSCert != "" {
		scheme = "https"
	}
	if o.WriteTimeout == 0 {
		o.WriteTimeout = time.Minute
	}
	ln = newLimitListener(ln, o.MaxConns, o.MaxConnsPerIP)
	// HTTP/2 does not hold a request's headers to ReadHeaderTimeout, so a slow peer could keep its connection.
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	hs := &http.Server{Handler: handler, Protocols: protocols, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: o.WriteTimeout,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, TLSConfig: tlsConfig,
		ErrorLog: log.New(&connectionErrors{w: errorLog, now: now}, "", 0)}
	done := make(chan error, 1)
	go func() {
		if scheme == "https" {
			done <- hs.ServeTLS(ln, "", "")
		} else {
			done <- hs.Serve(ln)
		}
	}()
	if ready != nil {
		ready(Listening{URL: scheme + "://" + ln.Addr().String()})
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(shutdown)
		return nil
	}
}

// Connection caps that apply when ListenOptions leaves them zero.
const (
	defaultMaxConns      = 256
	defaultMaxConnsPerIP = 32
)

// limitListener closes a connection past the caps at once, before any TLS or HTTP is read from it.
type limitListener struct {
	net.Listener
	max, perIP int
	mu         sync.Mutex
	open       int
	byIP       map[string]int
}

func newLimitListener(ln net.Listener, max, perIP int) *limitListener {
	if max <= 0 {
		max = defaultMaxConns
	}
	if perIP <= 0 {
		perIP = defaultMaxConnsPerIP
	}
	return &limitListener{Listener: ln, max: max, perIP: perIP, byIP: map[string]int{}}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip, _, _ := net.SplitHostPort(conn.RemoteAddr().String())
		ip = addressGroup(ip)
		l.mu.Lock()
		if l.open >= l.max || l.byIP[ip] >= l.perIP {
			l.mu.Unlock()
			_ = conn.Close()
			continue
		}
		l.open++
		l.byIP[ip]++
		l.mu.Unlock()
		return &limitedConn{Conn: conn, release: func() { l.release(ip) }}, nil
	}
}

func (l *limitListener) release(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.open--
	if l.byIP[ip]--; l.byIP[ip] <= 0 {
		delete(l.byIP, ip)
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// connectionErrors takes the HTTP server's own error lines (failed handshakes, broken requests) and writes one
// fixed line a second in their place: they can carry what a client sent (an ALPN name, a header), so none of
// their text is kept.
type connectionErrors struct {
	w          io.Writer
	now        func() time.Time
	mu         sync.Mutex
	last       time.Time
	suppressed int
}

func (c *connectionErrors) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if !c.last.IsZero() && now.Sub(c.last) < time.Second {
		c.suppressed++
		return len(p), nil
	}
	c.last = now
	_, _ = fmt.Fprintf(c.w, "%s - connection error (+%d not logged)\n", now.UTC().Format(time.RFC3339), c.suppressed)
	c.suppressed = 0
	return len(p), nil
}
