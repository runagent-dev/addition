package mailboxserve

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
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
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validHostName(h string) bool {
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
		return errors.New("off loopback the mailbox needs --tls-cert and --tls-key, or --plain-http behind a TLS proxy or on an encrypted network")
	}
	for _, h := range o.AllowHosts {
		if !validHostName(h) {
			return errors.New("--allow-host takes a host name or IP without a port, such as box.tailnet.ts.net")
		}
	}
	return nil
}

// Listening is a running server's address.
type Listening struct {
	URL string
}

// Serve listens and serves until ctx ends; ready gets the address once the socket is open.
func Serve(ctx context.Context, srv *Server, o ListenOptions, ready func(Listening)) error {
	if err := o.Normalize(); err != nil {
		return err
	}
	srv.allowHost(o.Host)
	for _, h := range o.AllowHosts {
		srv.allowHost(strings.TrimSuffix(h, "."))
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
	hs := &http.Server{Handler: srv, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: time.Minute, WriteTimeout: time.Minute,
		IdleTimeout: 2 * time.Minute, MaxHeaderBytes: 16 << 10, TLSConfig: tlsConfig}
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
