package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/brokerserve"
	"github.com/runagent-dev/addition/internal/netserve"
	"github.com/runagent-dev/addition/internal/runlock"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
)

// serveLock keeps one `addition serve` per data dir.
const serveLock = "serve.lock"

// brokerUIHost is the web UI's name and the one name clients may not use: browsers send a cookie to every port
// of its host, so a shared name would hand the UI session to the device listener or a proxy beside it.
const brokerUIHost = "::1"

func isBrokerUIHost(host string) bool {
	addr, err := netip.ParseAddr(host)
	return err == nil && addr == netip.IPv6Loopback()
}

type serveOptions struct {
	listen         string
	publicURL      string
	network        netserve.ListenOptions
	clientIPHeader string
	uiPort         int
}

func newServeCmd(s *service.Service, d deps) *cobra.Command {
	var o serveOptions
	cmd := &cobra.Command{
		Use:   "serve --public-url <url> [--listen <ip:port>] [--allow-host <name>] [--tls-cert <file> --tls-key <file> | --plain-http]",
		Short: "Run a broker: thin clients you pair call your accounts here and never hold a token (human only)",
		Long: "Listens for the clients paired with `addition serve invite`. Their calls run on this machine, with its\n" +
			"tokens, allow-lists and call log; a client reaches only call, search, describe and `accounts list/show/check`\n" +
			"for the accounts in its grant, and `connect` if its invite allowed it. Every request and response is sealed\n" +
			"and signed between the client's key and this broker's, on top of HTTPS, so a TLS proxy in front learns no\n" +
			"account or content.\n\n" +
			"--public-url is how clients reach it: https://… (behind `tailscale serve` or your TLS), or http on\n" +
			"loopback. It listens on 127.0.0.1:8788 by default. Off loopback it needs --tls-cert/--tls-key, or\n" +
			"--plain-http behind a TLS proxy or on an encrypted network.\n\n" +
			"The web UI (activity, accounts, settings) runs beside it on http://[::1] only, a name clients may not use,\n" +
			"so its session cookie never reaches the device listener; stop any `addition ui` first. Its single-use link\n" +
			"goes to this terminal. Needs a person at a terminal. Ctrl-C stops it.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runServe(cmd.Context(), s, d, o, cmd.ErrOrStderr()) },
	}
	flags := cmd.Flags()
	flags.StringVar(&o.listen, "listen", "127.0.0.1:8788", "the IP and port to listen on for clients")
	flags.StringVar(&o.publicURL, "public-url", "", "the address clients use (default: the loopback listen address)")
	flags.StringArrayVar(&o.network.AllowHosts, "allow-host", nil, "another name clients may use to reach the broker (repeatable)")
	flags.StringVar(&o.network.TLSCert, "tls-cert", "", "a PEM certificate to serve HTTPS with")
	flags.StringVar(&o.network.TLSKey, "tls-key", "", "the certificate's PEM private key")
	flags.BoolVar(&o.network.PlainHTTP, "plain-http", false, "serve plain HTTP off loopback, behind a TLS proxy or on an encrypted network")
	flags.StringVar(&o.clientIPHeader, "client-ip-header", "", "a header the reverse proxy in front sets to the client address (default: trust none)")
	flags.IntVar(&o.uiPort, "ui-port", 0, "the loopback port of the web UI (default: any free port)")
	cmd.AddCommand(newServeInviteCmd(s), newServeClientsCmd(s))
	return cmd
}

// normalize checks the addresses and adds the names the broker answers to.
func (o *serveOptions) normalize() error {
	host, portText, err := net.SplitHostPort(o.listen)
	port, portErr := strconv.Atoi(portText)
	if err != nil || portErr != nil {
		return usageError("--listen takes an IP and a port, such as 127.0.0.1:8788")
	}
	o.network.Host, o.network.Port = host, port
	o.network.WriteTimeout = brokerserve.ListenWriteTimeout
	addr, addrErr := netip.ParseAddr(host)
	if o.publicURL == "" {
		if addrErr != nil || !addr.Unmap().IsLoopback() {
			return usageError("--public-url <url> says how clients reach a broker that does not listen on loopback")
		}
	} else {
		if o.publicURL, err = brokerchan.CheckURL(o.publicURL); err != nil {
			return usageError("--public-url: " + err.Error())
		}
		u, err := url.Parse(o.publicURL)
		if err != nil {
			return usageError("--public-url cannot be read")
		}
		if !slices.Contains(o.network.AllowHosts, u.Hostname()) {
			o.network.AllowHosts = append(o.network.AllowHosts, u.Hostname())
		}
	}
	if err := o.network.Normalize(); err != nil {
		return usageError(strings.NewReplacer("--host", "--listen", "--port", "--listen's port").Replace(err.Error()))
	}
	if isBrokerUIHost(o.network.Host) || slices.ContainsFunc(o.network.AllowHosts, isBrokerUIHost) {
		return usageError("[::1] is where the web UI answers, so clients cannot use it; use 127.0.0.1 or another name")
	}
	return nil
}

// lockedWriter lets the listener's goroutines share stderr.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func runServe(ctx context.Context, s *service.Service, d deps, o serveOptions, stderr io.Writer) error {
	if err := s.RequireHuman("addition serve"); err != nil {
		return err
	}
	if err := o.normalize(); err != nil {
		return err
	}
	tty, closeTTY, err := d.terminal()
	if err != nil {
		return err
	}
	defer closeTTY()
	if err := s.PrepareBroker(ctx, ""); err != nil {
		return err
	}
	home, err := s.PrepareDataDir()
	if err != nil {
		return err
	}
	lock, err := runlock.TryLock(filepath.Join(home, serveLock))
	if errors.Is(err, runlock.ErrLocked) {
		return &Error{Code: "serve-running", Exit: ExitUsage, Message: "`addition serve` already runs for this vault"}
	}
	if err != nil {
		return &Error{Code: "internal", Exit: ExitInternal, Message: "cannot take the serve lock in the data dir"}
	}
	defer runlock.Unlock(lock)
	broker, err := d.service().OpenBroker(ctx)
	if err != nil {
		return err
	}
	defer broker.Close()
	ui, stopUI, err := startBrokerUI(ctx, d, o.uiPort)
	if err != nil {
		return err
	}
	defer stopUI()

	logs := &lockedWriter{w: stderr}
	handler := brokerserve.New(brokerserve.Config{Broker: broker, Now: d.env.Now, Log: logs,
		AllowHosts: append([]string{o.network.Host}, o.network.AllowHosts...), ClientIPHeader: o.clientIPHeader})
	defer handler.Close() // before the broker's vault closes: a started call and its refresh are settled first
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	context.AfterFunc(ctx, handler.Stop)
	var readyErr error
	err = netserve.Serve(ctx, handler, logs, d.env.Now, o.network, func(l netserve.Listening) {
		public := o.publicURL
		if public == "" {
			public = l.URL
		}
		if readyErr = s.PrepareBroker(ctx, public); readyErr != nil {
			stop()
			return
		}
		_, _ = fmt.Fprintf(tty, "addition serve is listening on %s; clients reach it at %s\n"+
			"Pair one with `addition serve invite --allow <app>:<alias>` in another terminal.\n%sPress Ctrl-C to stop.\n",
			l.URL, public, ui)
		if d.brokerReady != nil {
			d.brokerReady(l.URL)
		}
	})
	switch {
	case readyErr != nil:
		return readyErr
	case err != nil:
		return &Error{Code: "internal", Exit: ExitInternal, Message: "serve stopped: " + err.Error()}
	}
	return nil
}

var errUIRunning = &Error{Code: "ui-running", Exit: ExitUsage, Message: "stop the `addition ui` running for this vault, then " +
	"start serve again: serve runs the UI itself, on a name the device listener cannot share"}

// startBrokerUI runs the web UI on loopback beside the broker and returns what to tell the person about it.
func startBrokerUI(ctx context.Context, d deps, port int) (string, func(), error) {
	cfg := uiserver.Config{Service: d.serviceDeps(), Host: brokerUIHost, OnlyHost: true, Port: port}
	if !d.hasIPv6Loopback(ctx) {
		release, err := uiserver.Reserve(cfg)
		if errors.Is(err, uiserver.ErrRunning) {
			return "", nil, errUIRunning
		}
		if err != nil {
			return "", nil, err
		}
		return "The web UI is off: it needs the IPv6 loopback [::1], which this machine does not have.\n", release, nil
	}
	inst, err := uiserver.Launch(ctx, cfg)
	if err != nil {
		return "", nil, err
	}
	if !inst.Owned() {
		inst.Close()
		return "", nil, errUIRunning
	}
	login, err := inst.NewLogin()
	if err != nil {
		inst.Close()
		return "", nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = inst.Serve(ctx)
	}()
	text := fmt.Sprintf("Activity, accounts and settings, on this machine only (the link works once, for 5 minutes):\n\n  %s\n\n", login.URL)
	return text, func() {
		cancel()
		<-done
	}, nil
}

func (d deps) hasIPv6Loopback(ctx context.Context) bool {
	if d.ipv6Loopback != nil {
		return d.ipv6Loopback(ctx)
	}
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", net.JoinHostPort(brokerUIHost, "0"))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func newServeInviteCmd(s *service.Service) *cobra.Command {
	var o service.BrokerInviteOptions
	cmd := &cobra.Command{
		Use:   "invite --allow <app>:<alias>... [--name <n>] [--connect [--connect-new]] [--unattended [--expires 15m] [--reusable]]",
		Short: "Let one new client use chosen accounts (human only)",
		Long: "Shows a one-time code, valid 15 minutes, and waits. On the client run `addition remote login` and type it;\n" +
			"both screens then show the same words, and the client is let in only when you type yes here. --allow names\n" +
			"each account it may use; an account removed and created again is not covered.\n\n" +
			"--unattended is for a runner with no terminal, such as CI. No words are compared: running it here is the\n" +
			"confirmation, and it prints the client's identity, a secret, to set as ADDITION_REMOTE. By default it is\n" +
			"good for one operation within 15 minutes. --reusable and --expires (up to 2160h) widen that.\n\n" +
			"--connect also lets the client reconnect the --allow accounts. --connect-new, which needs --connect and\n" +
			"--name, lets it add accounts named <name>--<alias>, which join its grant. Neither is on by default.\n" +
			"--unattended --connect needs --reusable.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if cmd.Flags().Changed("expires") && o.Expires == 0 {
				return usageError("--expires takes from 1m to 2160h (90 days)")
			}
			res, err := s.BrokerInvite(cmd.Context(), o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	flags := cmd.Flags()
	flags.StringArrayVar(&o.Allow, "allow", nil, "an account the client may use, <app>:<alias> (repeatable)")
	flags.StringVar(&o.Name, "name", "", "what to call the client")
	flags.BoolVar(&o.Unattended, "unattended", false, "make a client identity now, for a runner with no terminal")
	flags.DurationVar(&o.Expires, "expires", 0, "how long an unattended identity lasts (default 15m)")
	flags.BoolVar(&o.Reusable, "reusable", false, "let an unattended identity be used more than once")
	flags.BoolVar(&o.Connect, "connect", false, "let the client reconnect the accounts it is allowed")
	flags.BoolVar(&o.ConnectNew, "connect-new", false, "let the client add accounts named <name>--<alias> (needs --connect and --name)")
	return cmd
}

func newServeClientsCmd(s *service.Service) *cobra.Command {
	list := func(cmd *cobra.Command, _ []string) error {
		rows, err := s.BrokerClients(cmd.Context())
		if err != nil {
			return err
		}
		return writeJSON(cmd.OutOrStdout(), rows)
	}
	cmd := &cobra.Command{Use: "clients", Short: "List and remove the broker's clients", Args: noArgs, RunE: list}
	cmd.AddCommand(
		&cobra.Command{Use: "list", Short: "List the broker's clients as JSON", Args: noArgs, RunE: list},
		&cobra.Command{
			Use: "remove <name|id>", Short: "End a client's access at once (human only)", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				res, err := s.BrokerRemoveClient(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				return writeJSON(cmd.OutOrStdout(), res)
			},
		},
	)
	return cmd
}
