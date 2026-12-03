package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/service"
)

func newMailboxCmd(s *service.Service, d deps) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "mailbox",
		Short: "Run a sync mailbox on this machine for your other devices",
		Args:  noArgs,
	}
	cmd.AddCommand(newMailboxServeCmd(s, d))
	return cmd
}

type mailboxServeOptions struct {
	dir            string
	listen         mailboxserve.ListenOptions
	clientIPHeader string
}

func newMailboxServeCmd(s *service.Service, d deps) *cobra.Command {
	var o mailboxServeOptions
	cmd := &cobra.Command{
		Use:   "serve --dir <path> [--host <ip>] [--port <n>] [--allow-host <name>] [--tls-cert <file> --tls-key <file> | --plain-http]",
		Short: "Serve a sync mailbox that stores your devices' sealed blobs and can read none of them",
		Long: "Stores sync groups' blobs under --dir, with the folder mailbox's durability rules. It prints a one-time\n" +
			"setup code on its terminal (or, with none, into <dir>/setup-code, 0600): `addition sync init` or\n" +
			"`addition sync move` with this mailbox asks for it. After that every request is signed by a device of\n" +
			"the group, its recovery key, or an invite the primary registered; a removed device can still read the\n" +
			"membership chain, so it learns it was removed, and nothing else. It never logs a blob.\n\n" +
			"It listens on 127.0.0.1. Off loopback it needs --allow-host for each name devices use, and either\n" +
			"--tls-cert/--tls-key or --plain-http behind a TLS proxy (tailscale serve) or on an encrypted network.\n" +
			"Keep the mailbox on a machine other than your only device: it can be the last copy after a loss.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runMailboxServe(cmd, s, d, o) },
	}
	flags := cmd.Flags()
	flags.StringVar(&o.dir, "dir", "", "where to keep the blobs (created if missing; never inside the data dir)")
	flags.StringVar(&o.listen.Host, "host", "127.0.0.1", "the IP to listen on; anything but loopback needs --allow-host and TLS")
	flags.IntVar(&o.listen.Port, "port", 8789, "the port to listen on")
	flags.StringArrayVar(&o.listen.AllowHosts, "allow-host", nil, "a name devices use to reach the mailbox (repeatable)")
	flags.StringVar(&o.listen.TLSCert, "tls-cert", "", "a PEM certificate to serve HTTPS with")
	flags.StringVar(&o.listen.TLSKey, "tls-key", "", "the certificate's PEM private key")
	flags.BoolVar(&o.listen.PlainHTTP, "plain-http", false, "serve plain HTTP off loopback, behind a TLS proxy or on an encrypted network")
	flags.StringVar(&o.clientIPHeader, "client-ip-header", "", "a header the reverse proxy in front sets to the client address, for per-client limits (default: trust none)")
	return cmd
}

func runMailboxServe(cmd *cobra.Command, s *service.Service, d deps, o mailboxServeOptions) error {
	if o.dir == "" {
		return usageError("name the directory to keep the blobs in with --dir <path>")
	}
	if err := o.listen.Normalize(); err != nil {
		return usageError(err.Error())
	}
	if err := s.CheckMailboxDir(o.dir); err != nil {
		return err
	}
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: o.dir, Now: d.env.Now, Log: cmd.ErrOrStderr(), AllowHosts: o.listen.AllowHosts, ClientIPHeader: o.clientIPHeader})
	if err != nil {
		return &Error{Code: "internal", Exit: ExitInternal, Message: "mailbox serve cannot start: " + err.Error()}
	}
	defer srv.Close()
	code, err := srv.NewSetupCode()
	if err != nil {
		return err
	}
	tell, err := setupCodeDestination(d, o.dir, cmd.ErrOrStderr())
	if err != nil {
		return err
	}
	ready := func(l mailboxserve.Listening) {
		tell(fmt.Sprintf("addition mailbox serve is listening on %s\nSetup code (one use, for `addition sync init` or `sync move` with this mailbox, valid %s):\n\n    %s\n\n",
			l.URL, mailboxserve.SetupLifetime, code))
	}
	if err := mailboxserve.Serve(cmd.Context(), srv, o.listen, ready); err != nil {
		return &Error{Code: "internal", Exit: ExitInternal, Message: "mailbox serve stopped: " + err.Error()}
	}
	return nil
}

// setupCodeDestination is where the setup code goes: the terminal, or, with none, a 0600 file in the
// mailbox directory whose path goes to stderr. It never reaches stdout or a log line.
func setupCodeDestination(d deps, dir string, stderr io.Writer) (func(string), error) {
	if tty, closeTTY, err := d.terminal(); err == nil {
		return func(text string) { _, _ = fmt.Fprint(tty, text); closeTTY() }, nil
	}
	file := filepath.Join(dir, "setup-code")
	return func(text string) {
		_ = os.Remove(file)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			_, _ = fmt.Fprintln(stderr, "no terminal and cannot write the setup code file; restart at a terminal")
			return
		}
		_, _ = fmt.Fprintln(stderr, "no terminal: the setup code is in "+file)
	}, nil
}
