package cli

import (
	"context"
	"fmt"
	"net"
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
)

type uiOptions struct {
	host       string
	port       int
	allowHosts []string
}

func newUICmd(s *service.Service, d deps) *cobra.Command {
	o := uiOptions{host: "127.0.0.1"}
	cmd := &cobra.Command{
		Use:   "ui [--port <n>] [--host <ip> --allow-host <name>]",
		Short: "Open the web UI over your vault in a browser (human only)",
		Long: "Start the local web UI on 127.0.0.1 and open it in your browser. The login link goes only to your\n" +
			"terminal; it works once, for 5 minutes, and the session ends after 30 minutes idle. A second `addition ui`\n" +
			"finds the running one and gives you a new link to it. Ctrl-C stops the UI.\n\n" +
			"From another device, forward the port over SSH or use `tailscale serve` (pass --allow-host with the name\n" +
			"the browser uses), or listen on a tailnet IP with --host <ip> --allow-host <name>. Needs a person at a\n" +
			"terminal; `addition` with no arguments at a terminal does the same.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runUI(cmd.Context(), s, d, o) },
	}
	flags := cmd.Flags()
	flags.StringVar(&o.host, "host", o.host, "the IP to listen on; anything but loopback needs --allow-host")
	flags.IntVar(&o.port, "port", 0, "the port to listen on (default: any free port)")
	flags.StringArrayVar(&o.allowHosts, "allow-host", nil, "a name browsers may use to reach the UI, such as a tailnet name (repeatable)")
	return cmd
}

func (o uiOptions) validate() error {
	ip := net.ParseIP(o.host)
	switch {
	case ip == nil:
		return usageError("--host takes an IP address, such as a tailnet IP; names go in --allow-host")
	case ip.IsUnspecified():
		return usageError("--host must be one address, not every interface")
	case !ip.IsLoopback() && len(o.allowHosts) == 0:
		return usageError("--host off loopback needs --allow-host <name> for each name browsers use to reach it")
	case o.port < 0 || o.port > 65535:
		return usageError("--port takes a number from 0 to 65535")
	}
	for _, h := range o.allowHosts {
		if h == "" || strings.ContainsAny(h, "/ \t@") {
			return usageError("--allow-host takes a host name, such as box.tailnet.ts.net")
		}
	}
	return nil
}

// runUI starts the UI, or finds the one running, and gives its login link to the person at the terminal only.
func runUI(ctx context.Context, s *service.Service, d deps, o uiOptions) error {
	if err := s.RequireHuman("addition ui"); err != nil {
		return err
	}
	if err := o.validate(); err != nil {
		return err
	}
	tty, closeTTY, err := d.terminal()
	if err != nil {
		return err
	}
	defer closeTTY()
	inst, err := uiserver.Launch(ctx, uiserver.Config{Service: d.serviceDeps(), Host: o.host, Port: o.port, AllowHosts: o.allowHosts})
	if err != nil {
		return err
	}
	defer inst.Close()
	link, err := inst.LoginURL()
	if err != nil {
		return &Error{Code: "ui-unavailable", Exit: ExitInternal, Message: "cannot make a login link"}
	}
	status := "addition ui is running"
	if !inst.Owned() {
		status = "addition ui is already running"
	}
	_, _ = fmt.Fprintf(tty, "%s. Open this link in your browser; it works once, for 5 minutes:\n\n  %s\n\n"+
		"From another device (SSH forwarding, tailscale serve), open the same /login?code=… path on the forwarded address.\n",
		status, link)
	if inst.Owned() {
		_, _ = fmt.Fprintln(tty, "Press Ctrl-C to stop.")
	}
	if d.openBrowser != nil {
		d.openBrowser(link)
	}
	if err := inst.Serve(ctx); err != nil {
		return &Error{Code: "ui-unavailable", Exit: ExitInternal, Message: "the UI server stopped unexpectedly"}
	}
	return nil
}
