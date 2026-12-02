package cli

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
)

type uiOptions struct {
	host       string
	port       int
	allowHosts []string
	httpsProxy bool
}

func newUICmd(s *service.Service, d deps) *cobra.Command {
	o := uiOptions{host: "127.0.0.1"}
	cmd := &cobra.Command{
		Use:   "ui [--port <n>] [--host <ip>] [--allow-host <name>] [--https-proxy]",
		Short: "Open the web UI over your vault in a browser (human only)",
		Long: "Start the local web UI on 127.0.0.1 and open it in your browser. The login link goes only to your\n" +
			"terminal; it works once, for 5 minutes, and the session ends after 30 minutes idle. A second `addition ui`\n" +
			"finds the running one and gives you a new link to it. Ctrl-C stops the UI.\n\n" +
			"From another device, forward the port over SSH, or listen on a tailnet IP with --host <ip> --allow-host <name>.\n" +
			"Behind `tailscale serve` (HTTPS on your tailnet name), run `addition ui --port <n> --allow-host <name>\n" +
			"--https-proxy` and `tailscale serve --bg <n>`: the page is then served over https only, with a Secure cookie.\n" +
			"Needs a person at a terminal; `addition` with no arguments at a terminal does the same.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error { return runUI(cmd.Context(), s, d, o) },
	}
	flags := cmd.Flags()
	flags.StringVar(&o.host, "host", o.host, "the IP to listen on; anything but loopback needs --allow-host")
	flags.IntVar(&o.port, "port", 0, "the port to listen on (default: any free port)")
	flags.StringArrayVar(&o.allowHosts, "allow-host", nil, "a name browsers may use to reach the UI, such as a tailnet name (repeatable)")
	flags.BoolVar(&o.httpsProxy, "https-proxy", false, "an HTTPS proxy such as tailscale serve fronts the UI on the --allow-host names")
	return cmd
}

// normalize checks the flags and puts the host in its canonical form.
func (o *uiOptions) normalize() error {
	addr, err := netip.ParseAddr(o.host)
	if err == nil {
		o.host = addr.Unmap().String()
	}
	ip := net.ParseIP(o.host)
	switch {
	case err != nil || addr.Zone() != "":
		return usageError("--host takes an IP address, such as a tailnet IP; names go in --allow-host")
	case ip.IsUnspecified():
		return usageError("--host must be one address, not every interface")
	case !ip.IsLoopback() && len(o.allowHosts) == 0:
		return usageError("--host off loopback needs --allow-host <name> for each name browsers use to reach it")
	case o.httpsProxy && len(o.allowHosts) == 0:
		return usageError("--https-proxy needs --allow-host <name> for the name the proxy serves")
	case o.port < 0 || o.port > 65535:
		return usageError("--port takes a number from 0 to 65535")
	}
	for _, h := range o.allowHosts {
		if !validHostName(h) {
			return usageError("--allow-host takes a host name or IP without a port, such as box.tailnet.ts.net")
		}
	}
	return nil
}

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validHostName accepts an IP or a DNS name made of letter-digit-hyphen labels.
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

// runUI starts the UI, or finds the one running, and gives its login link to the person at the terminal only.
func runUI(ctx context.Context, s *service.Service, d deps, o uiOptions) error {
	if err := s.RequireHuman("addition ui"); err != nil {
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
	inst, err := uiserver.Launch(ctx, uiserver.Config{Service: d.serviceDeps(), Host: o.host, Port: o.port, AllowHosts: o.allowHosts, HTTPSProxy: o.httpsProxy})
	if err != nil {
		return err
	}
	defer inst.Close()
	login, err := inst.NewLogin()
	if err != nil {
		return err
	}
	status, stop := "addition ui is running", "Press Ctrl-C to stop.\n"
	if !inst.Owned() {
		status, stop = "addition ui is already running", ""
		if inst.IgnoredSettings() {
			status += " with its own settings (--host, --port, --allow-host, --https-proxy given here are not used; stop it to change them)"
		}
	}
	if _, err := fmt.Fprintf(tty, "%s. Open this link in your browser; it works once, for 5 minutes:\n\n  %s\n\n"+
		"From another device (SSH forwarding, tailscale serve), open the same /login?code=… path on the forwarded address.\n%s",
		status, login.URL, stop); err != nil {
		return &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "cannot show the login link on the terminal; addition ui stopped"}
	}
	if login.Page == "" {
		_, _ = fmt.Fprintln(tty, "No browser is opened for a plain-http address on the network; open the link yourself.")
	} else if d.openBrowser != nil {
		d.openBrowser(login.Page)
	}
	if err := inst.Serve(ctx); err != nil {
		return &Error{Code: "ui-unavailable", Exit: ExitInternal, Message: "the UI server stopped unexpectedly"}
	}
	return nil
}
