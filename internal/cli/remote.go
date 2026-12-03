package cli

import (
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

// What a command does on a machine that uses a broker; one not listed here is refused there.
const (
	staysLocal = "local"
	forwarded  = "forwarded"
)

var onThinClient = map[string]string{
	"": staysLocal, "help": staysLocal, "version": staysLocal, "guide": staysLocal, "providers": staysLocal, "tools": staysLocal,
	"init": staysLocal, "mailbox": staysLocal, "mailbox serve": staysLocal, "auth": staysLocal,
	"remote": staysLocal, "remote login": staysLocal, "remote logout": staysLocal,
	"call": forwarded, "connect": forwarded, "search": forwarded, "describe": forwarded, "auth check": forwarded,
	"accounts": forwarded, "accounts list": forwarded, "accounts show": forwarded, "accounts check": forwarded,
}

var diagnosesVault = map[string]bool{"doctor": true, "ui": true}

// remoteTarget is the broker this run's forwarded command goes to; nil runs it here.
type remoteTarget struct{ broker *service.Remote }

// route decides, before a command runs, whether it runs here, on the broker, or not at all.
func (t *remoteTarget) route(cmd *cobra.Command, s *service.Service) error {
	path := strings.TrimSpace(strings.TrimPrefix(cmd.CommandPath(), cmd.Root().Name()))
	kind := onThinClient[path]
	if kind == staysLocal {
		return nil
	}
	broker, err := s.Remote(cmd.Context())
	if err != nil {
		// A vault that cannot be inspected is what these two exist to report.
		if code := asError(err).Code; diagnosesVault[path] && code != "remote-ambiguous" && code != "invalid-remote" {
			return nil
		}
		return err
	}
	if broker == nil {
		return nil
	}
	if kind != forwarded {
		return &Error{Code: "remote-logged-in", Exit: ExitUsage, Message: "this machine uses a broker and holds no accounts: only " +
			"`call`, `connect`, `search`, `describe` and `accounts list/show/check` run there; `addition remote logout` ends that"}
	}
	t.broker = broker
	return nil
}

// run forwards a command that only prints.
func (t *remoteTarget) run(cmd *cobra.Command, op string, args any) error {
	return t.broker.Run(cmd.Context(), op, args, cmd.OutOrStdout(), cmd.ErrOrStderr())
}

func newRemoteCmd(s *service.Service) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "remote",
		Short: "Use the accounts of a broker (`addition serve`) without holding any token here",
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	var o service.LoginOptions
	login := &cobra.Command{
		Use:   "login [--key-file]",
		Short: "Pair this machine with a broker, typing its invite code (human only)",
		Long: "Type the code `addition serve invite` showed on the broker, check both screens show the same words, then\n" +
			"confirm on the broker. This machine then runs `call`, `search`, `describe` and `accounts list/show/check`\n" +
			"there, for the accounts granted, and `connect` if the invite allowed it; every other command about accounts\n" +
			"is refused until `remote logout`. It\n" +
			"needs a data dir with no accounts, OAuth client or sync group, and creates the vault if there is none.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := s.RemoteLogin(cmd.Context(), o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	login.Flags().BoolVar(&o.KeyFile, "key-file", false, "when creating the vault, keep its master key in a file")
	var local bool
	logout := &cobra.Command{
		Use:   "logout [--local]",
		Short: "End this client's access at the broker and forget its key",
		Long: "Tell the broker to remove this client, then delete the login here. The login is deleted only on the\n" +
			"broker's signed answer: if it cannot be reached, or the request is refused (also when the client was\n" +
			"already removed there), it is kept. --local forgets it without asking the broker; check there with\n" +
			"`addition serve clients list` and remove the client if it is still there.",
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := s.RemoteLogout(cmd.Context(), local)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	logout.Flags().BoolVar(&local, "local", false, "forget the stored login without asking the broker")
	cmd.AddCommand(login, logout)
	return cmd
}
