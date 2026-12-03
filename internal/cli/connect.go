package cli

import (
	"context"
	"io"
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newConnectCmd(s *service.Service, d deps, target *remoteTarget) *cobra.Command {
	var f service.ConnectOptions
	var complete, tokenEnv string
	var tokenStdin bool
	cmd := &cobra.Command{
		Use:   "connect <app> --as <alias> [--no-browser | --token-stdin | --token-env NAME]",
		Short: "Connect one app's account through OAuth or with a token",
		Long: "Connect an account of one app, such as gmail, google-drive or google-chat (see `addition providers`).\n" +
			"Each app is its own connection: it asks only for its own scopes and can be removed on its own.\n" +
			"The same alias may be used in several apps. The app is a provider id or toolkit command\n" +
			"(drive or google-drive).\n\n" +
			"An app is connected with OAuth, with a token you create yourself (an API key or personal access\n" +
			"token), or either; `addition providers` lists each app's auth_methods and auth_type, the method\n" +
			"used when you name none. --method oauth2 or --method api_key picks one; --token-stdin and\n" +
			"--token-env imply api_key, and --no-browser implies oauth2.\n\n" +
			"With a token, addition reads it from standard input (--token-stdin, one line), from the environment\n" +
			"variable you name (--token-env NAME), or, at a terminal, from a prompt that does not echo. The token\n" +
			"is never accepted as a flag value, where `ps` would show it. addition checks it with one request\n" +
			"to the app's identity endpoint before storing anything; a token the app refuses is not stored (exit 3,\n" +
			"invalid-token). A token never expires or refreshes: when it is rejected, run connect again.\n" +
			"  echo \"$TOKEN\" | addition connect github --as me --token-stdin\n" +
			"  addition connect github --as me --token-env GITHUB_TOKEN\n\n" +
			"For OAuth, addition opens the consent screen in your browser and waits up to 5 minutes for\n" +
			"the redirect to a listener on 127.0.0.1.\n\n" +
			"Headless or over SSH, use two steps:\n" +
			"  addition connect gmail --as work --no-browser\n" +
			"      prints JSON with authorize_url; open it on any device and approve. The browser then\n" +
			"      lands on http://127.0.0.1:<port>/callback?code=…&state=…, a page that fails to load;\n" +
			"      copy the full URL from the address bar.\n" +
			"  addition connect --complete '<that URL>'\n" +
			"      finishes the connection. Each authorization works once, for 10 minutes.\n\n" +
			"Reconnecting an alias asks for the union of the scopes already granted and the app's own,\n" +
			"and stores what the provider actually granted.\n\n" +
			"On a machine that uses a broker, connect runs there, if the client's grant includes it: reconnect a\n" +
			"granted account, or add <client>--<alias> when allowed. OAuth then takes --no-browser and --complete.\n" +
			"Aliases containing -- are kept for those and cannot be created otherwise.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if complete != "" {
				if len(args) > 0 || f.Alias != "" || f.NoBrowser || f.Method != "" || tokenStdin || tokenEnv != "" {
					return usageError("--complete takes only the redirect URL")
				}
				if target.broker != nil {
					return target.broker.CompleteConnect(cmd.Context(), complete, cmd.OutOrStdout(), cmd.ErrOrStderr())
				}
				result, err := s.CompleteConnect(cmd.Context(), complete)
				return printConnected(cmd, result, err)
			}
			if len(args) != 1 {
				return usageError("connect needs an app, e.g. `addition connect gmail --as work`")
			}
			if f.Alias == "" {
				return usageError("connect needs --as <alias>")
			}
			f.App, f.Notices = args[0], cmd.ErrOrStderr()
			f.TokenFlagsConflict = tokenStdin && tokenEnv != ""
			f.Token = tokenSource(d, tokenStdin, tokenEnv, cmd.InOrStdin())
			if target.broker != nil {
				return target.broker.Connect(cmd.Context(), f, cmd.OutOrStdout())
			}
			out, err := s.Connect(cmd.Context(), f)
			if out.Pending != nil {
				return writeJSON(cmd.OutOrStdout(), out.Pending)
			}
			return printConnected(cmd, out.Result, err)
		},
	}
	cmd.Flags().StringVar(&f.Alias, "as", "", "alias for the account, e.g. work")
	cmd.Flags().BoolVar(&f.NoBrowser, "no-browser", false, "print the authorize URL and finish later with --complete")
	cmd.Flags().StringVar(&complete, "complete", "", "finish a --no-browser connect with the URL the browser landed on")
	cmd.Flags().StringVar(&f.Method, "method", "", "connect with oauth2 or api_key instead of the app's default")
	cmd.Flags().BoolVar(&tokenStdin, "token-stdin", false, "read an API token from one line of standard input")
	cmd.Flags().StringVar(&tokenEnv, "token-env", "", "read an API token from the environment variable `NAME`")
	return cmd
}

// printConnected prints a stored account, even one that comes with an error about withheld scopes.
func printConnected(cmd *cobra.Command, result *service.ConnectResult, err error) error {
	if result != nil {
		if werr := writeJSON(cmd.OutOrStdout(), result); werr != nil {
			return werr
		}
	}
	return err
}

// tokenSource reads the token from standard input or the named environment variable; nil when neither is asked for.
func tokenSource(d deps, fromStdin bool, envName string, stdin io.Reader) service.TokenSource {
	switch {
	case fromStdin:
		return func(ctx context.Context) (string, error) { return service.ReadTokenLine(ctx, stdin) }
	case envName != "":
		return func(context.Context) (string, error) {
			value, set := d.lookupEnv(envName)
			if !set {
				return "", &Error{Code: "token-env-unset", Exit: ExitUsage, Message: "the environment variable named by --token-env is not set"}
			}
			return strings.TrimSpace(value), nil
		}
	}
	return nil
}
