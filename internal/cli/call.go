package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/service"
)

func newCallCmd(s *service.Service) *cobra.Command {
	var f service.CallOptions
	cmd := &cobra.Command{
		Use:   "call <app> [-a <alias>] <METHOD> <path> [--query k=v]... [--data @file.json|-|'<json>'] [-H 'Name: value']... [-o file] [--force]",
		Short: "Call an app's API with a connected account's token",
		Long: "Send one authenticated request to an app's API and print the response body.\n\n" +
			"<app> is a provider id or toolkit command, e.g. gmail, drive (google-drive) or google-chat:\n" +
			"addition call google-chat -a work GET /v1/spaces\n\n" +
			"<path> is absolute from the app's API host (/calendar/v3/calendars/primary/events) or an https URL\n" +
			"on one of the app's allowed hosts, and its path must start with one of the app's allowed prefixes\n" +
			"(api.allowed_hosts and api.allowed_path_prefixes in its YAML; path-not-allowed otherwise). Nothing is\n" +
			"sent to any other host or route, so an app's token never reaches another app's API.\n" +
			"addition sets Authorization itself, refreshes an expiring token first, renews it\n" +
			"once on a 401, and waits out 429 responses. Redirects are never followed.\n\n" +
			"A 2xx text or JSON body goes to stdout verbatim. A binary body needs -o <file>, which writes it\n" +
			"privately and prints {status, content_type, bytes, path}; an existing file needs --force.\n" +
			"For any other status the upstream body goes to stdout and a JSON envelope on stderr carries\n" +
			"code upstream-error and the status. Exit codes: 4 for a 4xx or 3xx, 5 for a 5xx or the network,\n" +
			"3 when the account must be reconnected. A response that repeats the access token is withheld\n" +
			"(credential-echo, exit 5), and so is one with any content coding\n" +
			"(unsupported-encoding).\n\n" +
			"-a is optional when the app has one account connected or a default is set.",
		Args: cobra.ArbitraryArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) > 0 && isMethod(args[0]) {
				return s.AppRequired(cmd.Context())
			}
			if len(args) != 3 {
				return usageError(callForm)
			}
			f.App, f.Method, f.Path = args[0], args[1], args[2]
			f.DataSet = cmd.Flags().Changed("data")
			f.Stdin, f.Notices = cmd.InOrStdin(), cmd.ErrOrStderr()
			saved, err := s.Call(cmd.Context(), f, cmd.OutOrStdout())
			if err != nil || saved == nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), saved)
		},
	}
	flags := cmd.Flags()
	flags.StringVarP(&f.Account, "account", "a", "", "alias of the account to use")
	flags.StringArrayVar(&f.Query, "query", nil, "query parameter k=v; repeatable")
	flags.StringVar(&f.Data, "data", "", "request body: @file, - for stdin, or the body itself")
	flags.StringArrayVarP(&f.Headers, "header", "H", nil, "extra request header 'Name: value'; repeatable")
	flags.StringVarP(&f.Output, "output", "o", "", "write a 2xx response body to this file")
	flags.BoolVar(&f.Force, "force", false, "let -o replace an existing file")
	return cmd
}

const callForm = "call needs <app> <METHOD> <path>, e.g. `addition call gmail GET /gmail/v1/users/me/profile`"

func isMethod(arg string) bool {
	_, err := proxy.ParseMethod(arg)
	return err == nil
}
