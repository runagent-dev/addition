package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newDescribeCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "describe <op>",
		Short: "Show one API operation in full, with the `addition call` to run it, as JSON",
		Long: "Show everything needed to call an operation found by `addition search`: method and path, parameters, request body fields,\n" +
			"the scopes that allow it (any one of them is enough, see `scopes_any_of`) and a `call` template. Offline: no vault, no account.\n\n" +
			"  addition describe gmail.users.messages.send\n\n" +
			"An unknown id exits 2 and names the closest operations.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			out, err := s.Describe(args[0])
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
}
