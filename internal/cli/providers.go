package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newProvidersCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "providers",
		Short: "List known providers as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rows, err := s.Providers()
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), rows)
		},
	}
}
