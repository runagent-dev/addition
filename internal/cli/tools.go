package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newToolsCmd(s *service.Service) *cobra.Command {
	var provider string
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "List curated tools as JSON",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rows, err := s.Tools(provider)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), rows)
		},
	}
	cmd.Flags().StringVar(&provider, "provider", "", "only list tools for this provider id")
	return cmd
}
