package cli

import (
	"os"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newClientCmd(s *service.Service) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "client",
		Short: "Manage your own OAuth clients",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newClientAddCmd(s), newClientListCmd(s))
	return cmd
}

func newClientAddCmd(s *service.Service) *cobra.Command {
	var file string
	cmd := &cobra.Command{
		Use:   "add <provider> --file client_secret.json",
		Short: "Store an OAuth client downloaded from the provider's console",
		Long: "Store the OAuth client addition uses to connect accounts of <provider>.\n" +
			"For Google, create an OAuth client of type \"Desktop app\" in the Google Cloud console\n" +
			"and pass the JSON file it downloads. The secret is sealed in the vault; re-adding replaces it.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			added, err := s.AddClient(cmd.Context(), args[0], service.ClientFile{Name: file, Read: func() ([]byte, error) { return os.ReadFile(file) }})
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), added)
		},
	}
	cmd.Flags().StringVar(&file, "file", "", "the client_secret*.json file downloaded from the provider")
	_ = cmd.MarkFlagRequired("file")
	return cmd
}

func newClientListCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "list",
		Short: "List stored OAuth clients as JSON, without their secrets",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rows, err := s.ListClients(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), rows)
		},
	}
}
