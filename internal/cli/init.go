package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

func newInitCmd(s *service.Service) *cobra.Command {
	var opts vault.InitOptions
	cmd := &cobra.Command{
		Use:   "init",
		Short: "Create the local vault and its master key",
		Long: "Create the data dir, the vault database and a master key stored in the OS keychain.\n" +
			"With --key-file the key goes to $ADDITION_HOME/master.key (mode 0600) instead; with\n" +
			"ADDITION_MASTER_KEY set, that key is used. The vault records its source and later unlocks\n" +
			"only from it, unless ADDITION_MASTER_KEY is set. Re-running never replaces a key and\n" +
			"reports the recorded key_source, even when ADDITION_MASTER_KEY unlocked the vault.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := s.Init(cmd.Context(), opts)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().BoolVar(&opts.KeyFile, "key-file", false, "keep the master key in a 0600 file instead of the OS keychain (not on Windows)")
	return cmd
}
