package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newVaultCmd(s *service.Service) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "vault",
		Short: "Move the vault between machines as a passphrase-sealed bundle",
		Args:  cobra.NoArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newVaultExportCmd(s), newVaultImportCmd(s))
	return cmd
}

func newVaultExportCmd(s *service.Service) *cobra.Command {
	var o service.ExportOptions
	cmd := &cobra.Command{
		Use:   "export -o <file|-> [--only app:alias,...] [--clients-only] [--passphrase] [--force]",
		Short: "Write the OAuth clients and accounts to a passphrase-sealed bundle (human only)",
		Long: "Seal the OAuth clients, accounts and their credentials into one file, for `addition vault import`\n" +
			"on another machine or after a reinstall. A random passphrase is shown once on the terminal;\n" +
			"--passphrase asks for your own instead. Accounts whose refresh token rotates are skipped: connect\n" +
			"them again where you import. Needs a person at a terminal.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			summary, err := s.ExportVault(cmd.Context(), o, cmd.OutOrStdout())
			if err != nil || summary == nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), summary)
		},
	}
	cmd.Flags().StringVarP(&o.Output, "output", "o", "", "the bundle file to write, or - for stdout")
	cmd.Flags().StringSliceVar(&o.Only, "only", nil, "export only these accounts (app:alias, comma-separated) and the clients they need")
	cmd.Flags().BoolVar(&o.ClientsOnly, "clients-only", false, "export the OAuth clients and no account")
	cmd.Flags().BoolVar(&o.Choose, "passphrase", false, "type your own random passphrase instead of getting a generated one (never a phrase or quotation)")
	cmd.Flags().BoolVar(&o.Force, "force", false, "replace the file if it exists")
	_ = cmd.MarkFlagRequired("output")
	cmd.MarkFlagsMutuallyExclusive("only", "clients-only")
	return cmd
}

func newVaultImportCmd(s *service.Service) *cobra.Command {
	var o service.ImportOptions
	cmd := &cobra.Command{
		Use:   "import <file> [--skip-existing | --replace] [--key-file]",
		Short: "Load a bundle made by `addition vault export` (human only)",
		Long: "Open a bundle with its passphrase and add its OAuth clients and accounts to this vault, creating the\n" +
			"vault first if there is none (--key-file as for `addition init`). Nothing is written if any account\n" +
			"or client clashes, unless --skip-existing (keep what is here) or --replace (take the bundle's).\n" +
			"Needs a person at a terminal.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			summary, err := s.ImportVault(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), summary)
		},
	}
	cmd.Flags().BoolVar(&o.SkipExisting, "skip-existing", false, "keep accounts and clients already here, and skip the bundle's")
	cmd.Flags().BoolVar(&o.Replace, "replace", false, "replace accounts and clients already here with the bundle's")
	cmd.Flags().BoolVar(&o.KeyFile, "key-file", false, "when this creates the vault, keep its master key in a 0600 file, as init --key-file does")
	cmd.MarkFlagsMutuallyExclusive("skip-existing", "replace")
	return cmd
}
