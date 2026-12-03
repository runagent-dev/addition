package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/service"
)

func newAccountsCmd(s *service.Service, target *remoteTarget) *cobra.Command {
	list := func(cmd *cobra.Command, _ []string) error {
		if target.broker != nil {
			return target.run(cmd, brokerchan.OpAccountsList, nil)
		}
		rows, err := s.ListAccounts(cmd.Context())
		if err != nil {
			return err
		}
		return writeJSON(cmd.OutOrStdout(), rows)
	}
	cmd := &cobra.Command{
		Use:   "accounts",
		Short: "List, inspect, check and remove connected accounts",
		Args:  cobra.NoArgs,
		RunE:  list,
	}
	cmd.AddCommand(
		&cobra.Command{
			Use: "list", Short: "List connected accounts as JSON", Args: cobra.NoArgs,
			RunE: list,
		},
		&cobra.Command{
			Use: "show <app>:<alias>", Short: "Show one account as JSON", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				if target.broker != nil {
					return target.run(cmd, brokerchan.OpAccountsShow, brokerchan.RefArgs{Ref: args[0]})
				}
				row, err := s.ShowAccount(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				return writeJSON(cmd.OutOrStdout(), row)
			},
		},
		&cobra.Command{
			Use: "default <app>:<alias>", Short: "Use this account when a call names none for its app", Args: cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				def, err := s.SetDefaultAccount(cmd.Context(), args[0])
				if err != nil {
					return err
				}
				return writeJSON(cmd.OutOrStdout(), def)
			},
		},
		newAccountsRemoveCmd(s),
		newAccountsCheckCmd(s, target),
	)
	return cmd
}

func newAccountsRemoveCmd(s *service.Service) *cobra.Command {
	var o service.RemoveOptions
	cmd := &cobra.Command{
		Use:   "remove <app>:<alias> [--revoke [--and-siblings]]",
		Short: "Delete an account and its tokens from the vault",
		Long: "Delete the account and its tokens from the vault. That is all it does by default: nothing is sent\n" +
			"to the provider, and no other account is touched.\n\n" +
			"With --revoke, first ask the provider to revoke the token; that is best effort, and the account\n" +
			"is removed locally either way. Where the provider revokes a whole grant (Google does: every token\n" +
			"the same user got through the same OAuth client, so Gmail, Drive, Calendar and the other apps of\n" +
			"that user stop working), addition refuses with revoke-affects-other-apps, naming the other accounts,\n" +
			"unless you add --and-siblings: then it revokes once and marks those accounts needs-reauth, in the\n" +
			"same step as the removal, so their next call asks you to reconnect them.\n" +
			"The result lists them in also_invalidated. To drop one app without affecting the others, omit --revoke.",
		Args: cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := s.RemoveAccount(cmd.Context(), args[0], o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), res)
		},
	}
	cmd.Flags().BoolVar(&o.Revoke, "revoke", false, "revoke the token at the provider before deleting it locally")
	cmd.Flags().BoolVar(&o.AndSiblings, "and-siblings", false, "with --revoke, also invalidate the other accounts the provider's revocation reaches")
	return cmd
}

// newAuthCmd is the deprecated `addition auth check`, hidden from help and running `addition accounts check`.
func newAuthCmd(s *service.Service, target *remoteTarget) *cobra.Command {
	cmd := &cobra.Command{
		Use:    "auth",
		Short:  "Deprecated: use `addition accounts check`",
		Hidden: true,
		Args:   cobra.NoArgs,
		RunE:   func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	cmd.AddCommand(newAccountsCheckCmd(s, target))
	return cmd
}

func newAccountsCheckCmd(s *service.Service, target *remoteTarget) *cobra.Command {
	var live bool
	check := &cobra.Command{
		Use:   "check [<app>:<alias>] [--live]",
		Short: "Report each account's token and scope status as JSON",
		Long: "Report, from the vault alone, whether each account has tokens, whether the access token\n" +
			"has expired, and whether its granted scopes cover its app's (scopes_ready, missing_scopes).\n" +
			"It does not call the provider.\n\n" +
			"With --live, also refresh an expiring token and ask the provider's identity endpoint whether\n" +
			"the token works: each row gains live (true or false) and live_reason, a short code such as\n" +
			"ok, needs-reauth, token-rejected or network. A refresh is recorded like any other.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if target.broker != nil {
				return target.run(cmd, brokerchan.OpAccountsCheck, brokerchan.CheckArgs{Refs: args, Live: live})
			}
			rows, err := s.CheckAccounts(cmd.Context(), service.CheckOptions{Refs: args, Live: live})
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), rows)
		},
	}
	check.Flags().BoolVar(&live, "live", false, "verify each token with the provider")
	return check
}
