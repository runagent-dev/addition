package cli

import (
	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newDoctorCmd(s *service.Service) *cobra.Command {
	var live bool
	cmd := &cobra.Command{
		Use:   "doctor [--live]",
		Short: "Diagnose the install and say what to run next, as JSON",
		Long: "Check the vault, its master key, the OAuth clients and every connected account, and print one\n" +
			"JSON report: ok, version, home, checks (each with an id, a status of ok, warn, fail or skip, a\n" +
			"summary, and a fix or hint when there is one) and next, the one command to run now (null when\n" +
			"all is well).\n\n" +
			"doctor opens the vault like any other command (it may apply a pending schema upgrade) and makes no\n" +
			"network request unless you pass --live. It never creates a data dir or vault that is missing.\n\n" +
			"With --live, each connected app also gets one cheap authenticated GET through the same path as\n" +
			"`addition call`, so a disabled API or a revoked grant shows up as live:<app>:<alias>. A refresh\n" +
			"and the probe are recorded like any other call. A probe takes up to 15 s per request, plus at most the\n" +
			"token endpoint's own timeout when it has to refresh a token.\n\n" +
			"Exit codes: 0 when ok; 3 when something needs you to act (the report is still on stdout);\n" +
			"1 when addition itself failed.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			rep, err := s.Doctor(cmd.Context(), service.DoctorOptions{Live: live, Notices: cmd.ErrOrStderr()})
			if rep != nil {
				if werr := writeJSON(cmd.OutOrStdout(), rep); werr != nil {
					return werr
				}
			}
			return err
		},
	}
	cmd.Flags().BoolVar(&live, "live", false, "also probe each connected app's API once")
	return cmd
}
