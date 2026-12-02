package cli

import (
	"strconv"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

// humanOnly runs a command only for a person at a terminal: the call log holds everything agents sent and received.
func humanOnly(s *service.Service, run func(cmd *cobra.Command, args []string) error) func(*cobra.Command, []string) error {
	return func(cmd *cobra.Command, args []string) error {
		if err := s.RequireHuman("addition log"); err != nil {
			return err
		}
		return run(cmd, args)
	}
}

func newLogCmd(s *service.Service) *cobra.Command {
	var f service.LogFilter
	var since, until string
	var follow bool
	cmd := &cobra.Command{
		Use:   "log [--app <app>] [--account <app:alias>] [--status <404|4xx|outcome>] [--since <time>] [--until <time>] [--agent <name>] [--limit <n>] [--follow]",
		Short: "Show every call agents made, newest first (human only)",
		Long: "List the calls in the call log, newest first, as a JSON array. Each call's outcome is finished (a response\n" +
			"arrived; see status), failed (no usable response), refused (addition did not send it) or incomplete (the\n" +
			"process died first). --follow prints new events as JSON lines until interrupted. claimed_agent is what\n" +
			"ADDITION_AGENT said, which the caller chooses. Needs a person at a terminal.",
		Args: cobra.NoArgs,
		RunE: humanOnly(s, func(cmd *cobra.Command, _ []string) error {
			var err error
			if since != "" {
				if f.Since, err = service.ParseLogTime("--since", since); err != nil {
					return err
				}
			}
			if until != "" {
				if f.Until, err = service.ParseLogTime("--until", until); err != nil {
					return err
				}
			}
			if follow {
				return s.FollowCallLog(cmd.Context(), f, func(e service.LoggedEvent) error { return writeJSON(cmd.OutOrStdout(), e) })
			}
			calls, err := s.CallLog(cmd.Context(), f)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), calls)
		}),
	}
	flags := cmd.Flags()
	flags.StringVar(&f.App, "app", "", "only calls to this app")
	flags.StringVar(&f.Account, "account", "", "only calls with this account (app:alias or alias)")
	flags.StringVar(&f.Status, "status", "", "an HTTP status (404), a class (4xx), or finished, failed, refused, incomplete")
	flags.StringVar(&since, "since", "", "only calls started at or after this time (RFC 3339 or a date)")
	flags.StringVar(&until, "until", "", "only calls started at or before this time (RFC 3339 or a date)")
	flags.StringVar(&f.Agent, "agent", "", "only calls whose ADDITION_AGENT claimed this name")
	flags.IntVar(&f.Limit, "limit", 0, "list at most this many calls (default 50)")
	flags.BoolVar(&follow, "follow", false, "print new events as they are logged, until interrupted")
	cmd.AddCommand(newLogShowCmd(s), newLogVerifyCmd(s), newLogRetentionCmd(s), newLogPurgeCmd(s), newLogExportCmd(s))
	return cmd
}

func newLogShowCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "show <call-id>",
		Short: "Print one call's whole request and response (human only)",
		Args:  cobra.ExactArgs(1),
		RunE: humanOnly(s, func(cmd *cobra.Command, args []string) error {
			call, err := s.ShowCall(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), call)
		}),
	}
}

func newLogVerifyCmd(s *service.Service) *cobra.Command {
	return &cobra.Command{
		Use:   "verify",
		Short: "Check the call log's hash chain for changed, removed or reordered rows (human only)",
		Args:  cobra.NoArgs,
		RunE: humanOnly(s, func(cmd *cobra.Command, _ []string) error {
			result, err := s.VerifyCallLog(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), result)
		}),
	}
}

func newLogRetentionCmd(s *service.Service) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "retention",
		Short: "Print how many days calls are kept (human only)",
		Args:  cobra.NoArgs,
		RunE: humanOnly(s, func(cmd *cobra.Command, _ []string) error {
			retention, err := s.CallLogRetention(cmd.Context())
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), retention)
		}),
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "set <days>",
		Short: "Keep calls for this many days and remove older ones now (human only)",
		Args:  cobra.ExactArgs(1),
		RunE: humanOnly(s, func(cmd *cobra.Command, args []string) error {
			days, err := strconv.Atoi(args[0])
			if err != nil {
				return usageError("retention set takes a whole number of days")
			}
			retention, err := s.SetCallLogRetention(cmd.Context(), days)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), retention)
		}),
	})
	return cmd
}

func newLogPurgeCmd(s *service.Service) *cobra.Command {
	var before string
	cmd := &cobra.Command{
		Use:   "purge --before <time>",
		Short: "Remove the calls logged before a time; the chain still verifies (human only)",
		Args:  cobra.NoArgs,
		RunE: humanOnly(s, func(cmd *cobra.Command, _ []string) error {
			cutoff, err := service.ParseLogTime("--before", before)
			if err != nil {
				return err
			}
			purged, err := s.PurgeCallLog(cmd.Context(), cutoff)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), purged)
		}),
	}
	cmd.Flags().StringVar(&before, "before", "", "remove calls logged before this time (RFC 3339 or a date)")
	_ = cmd.MarkFlagRequired("before")
	return cmd
}

func newLogExportCmd(s *service.Service) *cobra.Command {
	var o service.LogExportOptions
	cmd := &cobra.Command{
		Use:   "export -o <file.jsonl> [--force]",
		Short: "Write every logged event, in plaintext, to a private file (human only)",
		Long: "Write every event in the call log, oldest first, with its request and response opened, as JSON lines\n" +
			"to a new 0600 file. The file holds what agents sent and received in plaintext (never a token); it is\n" +
			"yours to keep private. Needs a person at a terminal.",
		Args: cobra.NoArgs,
		RunE: humanOnly(s, func(cmd *cobra.Command, _ []string) error {
			summary, err := s.ExportCallLog(cmd.Context(), o)
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), summary)
		}),
	}
	cmd.Flags().StringVarP(&o.Output, "output", "o", "", "the file to write")
	cmd.Flags().BoolVar(&o.Force, "force", false, "replace the file if it exists")
	_ = cmd.MarkFlagRequired("output")
	return cmd
}
