package cli

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/service"
)

func newSearchCmd(s *service.Service, target *remoteTarget) *cobra.Command {
	var app, effect string
	limit := service.DefaultSearchLimit
	cmd := &cobra.Command{
		Use:   "search [what you want to do]",
		Short: "Find API operations by plain-language query, as JSON",
		Long: "Search every operation the apps' own API descriptions list, offline: it reads no vault and needs no account.\n\n" +
			"  addition search send an email\n" +
			"  addition search events --app google-calendar --effect read\n" +
			"  addition search                  # no query: list the apps and how many operations each has\n\n" +
			"Each result names the operation (`op`), what it does, whether it reads, writes or deletes (`effect`), its method and\n" +
			"path, and the `describe` command that shows everything needed to call it. Run `addition describe <op>`, then `addition call`.",
		RunE: func(cmd *cobra.Command, args []string) error {
			if target.broker != nil {
				return target.run(cmd, brokerchan.OpSearch,
					brokerchan.SearchArgs{Query: strings.Join(args, " "), App: app, Effect: effect, Limit: limit})
			}
			out, err := s.Search(service.SearchOptions{Query: strings.Join(args, " "), App: app, Effect: effect, Limit: limit})
			if err != nil {
				return err
			}
			return writeJSON(cmd.OutOrStdout(), out)
		},
	}
	f := cmd.Flags()
	f.StringVar(&app, "app", "", "only operations of this app (see `addition search` with no query)")
	f.StringVar(&effect, "effect", "", "only read, write or destructive operations")
	f.IntVar(&limit, "limit", service.DefaultSearchLimit, fmt.Sprintf("most results to return (1-%d)", service.MaxSearchLimit))
	return cmd
}
