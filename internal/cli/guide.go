package cli

import (
	"io"

	"github.com/spf13/cobra"

	"github.com/runagent-dev/addition/internal/service"
)

func newGuideCmd(s *service.Service) *cobra.Command {
	var asJSON bool
	cmd := &cobra.Command{
		Use:   "guide [topic]",
		Short: "Print the built-in manual for agents, as Markdown",
		Long: "Print addition's own documentation, taken from this binary: it needs no network and reads no vault.\n\n" +
			"This is the one command that prints Markdown on stdout instead of JSON, because it is documentation.\n\n" +
			"  addition guide              the overview and the list of topics\n" +
			"  addition guide <topic>      one topic, for example connect, call, errors or gmail\n" +
			"  addition guide all          every topic in one document\n" +
			"  addition guide --json       the topics as {\"topics\":[{\"id\",\"summary\",\"command\"}]}, for programs\n\n" +
			"An unknown topic exits 2 and lists the valid ones.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if asJSON && len(args) > 0 {
				return usageError("--json lists the topics and takes no topic argument")
			}
			return printGuide(cmd.OutOrStdout(), s, args, asJSON)
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "list the topics as JSON instead of printing the overview")
	return cmd
}

func printGuide(w io.Writer, s *service.Service, args []string, asJSON bool) error {
	if asJSON {
		topics, err := s.GuideTopics()
		if err != nil {
			return err
		}
		return writeJSON(w, map[string]any{"topics": topics})
	}
	var text string
	var err error
	if len(args) == 0 {
		text, err = s.GuideIndex()
	} else {
		text, err = s.GuideTopic(args[0])
	}
	if err != nil {
		return err
	}
	_, err = io.WriteString(w, text)
	return err
}
