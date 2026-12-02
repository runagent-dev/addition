package service

import (
	"cmp"
	"slices"
)

// ToolListing is one curated tool.
type ToolListing struct {
	Provider    string `json:"provider"`
	Command     string `json:"command"`
	Tool        string `json:"tool"`
	CLIName     string `json:"cli_name"`
	Description string `json:"description"`
	Method      string `json:"method"`
	Path        string `json:"path"`
	Effect      string `json:"effect"`
}

// Tools lists the curated tools, only provider's when it is set.
func (s *Service) Tools(provider string) ([]ToolListing, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	if _, ok := c.Provider(provider); provider != "" && !ok {
		return nil, usageError("unknown provider (see `addition providers`)")
	}
	rows := []ToolListing{}
	for _, tk := range c.Toolkits() {
		if provider != "" && tk.Provider != provider {
			continue
		}
		for _, t := range tk.Tools {
			rows = append(rows, ToolListing{
				Provider: tk.Provider, Command: tk.Command, Tool: t.ID, CLIName: t.CLIName(),
				Description: t.Description, Method: t.Method, Path: t.Path, Effect: string(t.Effect),
			})
		}
	}
	slices.SortFunc(rows, func(a, b ToolListing) int {
		return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.Tool, b.Tool))
	})
	return rows, nil
}
