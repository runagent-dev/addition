package service

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/opsearch"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	DefaultSearchLimit = 8
	MaxSearchLimit     = 25
)

// SearchResult is one operation a search found.
type SearchResult struct {
	Op       string   `json:"op"`
	App      string   `json:"app"`
	Summary  string   `json:"summary"`
	Effect   string   `json:"effect"`
	Method   string   `json:"method"`
	Path     string   `json:"path"`
	Required []string `json:"required"`
	Describe string   `json:"describe"`
}

// AppCount is how many operations an app has, by effect.
type AppCount struct {
	App        string         `json:"app"`
	Operations int            `json:"operations"`
	Effects    map[string]int `json:"effects"`
}

// SearchOutput is a search's results, or with no query the apps to search.
type SearchOutput struct {
	Query     string         `json:"query"`
	Total     int            `json:"total"`
	Results   []SearchResult `json:"results"`
	Truncated bool           `json:"truncated"`
	Narrow    string         `json:"narrow,omitempty"`
	Apps      []AppCount     `json:"apps,omitempty"`
	Next      string         `json:"next"`
}

// SearchOptions are a plain-language query and the filters of `search`.
type SearchOptions struct {
	Query  string
	App    string
	Effect string
	Limit  int
}

// Search finds operations matching o.Query, offline; an empty query lists the apps instead.
func (s *Service) Search(o SearchOptions) (SearchOutput, error) {
	index, err := s.loadOperationIndex()
	if err != nil {
		return SearchOutput{}, err
	}
	return searchIndex(index, o)
}

func searchIndex(index *opsearch.Index, o SearchOptions) (SearchOutput, error) {
	opt, err := searchOptions(index, o.App, o.Effect, o.Limit)
	if err != nil {
		return SearchOutput{}, err
	}
	return runSearch(index, o.Query, opt), nil
}

// SearchGranted is Search over the operations of the apps a broker client has an account of.
func (s *Service) SearchGranted(ctx context.Context, g *Grant, o SearchOptions) (SearchOutput, error) {
	index, err := s.grantedOperationIndex(ctx, g)
	if err != nil {
		return SearchOutput{}, err
	}
	return searchIndex(index, o)
}

// grantedOperationIndex indexes catalog data alone; the grant only chooses which apps, and nothing syncs.
func (s *Service) grantedOperationIndex(ctx context.Context, g *Grant) (*opsearch.Index, error) {
	a, err := s.openReadingSession(ctx)
	if err != nil {
		return nil, err
	}
	defer a.store.Close()
	accts, err := a.granted(ctx, g)
	if err != nil {
		return nil, err
	}
	return s.operationIndex(func(app string) bool {
		return slices.ContainsFunc(accts, func(acct vault.Account) bool { return acct.Provider == app })
	})
}

func searchOptions(index *opsearch.Index, app, effect string, limit int) (opsearch.Options, error) {
	if limit < 1 || limit > MaxSearchLimit {
		return opsearch.Options{}, usageError(fmt.Sprintf("--limit must be between 1 and %d", MaxSearchLimit))
	}
	if effect != "" && !slices.Contains([]string{"read", "write", "destructive"}, effect) {
		return opsearch.Options{}, usageError(fmt.Sprintf("--effect %q must be read, write or destructive", effect))
	}
	if app != "" && !slices.ContainsFunc(index.Apps(), func(a opsearch.AppSummary) bool { return a.App == app }) {
		return opsearch.Options{}, usageError(fmt.Sprintf("unknown app %q; apps with operations: %s", app, strings.Join(appNames(index), ", ")))
	}
	return opsearch.Options{App: app, Effect: catalog.Effect(effect), Limit: limit}, nil
}

func runSearch(index *opsearch.Index, query string, opt opsearch.Options) SearchOutput {
	out := SearchOutput{Query: query, Results: []SearchResult{}}
	if strings.TrimSpace(query) == "" {
		out.Apps = AppCounts(index)
		out.Next = "addition search <what you want to do> [--app <app>]"
		return out
	}
	hits, total := index.Search(query, opt)
	out.Total = total
	for _, h := range hits {
		out.Results = append(out.Results, SearchResult{
			Op: h.Op.ID, App: h.App, Summary: h.Op.Summary, Effect: string(h.Op.Effect), Method: h.Op.Method,
			Path: h.Op.Path, Required: requiredParams(h.Op), Describe: "addition describe " + h.Op.ID,
		})
	}
	out.Truncated = total > len(hits)
	switch {
	case len(hits) == 0:
		out.Apps = AppCounts(index)
		out.Next = "addition search <other words> [--app <app>]"
	case out.Truncated:
		out.Narrow = "more matches exist: narrow with --app or --effect, add words, or raise --limit"
		out.Next = out.Results[0].Describe
	default:
		out.Next = out.Results[0].Describe
	}
	return out
}

// requiredParams lists the parameters a caller must supply: required and without a default.
func requiredParams(op catalog.Operation) []string {
	names := []string{}
	for _, p := range op.Params {
		if p.Required && p.Default == "" {
			names = append(names, p.Name)
		}
	}
	return names
}

func AppCounts(index *opsearch.Index) []AppCount {
	var out []AppCount
	for _, a := range index.Apps() {
		effects := map[string]int{}
		for e, n := range a.Effects {
			effects[string(e)] = n
		}
		out = append(out, AppCount{App: a.App, Operations: a.Operations, Effects: effects})
	}
	return out
}

func appNames(index *opsearch.Index) []string {
	var names []string
	for _, a := range index.Apps() {
		names = append(names, a.App)
	}
	return names
}

func (s *Service) loadOperationIndex() (*opsearch.Index, error) {
	return s.operationIndex(func(string) bool { return true })
}

func (s *Service) operationIndex(includes func(app string) bool) (*opsearch.Index, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	var sets []*catalog.OperationSet
	for _, id := range c.OperationProviders() {
		if !includes(id) {
			continue
		}
		set, _, err := c.Operations(id)
		if err != nil {
			return nil, &Error{Code: "catalog", Message: err.Error(), Exit: ExitInternal}
		}
		sets = append(sets, set)
	}
	return opsearch.New(sets), nil
}
