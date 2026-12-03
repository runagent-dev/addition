package service

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/opsearch"
)

// DescribeParam is one parameter of an operation.
type DescribeParam struct {
	Name        string   `json:"name"`
	In          string   `json:"in"`
	Type        string   `json:"type"`
	Required    bool     `json:"required"`
	Default     string   `json:"default,omitempty"`
	Enum        []string `json:"enum,omitempty"`
	Pattern     string   `json:"pattern,omitempty"`
	Description string   `json:"description,omitempty"`
}

// DescribeOutput is one operation in full.
type DescribeOutput struct {
	Op         string                 `json:"op"`
	App        string                 `json:"app"`
	Summary    string                 `json:"summary"`
	Method     string                 `json:"method"`
	Path       string                 `json:"path"`
	Effect     string                 `json:"effect"`
	ScopesAny  []string               `json:"scopes_any_of"`
	Params     []DescribeParam        `json:"params"`
	Body       *catalog.OperationBody `json:"body,omitempty"`
	UploadPath string                 `json:"upload_path,omitempty"`
	Call       string                 `json:"call"`
	Docs       string                 `json:"docs,omitempty"`
}

// Describe shows the operation id names, offline, with the `addition call` that runs it.
func (s *Service) Describe(id string) (DescribeOutput, error) {
	entry, err := s.findOperation(id)
	if err != nil {
		return DescribeOutput{}, err
	}
	return describeEntry(s, entry), nil
}

// DescribeGranted is Describe within the apps a broker client has an account of.
func (s *Service) DescribeGranted(ctx context.Context, g *Grant, id string) (DescribeOutput, error) {
	index, err := s.grantedOperationIndex(ctx, g)
	if err != nil {
		return DescribeOutput{}, err
	}
	entry, err := operationNamed(index, id)
	if err != nil {
		return DescribeOutput{}, err
	}
	return describeEntry(s, entry), nil
}

func (s *Service) findOperation(id string) (opsearch.Entry, error) {
	index, err := s.loadOperationIndex()
	if err != nil {
		return opsearch.Entry{}, err
	}
	return operationNamed(index, id)
}

func operationNamed(index *opsearch.Index, id string) (opsearch.Entry, error) {
	entry, ok := index.Find(id)
	if !ok {
		return opsearch.Entry{}, &Error{Code: "unknown-operation", Exit: ExitUsage, Message: fmt.Sprintf(
			"unknown operation %q; closest: %s; find one with `addition search <words>`",
			id, strings.Join(index.Nearest(id, 3), ", "))}
	}
	return entry, nil
}

func describeEntry(s *Service, e opsearch.Entry) DescribeOutput {
	op := e.Op
	out := DescribeOutput{
		Op: op.ID, App: e.App, Summary: op.Summary, Method: op.Method, Path: op.Path, Effect: string(op.Effect),
		ScopesAny: op.Scopes, Params: []DescribeParam{}, Body: op.Body, UploadPath: op.UploadPath,
		Call: callTemplate(e), Docs: sourceDocs(s, e.App),
	}
	if out.ScopesAny == nil {
		out.ScopesAny = []string{}
	}
	for _, p := range op.Params {
		out.Params = append(out.Params, DescribeParam(p))
	}
	return out
}

func sourceDocs(s *Service, app string) string {
	c, err := s.loadCatalog()
	if err != nil {
		return ""
	}
	if set, ok, err := c.Operations(app); err == nil && ok {
		return set.Source.Docs
	}
	return ""
}

var camelWords = regexp.MustCompile(`([a-z0-9])([A-Z])`)

// callTemplate is the `addition call` that runs e: path values filled from defaults or $PLACEHOLDERS,
// required query parameters spelled out and a --data slot when the operation takes a body.
func callTemplate(e opsearch.Entry) string {
	op := e.Op
	path := op.Path
	for _, p := range op.Params {
		if p.In != "path" {
			continue
		}
		value := p.Default
		if value == "" {
			value = "$" + strings.ToUpper(camelWords.ReplaceAllString(p.Name, "${1}_${2}"))
		}
		path = strings.ReplaceAll(path, "{"+p.Name+"}", value)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "addition call %s -a <alias> %s %q", e.App, op.Method, path)
	for _, p := range op.Params {
		if p.In == "query" && p.Required && p.Default == "" {
			fmt.Fprintf(&b, " --query %s=VALUE", p.Name)
		}
	}
	if op.Body != nil {
		b.WriteString(" --data '<json>'")
	}
	return b.String()
}
