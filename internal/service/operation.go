package service

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/proxy"
)

// OperationInput is a form's values for one operation: parameter values by name, and the JSON body as text.
type OperationInput struct {
	Params map[string][]string
	Body   string
}

// OperationRequest is the `addition call` an OperationInput makes; Query holds its k=v pairs.
type OperationRequest struct {
	Op     string
	App    string
	Effect string
	Method string
	Path   string
	Query  []string
	Body   string
}

// Changes reports an operation that writes to or deletes from the account.
func (r OperationRequest) Changes() bool { return r.Effect != string(catalog.EffectRead) }

// OperationRequest builds the request for operation id. A param named in {} is consumed by the path, encoded so it
// cannot change the route; the others go to the query. Messages name params, never their values.
func (s *Service) OperationRequest(id string, in OperationInput) (OperationRequest, error) {
	entry, err := s.findOperation(id)
	if err != nil {
		return OperationRequest{}, err
	}
	op := entry.Op
	if err := checkParamNames(op, in.Params); err != nil {
		return OperationRequest{}, err
	}
	out := OperationRequest{Op: op.ID, App: entry.App, Effect: string(op.Effect), Method: op.Method, Path: op.Path}
	for _, p := range op.Params {
		values, err := paramValues(p, in.Params[p.Name])
		if err != nil {
			return OperationRequest{}, err
		}
		if p.In != "path" {
			for _, v := range values {
				out.Query = append(out.Query, p.Name+"="+v)
			}
			continue
		}
		if len(values) == 0 {
			return OperationRequest{}, missingParam(p)
		}
		segment, err := pathValue(p, values[0])
		if err != nil {
			return OperationRequest{}, err
		}
		out.Path = strings.ReplaceAll(out.Path, "{"+p.Name+"}", segment)
	}
	if err := s.checkRoute(entry.App, op, out.Path); err != nil {
		return OperationRequest{}, err
	}
	out.Body, err = operationBody(op, in.Body)
	return out, err
}

func (s *Service) checkRoute(app string, op catalog.Operation, path string) error {
	c, err := s.loadCatalog()
	if err != nil {
		return err
	}
	set, _, err := c.Operations(app)
	if err != nil {
		return err
	}
	return checkRoute(op, path, set.Operations)
}

func badParams(format string, args ...any) *Error {
	return usageError(fmt.Sprintf(format, args...))
}

func missingParam(p catalog.OperationParam) *Error {
	return badParams("missing required parameter %s", p.Name)
}

func checkParamNames(op catalog.Operation, given map[string][]string) error {
	var names []string
	for _, p := range op.Params {
		names = append(names, p.Name)
	}
	for name := range given {
		if !slices.Contains(names, name) {
			return badParams("the operation takes only these parameters: %s", strings.Join(names, ", "))
		}
	}
	return nil
}

// paramValues drops empty values, falls back to a required param's default and checks each value's type.
func paramValues(p catalog.OperationParam, given []string) ([]string, error) {
	values := slices.DeleteFunc(slices.Clone(given), func(v string) bool { return v == "" })
	switch {
	case len(values) == 0 && p.Required && p.Default != "":
		return []string{p.Default}, nil
	case len(values) == 0 && p.Required:
		return nil, missingParam(p)
	case len(values) > 1 && !strings.HasSuffix(p.Type, "[]"):
		return nil, badParams("parameter %s takes one value", p.Name)
	}
	for _, v := range values {
		if err := checkValue(p, v); err != nil {
			return nil, err
		}
	}
	return values, nil
}

var integerValue = regexp.MustCompile(`^-?[0-9]+$`)

func checkValue(p catalog.OperationParam, v string) error {
	if len(p.Enum) > 0 && !slices.Contains(p.Enum, v) {
		return badParams("parameter %s takes one of %s", p.Name, strings.Join(p.Enum, ", "))
	}
	switch strings.TrimSuffix(p.Type, "[]") {
	case "boolean":
		if v != "true" && v != "false" {
			return badParams("parameter %s takes true or false", p.Name)
		}
	case "integer":
		if !integerValue.MatchString(v) {
			return badParams("parameter %s takes a whole number", p.Name)
		}
	case "number":
		if _, err := strconv.ParseFloat(v, 64); err != nil {
			return badParams("parameter %s takes a number", p.Name)
		}
	}
	return nil
}

// pathValue encodes everything but unreserved characters; only a param whose pattern spans segments keeps its slashes.
func pathValue(p catalog.OperationParam, value string) (string, error) {
	if p.Pattern != "" {
		pattern, err := regexp.Compile("^(?:" + p.Pattern + ")$")
		if err != nil || !pattern.MatchString(value) {
			return "", badParams("parameter %s must match %s", p.Name, p.Pattern)
		}
	}
	segments := []string{value}
	if spansSegments(p.Pattern) {
		segments = strings.Split(value, "/")
	}
	for i, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", badParams("parameter %s cannot hold an empty, . or .. path segment", p.Name)
		}
		segments[i] = strings.ReplaceAll(url.QueryEscape(segment), "+", "%20")
	}
	return strings.Join(segments, "/"), nil
}

// spansSegments reports a pattern such as ^spaces/[^/]+$ or ^.*$, whose values are several path segments.
func spansSegments(pattern string) bool {
	return strings.Contains(pattern, ".*") || strings.Contains(strings.ReplaceAll(pattern, "[^/]", ""), "/")
}

func operationBody(op catalog.Operation, body string) (string, error) {
	switch {
	case strings.TrimSpace(body) == "":
		return "", nil
	case op.Body == nil:
		return "", &Error{Code: "bad-data", Exit: ExitUsage, Message: "this operation takes no request body"}
	case !json.Valid([]byte(body)):
		return "", &Error{Code: "bad-data", Exit: ExitUsage, Message: "the body is not valid JSON"}
	}
	return body, nil
}

// TargetURL is the URL a call to app would request, refused as the call would refuse it.
func (s *Service) TargetURL(app, path string, query []string) (string, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return "", err
	}
	provider, err := ResolveApp(c, app)
	if err != nil {
		return "", err
	}
	target, err := proxy.ResolveURL(provider.API, path, query)
	if err == nil {
		err = proxy.CheckTarget(provider.API, target, s.d.LoopbackProviders)
	}
	if err != nil {
		return "", requestFailure(err)
	}
	return target.String(), nil
}
