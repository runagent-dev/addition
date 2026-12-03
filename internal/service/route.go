package service

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/catalog"
)

// valueSpan is the part of a path a route's template takes as the value of one param.
type valueSpan struct {
	param    string
	from, to int
}

// valuesIn matches path against op's template, a patterned param only as its pattern allows.
func valuesIn(op catalog.Operation, path string) ([]valueSpan, bool) {
	var names []string
	expression, done := "^", 0
	for i, at := range pathParam.FindAllStringIndex(op.Path, -1) {
		name, value := op.Path[at[0]+1:at[1]-1], "[^/]+"
		if n := slices.IndexFunc(op.Params, func(p catalog.OperationParam) bool { return p.Name == name }); n >= 0 && op.Params[n].Pattern != "" {
			value = strings.TrimSuffix(strings.TrimPrefix(op.Params[n].Pattern, "^"), "$")
		}
		expression += fmt.Sprintf("%s(?P<value%d>%s)", regexp.QuoteMeta(op.Path[done:at[0]]), i, value)
		names, done = append(names, name), at[1]
	}
	re, err := regexp.Compile(expression + regexp.QuoteMeta(op.Path[done:]) + "$")
	if err != nil {
		return nil, false
	}
	found := re.FindStringSubmatchIndex(path)
	if found == nil {
		return nil, false
	}
	spans := make([]valueSpan, len(names))
	for i, name := range names {
		group := re.SubexpIndex(fmt.Sprintf("value%d", i))
		spans[i] = valueSpan{name, found[2*group], found[2*group+1]}
	}
	return spans, true
}

// asRouted is path as a server may read it: percent-decoded, an encoded slash still inside its segment.
func asRouted(path string) string {
	segments := strings.Split(path, "/")
	for i, segment := range segments {
		if decoded, err := url.PathUnescape(segment); err == nil {
			segments[i] = strings.ReplaceAll(decoded, "/", "%2F")
		}
	}
	return strings.Join(segments, "/")
}

// checkRoute refuses a path that is no longer only op's: one where another route, of any method, spells
// literally what op took as a value, as /files/{fileId} does with the file id "trash".
func checkRoute(op catalog.Operation, path string, routes []catalog.Operation) error {
	routed := asRouted(path)
	values, ok := valuesIn(op, routed)
	if !ok {
		return badParams("the path parameters do not make a path of this operation")
	}
	for _, other := range routes {
		theirs, ok := valuesIn(other, routed)
		if !ok {
			continue
		}
		for _, value := range values {
			if !slices.ContainsFunc(theirs, func(t valueSpan) bool { return t.from <= value.from && value.to <= t.to }) {
				return badParams("parameter %s holds a value that would turn this into another API request", value.param)
			}
		}
	}
	return nil
}
