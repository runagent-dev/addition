package service_test

import (
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/shared"
)

type params = map[string][]string

func TestAnOperationRequestConsumesPathParamsAndEncodesThem(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	cases := []struct {
		name, op, body string
		params         params
		method, path   string
		query          []string
	}{
		{name: "a path default fills in", op: "gmail.users.messages.get", params: params{"id": {"m1"}},
			method: "GET", path: "/gmail/v1/users/me/messages/m1"},
		{name: "reserved characters cannot change the route", op: "gmail.users.messages.get",
			params: params{"userId": {"me@example.com"}, "id": {"a b?c#d:e+f%2F"}},
			method: "GET", path: "/gmail/v1/users/me%40example.com/messages/a%20b%3Fc%23d%3Ae%2Bf%252F"},
		{name: "an encoded slash stays encoded", op: "gmail.users.messages.get", params: params{"id": {"../x"}},
			method: "GET", path: "/gmail/v1/users/me/messages/..%2Fx"},
		{name: "query params follow the operation, arrays repeat and empties are left out", op: "gmail.users.messages.get",
			params: params{"id": {"m1"}, "metadataHeaders": {"Subject", "From"}, "format": {"metadata"}},
			method: "GET", path: "/gmail/v1/users/me/messages/m1",
			query: []string{"format=metadata", "metadataHeaders=Subject", "metadataHeaders=From"}},
		{name: "an empty optional value is not sent", op: "gmail.users.messages.list", params: params{"q": {""}, "maxResults": {"5"}},
			method: "GET", path: "/gmail/v1/users/me/messages", query: []string{"maxResults=5"}},
		{name: "a multi-segment name keeps its slashes", op: "chat.spaces.messages.get",
			params: params{"name": {"spaces/AA A/messages/B:b"}},
			method: "GET", path: "/v1/spaces/AA%20A/messages/B%3Ab"},
		{name: "the body is sent as typed", op: "gmail.users.messages.send", body: `{"raw": "aGk"}`,
			method: "POST", path: "/gmail/v1/users/me/messages/send"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := s.OperationRequest(c.op, service.OperationInput{Params: c.params, Body: c.body})
			if err != nil {
				t.Fatal(err)
			}
			if got.Method != c.method || got.Path != c.path || !slices.Equal(got.Query, c.query) || got.Body != c.body {
				t.Errorf("got %s %s %v %q, want %s %s %v %q", got.Method, got.Path, got.Query, got.Body, c.method, c.path, c.query, c.body)
			}
		})
	}
}

func TestAnOperationRequestRefusesWhatTheSchemaDoesNotAllow(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	secret := "ya29.pasted-by-mistake"
	cases := []struct {
		name, op, body, code string
		params               params
	}{
		{name: "unknown operation", op: "gmail.users.nothing", code: "unknown-operation"},
		{name: "missing path param", op: "gmail.users.messages.get", code: "usage"},
		{name: "empty path param", op: "gmail.users.messages.get", params: params{"id": {""}}, code: "usage"},
		{name: "dot path param", op: "gmail.users.messages.get", params: params{"id": {".."}}, code: "usage"},
		{name: "dot segment in a name", op: "chat.spaces.get", params: params{"name": {"spaces/.."}}, code: "usage"},
		{name: "a name of another shape", op: "chat.spaces.get", params: params{"name": {"spaces/a/members/" + secret}}, code: "usage"},
		{name: "unknown param", op: "gmail.users.messages.list", params: params{secret: {"x"}}, code: "usage"},
		{name: "outside the enum", op: "gmail.users.messages.get", params: params{"id": {"m1"}, "format": {secret}}, code: "usage"},
		{name: "not an integer", op: "gmail.users.messages.list", params: params{"maxResults": {secret}}, code: "usage"},
		{name: "not a boolean", op: "gmail.users.messages.list", params: params{"includeSpamTrash": {secret}}, code: "usage"},
		{name: "two values for one", op: "gmail.users.messages.list", params: params{"q": {"a", "b"}}, code: "usage"},
		{name: "a body the operation does not take", op: "gmail.users.messages.list", body: `{}`, code: "bad-data"},
		{name: "a body that is not JSON", op: "gmail.users.messages.send", body: `{` + secret, code: "bad-data"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := s.OperationRequest(c.op, service.OperationInput{Params: c.params, Body: c.body})
			var typed *service.Error
			if !errors.As(err, &typed) || typed.Code != c.code || typed.Exit != service.ExitUsage {
				t.Fatalf("err = %v, want %s", err, c.code)
			}
			if strings.Contains(typed.Message, secret) {
				t.Errorf("the message repeats the input: %s", typed.Message)
			}
		})
	}
}

func TestATargetURLIsCheckedLikeACall(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	got, err := s.TargetURL("gmail", "/gmail/v1/users/me/messages", []string{"q=from:a b"})
	if err != nil || got != "https://gmail.googleapis.com/gmail/v1/users/me/messages?q=from%3Aa+b" {
		t.Errorf("url = %q, %v", got, err)
	}
	for _, path := range []string{"/drive/v3/files", "/gmail/v1/users/..%2Fx", "https://evil.example/gmail/"} {
		var typed *service.Error
		if _, err := s.TargetURL("gmail", path, nil); !errors.As(err, &typed) || typed.Exit != service.ExitUsage {
			t.Errorf("%s: err = %v, want a refusal", path, err)
		}
	}
}

func TestEveryImportedOperationBuildsAnAllowedTarget(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	catalogue, err := catalog.Load(shared.FS)
	if err != nil {
		t.Fatal(err)
	}
	sample := strings.NewReplacer("^", "", "$", "", "[^/]+", "x1", ".*", "x1/y2")
	built := 0
	for _, id := range catalogue.OperationProviders() {
		set, _, err := catalogue.Operations(id)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range set.Operations {
			in := service.OperationInput{Params: params{}}
			for _, p := range op.Params {
				switch {
				case p.Pattern != "" && p.In == "path":
					in.Params[p.Name] = []string{sample.Replace(p.Pattern)}
				case !p.Required || p.Default != "":
				case len(p.Enum) > 0:
					in.Params[p.Name] = p.Enum[:1]
				case p.Type == "boolean":
					in.Params[p.Name] = []string{"true"}
				default:
					in.Params[p.Name] = []string{"1"}
				}
			}
			request, err := s.OperationRequest(op.ID, in)
			if err == nil {
				_, err = s.TargetURL(request.App, request.Path, request.Query)
			}
			if err != nil {
				t.Errorf("%s: %v", op.ID, err)
			}
			built++
		}
	}
	if built < 200 {
		t.Errorf("built only %d operations", built)
	}
}

func TestAValueThatSpellsAnotherRouteIsRefused(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	cases := []struct {
		op     string
		params params
	}{
		{"drive.files.delete", params{"fileId": {"trash"}}},
		{"drive.files.get", params{"fileId": {"generateIds"}}},
		{"gmail.users.messages.get", params{"id": {"send"}}},
		{"calendar.events.delete", params{"calendarId": {"primary"}, "eventId": {"quickAdd"}}},
		{"docs.documents.get", params{"documentId": {"d1:batchUpdate"}}},
		{"chat.spaces.messages.get", params{"name": {"spaces/a/messages/b:replaceCards"}}},
	}
	for _, c := range cases {
		_, err := s.OperationRequest(c.op, service.OperationInput{Params: c.params})
		var typed *service.Error
		if !errors.As(err, &typed) || typed.Code != "usage" || typed.Exit != service.ExitUsage {
			t.Errorf("%s %v: err = %v, want a usage refusal", c.op, c.params, err)
		}
	}
	for _, c := range []struct {
		op     string
		params params
	}{
		{"drive.files.emptyTrash", nil},
		{"drive.files.delete", params{"fileId": {"trashed"}}},
		{"drive.permissions.list", params{"fileId": {"trash"}}},
		{"calendar.acl.get", params{"calendarId": {"primary"}, "ruleId": {"user:a@example.com"}}},
	} {
		if _, err := s.OperationRequest(c.op, service.OperationInput{Params: c.params}); err != nil {
			t.Errorf("%s %v: %v", c.op, c.params, err)
		}
	}
}

func TestEveryLiteralSiblingIsRefusedOrStaysTheOperation(t *testing.T) {
	s := service.New(service.Deps{CatalogFS: shared.FS})
	catalogue, err := catalog.Load(shared.FS)
	if err != nil {
		t.Fatal(err)
	}
	collisions := 0
	for _, id := range catalogue.OperationProviders() {
		set, _, err := catalogue.Operations(id)
		if err != nil {
			t.Fatal(err)
		}
		siblings := literalSiblings(set.Operations)
		for _, op := range set.Operations {
			for _, target := range op.Params {
				if target.In != "path" {
					continue
				}
				for word, routes := range siblings {
					for _, value := range substitutions(target, word) {
						in := sampleInput(op)
						in.Params[target.Name] = []string{value}
						path := op.Path
						for name, values := range in.Params {
							path = strings.ReplaceAll(path, "{"+name+"}", values[0])
						}
						for _, other := range routes {
							if other.op.ID == op.ID || literalLength(other.op) <= literalLength(op) || !other.matches.MatchString(path) {
								continue
							}
							collisions++
							if request, err := s.OperationRequest(op.ID, in); err == nil {
								t.Errorf("%s with %s=%q builds %s, which is %s", op.ID, target.Name, value, request.Path, other.op.ID)
							}
						}
					}
				}
			}
		}
	}
	if collisions < 40 {
		t.Errorf("found only %d collisions to refuse", collisions)
	}
}

var (
	placeholder = regexp.MustCompile(`\{[^}]*\}`)
	valueSlot   = regexp.MustCompile(`\[\^/\]\+|\.\*`)
)

func literalLength(op catalog.Operation) int { return len(placeholder.ReplaceAllString(op.Path, "")) }

type shippedRoute struct {
	op      catalog.Operation
	matches *regexp.Regexp
}

// literalSiblings are the literal segments and custom verbs of the routes, each with the routes that spell it.
func literalSiblings(ops []catalog.Operation) map[string][]shippedRoute {
	words := map[string][]shippedRoute{}
	for _, op := range ops {
		route := shippedRoute{op, routeRegexp(op)}
		for _, segment := range strings.Split(placeholder.ReplaceAllString(op.Path, ""), "/") {
			word, verb, found := strings.Cut(segment, ":")
			if found {
				words["x1:"+verb] = append(words["x1:"+verb], route)
				words[segment] = append(words[segment], route)
			}
			if word != "" {
				words[word] = append(words[word], route)
			}
		}
	}
	return words
}

// routeRegexp matches the paths a shipped template routes, a patterned param only as its pattern allows.
func routeRegexp(op catalog.Operation) *regexp.Regexp {
	expression, done := "^", 0
	for _, at := range placeholder.FindAllStringIndex(op.Path, -1) {
		expression += regexp.QuoteMeta(op.Path[done:at[0]])
		name, value := op.Path[at[0]+1:at[1]-1], "[^/]+"
		for _, p := range op.Params {
			if p.Name == name && p.Pattern != "" {
				value = strings.TrimSuffix(strings.TrimPrefix(p.Pattern, "^"), "$")
			}
		}
		expression, done = expression+"(?:"+value+")", at[1]
	}
	return regexp.MustCompile(expression + regexp.QuoteMeta(op.Path[done:]) + "$")
}

// substitutions put word where p takes a value: the whole of it, or each free part of a patterned name.
func substitutions(p catalog.OperationParam, word string) []string {
	if p.Pattern == "" {
		return []string{word}
	}
	shape := strings.TrimSuffix(strings.TrimPrefix(p.Pattern, "^"), "$")
	var out []string
	for chosen := range valueSlot.FindAllString(shape, -1) {
		n := -1
		out = append(out, valueSlot.ReplaceAllStringFunc(shape, func(string) string {
			if n++; n == chosen {
				return word
			}
			return "x1"
		}))
	}
	return out
}

// sampleInput fills every path param and every required query param of op.
func sampleInput(op catalog.Operation) service.OperationInput {
	in := service.OperationInput{Params: params{}}
	sample := strings.NewReplacer("^", "", "$", "", "[^/]+", "x1", ".*", "x1/y2")
	for _, p := range op.Params {
		switch {
		case p.In == "path" && p.Pattern != "":
			in.Params[p.Name] = []string{sample.Replace(p.Pattern)}
		case p.In == "path":
			in.Params[p.Name] = []string{"x1"}
		case !p.Required || p.Default != "":
		case len(p.Enum) > 0:
			in.Params[p.Name] = p.Enum[:1]
		case p.Type == "boolean":
			in.Params[p.Name] = []string{"true"}
		default:
			in.Params[p.Name] = []string{"1"}
		}
	}
	return in
}
