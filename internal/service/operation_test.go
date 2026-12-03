package service_test

import (
	"errors"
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
