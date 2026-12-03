package service

import (
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/shared"
)

func TestEveryImportedOperationIsRecognisedFromItsPath(t *testing.T) {
	c, err := catalog.Load(shared.FS)
	if err != nil {
		t.Fatal(err)
	}
	sample := strings.NewReplacer("^", "", "$", "", "[^/]+", "x1", ".*", "x1/y2")
	for _, provider := range c.OperationProviders() {
		set, _, err := c.Operations(provider)
		if err != nil {
			t.Fatal(err)
		}
		for _, op := range set.Operations {
			path := op.Path
			for _, p := range op.Params {
				value := "x1"
				if p.Pattern != "" {
					value = sample.Replace(p.Pattern)
				}
				path = strings.ReplaceAll(path, "{"+p.Name+"}", value)
			}
			if got := operationFor(c, provider, op.Method, path); got != op.ID {
				t.Errorf("%s %s is logged as %q, want %s", op.Method, path, got, op.ID)
			}
		}
	}
}

func TestAResourceNameOfNoKnownShapeIsNoOperation(t *testing.T) {
	c, err := catalog.Load(shared.FS)
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]string{
		"/v1/spaces/a":            "chat.spaces.get",
		"/v1/spaces/a/messages/b": "chat.spaces.messages.get",
		"/v1/spaces/a/members/b":  "chat.spaces.members.get",
		"/v1/nothing/a":           "",
	} {
		if got := operationFor(c, "google-chat", "GET", path); got != want {
			t.Errorf("%s = %q, want %q", path, got, want)
		}
	}
}
