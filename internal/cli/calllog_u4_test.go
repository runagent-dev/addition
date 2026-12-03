package cli

import (
	"net/url"
	"strings"
	"testing"
)

// percentOne spells secret with its first '-' percent-encoded, as a caller might.
func percentOne(secret string) string {
	return strings.Replace(secret, "-", "%2D", 1)
}

func TestAPartlyPercentEncodedTokenInTheURLIsScrubbed(t *testing.T) {
	c := newParallelCallHarness(t)
	c.api.respond(jsonBody(`{"ok":true}`))
	c.call("GET", "/gmail/v1/users/me/profile", "--query", "key="+percentOne(fakeAccessToken))
	c.call("GET", "/gmail/v1/users/"+percentOne(fakeAccessToken)+"/profile")

	for _, call := range c.logList() {
		for _, e := range c.logShow(call.CallID).Events {
			query, _ := url.QueryUnescape(e.Details.Query)
			path, _ := url.PathUnescape(e.Details.Path)
			if strings.Contains(query, fakeAccessToken) || strings.Contains(path, fakeAccessToken) {
				t.Errorf("call %s %s: path %q query %q hold the token once decoded", call.CallID, e.Event, e.Details.Path, e.Details.Query)
			}
		}
	}
}

func TestABodyEndingMidTokenDropsTheFragment(t *testing.T) {
	c := newParallelCallHarness(t)
	c.api.respond(status(200, `{"note":"partial `+fakeAccessToken[:len(fakeAccessToken)-3], "Content-Type", "application/json"))
	c.call("GET", "/gmail/v1/users/me/profile")

	shown := c.logShow(c.lastCallID())
	body := shown.Events[len(shown.Events)-1].Details.ResponseBody
	if body == nil || !strings.HasPrefix(body.Text, `{"note":"partial`) {
		t.Fatalf("response body = %+v", body)
	}
	if strings.Contains(body.Text, fakeAccessToken[:8]) {
		t.Errorf("the logged body keeps a fragment of the token: %q", body.Text)
	}
	if !body.Truncated {
		t.Error("a body cut short of its end is not marked truncated")
	}
}
