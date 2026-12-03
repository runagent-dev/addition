package cli

import (
	"strings"
	"testing"
)

func TestAMixedEscapeTokenInABodyCutMidStringIsNotStored(t *testing.T) {
	mixed := strings.Replace(fakeAccessToken, "-", `\u002d`, 1)
	for name, body := range map[string]string{
		"whole":   `{"note":"` + mixed,
		"partway": `{"note":"` + mixed[:len(mixed)-3],
	} {
		t.Run(name, func(t *testing.T) {
			c := newParallelCallHarness(t)
			c.api.respond(status(200, body, "Content-Type", "application/json"))
			c.call("GET", "/gmail/v1/users/me/profile")

			shown := c.logShow(c.lastCallID())
			stored := shown.Events[len(shown.Events)-1].Details.ResponseBody
			if stored == nil || !strings.HasPrefix(stored.Text, `{"note":"`) {
				t.Fatalf("response body = %+v", stored)
			}
			if decoded := strings.ReplaceAll(stored.Text, `\u002d`, "-"); strings.Contains(decoded, fakeAccessToken[:len(fakeAccessToken)-8]) {
				t.Errorf("the logged body keeps the token: %q", stored.Text)
			}
		})
	}
}

func TestATokenCrossingTheAgentNameLimitLeavesNoPrefix(t *testing.T) {
	c := newCallHarness(t)
	t.Setenv("ADDITION_AGENT", strings.Repeat("a", 52)+fakeAccessToken)
	c.api.respond(jsonBody(`{}`))
	c.call("GET", "/gmail/v1/users/me/profile")

	for _, call := range c.logList() {
		for _, e := range c.logShow(call.CallID).Events {
			if strings.Contains(e.ClaimedAgent, fakeAccessToken[:8]) || !strings.HasPrefix(e.ClaimedAgent, "aaaa") || len(e.ClaimedAgent) > 64 {
				t.Errorf("%s: claimed agent = %q, want it cut without any of the token", e.Event, e.ClaimedAgent)
			}
		}
	}
}
