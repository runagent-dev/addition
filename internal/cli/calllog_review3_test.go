package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestEveryCredentialInTheVaultIsScrubbed(t *testing.T) {
	c := newCallHarness(t)
	c.seedAccount("clickup", "main", "42", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile", "-H", "X-Other: "+clickupToken)
	c.call("-a", "nope", "GET", "/gmail/v1/users/me/profile", "-H", "X-Mine: "+fakeAccessToken)
	c.wantNoneStored(clickupToken, fakeAccessToken)
}

func TestARefusedPathKeepsNoQueryOrFragment(t *testing.T) {
	c := newCallHarness(t)
	c.call("GET", "https://elsewhere.example/x?secret=keep-out#frag-out")
	stored := c.storedText()
	for _, part := range []string{"keep-out", "frag-out"} {
		if strings.Contains(stored, part) {
			t.Errorf("a refused path kept %q", part)
		}
	}
}

func TestBodyTextFollowsTheDeliveryRule(t *testing.T) {
	cases := map[string]func(int, http.ResponseWriter, *http.Request){
		"octet-stream":    status(400, "plain-ascii-body", "Content-Type", "application/octet-stream"),
		"text with a NUL": status(400, "text\x00with-nul", "Content-Type", "text/plain"),
	}
	for name, handler := range cases {
		t.Run(name, func(t *testing.T) {
			c := newCallHarness(t)
			c.api.respond(handler)
			c.call("GET", "/gmail/v1/users/me/profile")
			body := c.logShow(c.lastCallID()).Events[1].Details.ResponseBody
			if body == nil || body.Text != "" || body.SHA256 == "" {
				t.Errorf("body = %+v, want size and sha256 only", body)
			}
		})
	}
}

func TestACallWhoseStartWasPurgedIsStillListed(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		c.clock.Advance(25 * time.Hour)
		c.atTerminal()
		c.mustRun("log", "purge", "--before", c.clock.Now().Format(time.RFC3339))
		jsonBody(`{}`)(n, w, r)
	})
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.atTerminal()
	r := c.mustRun("log")
	listed := decodeJSON[[]struct {
		Outcome     string `json:"outcome"`
		Status      int    `json:"status"`
		StartPurged bool   `json:"start_purged"`
	}](t, r)
	if len(listed) != 1 || listed[0].Outcome != "finished" || listed[0].Status != 200 || !listed[0].StartPurged {
		t.Errorf("log = %+v, want the call finished with 200 and its start marked purged", listed)
	}
}

func TestExportRefusesADirectoryInsideTheDataDir(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	sub := filepath.Join(c.home, "sub")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	c.atTerminal()
	c.wantError(c.run("log", "export", "-o", filepath.Join(sub, "calls.jsonl")), ExitUsage, "bad-output")
}
