package cli

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestExportRefusesTheDataDirBehindASymlinkedHome(t *testing.T) {
	c := newCallHarness(t)
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	link := filepath.Join(privateTempDir(t), "home-link")
	if err := os.Symlink(c.home, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADDITION_HOME", link)
	before, _ := os.ReadFile(filepath.Join(c.home, "addition.db"))
	c.atTerminal()
	c.wantError(c.run("log", "export", "-o", filepath.Join(c.home, "addition.db"), "--force"), ExitUsage, "bad-output")
	if after, _ := os.ReadFile(filepath.Join(c.home, "addition.db")); len(after) < len(before)/2 {
		t.Error("the export replaced the vault database")
	}
}

func TestUnreadableCredentialsWithholdEveryDetail(t *testing.T) {
	c := newCallHarness(t)
	other := c.seedAccount("clickup", "main", "42", vault.Credential{Kind: vault.KindAPIKey, AccessToken: clickupToken})
	rawExec(t, c.home, `UPDATE credentials SET access_token_encrypted = 'not-a-blob' WHERE account_id = `+strconv.FormatInt(other.ID, 10))
	t.Setenv("ADDITION_AGENT", "agent-x")
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	var sealed string
	var withheld bool
	rows, err := openRawDB(t, c.home).Query(`SELECT sealed, details_withheld FROM call_log`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	n := 0
	for rows.Next() {
		n++
		if err := rows.Scan(&sealed, &withheld); err != nil {
			t.Fatal(err)
		}
		if sealed != "" || !withheld {
			t.Errorf("row has sealed %q withheld %v; want no details and the withheld flag", sealed, withheld)
		}
	}
	if n != 2 {
		t.Errorf("%d rows, want the started and finished events still written", n)
	}
}

func TestCancellingA429BackoffFinishesWithItsStatus(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(status(429, `{}`))
	ctx, cancel := context.WithCancel(context.Background())
	c.deps.sleep = func(ctx context.Context, _ time.Duration) error {
		cancel()
		return ctx.Err()
	}
	c.runContext(ctx, nil, "call", "gmail", "GET", "/gmail/v1/users/me/profile")
	finished := c.logShow(c.lastCallID()).Events[1]
	if finished.Event != "finished" || finished.Status != 429 || !slices.Equal(finished.Details.Attempts, []int{429}) || finished.Details.Reason != "interrupted" {
		t.Errorf("closing = %+v, want finished, 429, attempts [429], reason interrupted", finished)
	}
}

func TestAuthorizationHeadersAreOmittedEntirely(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(status(200, `{}`, "Content-Type", "application/json", "Authorization", "Bearer from-server", "Proxy-Authorization", "Basic x", "Set-Cookie", "a=b"))
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	headers := c.logShow(c.lastCallID()).Events[1].Details.ResponseHeaders
	for _, name := range []string{"Authorization", "Proxy-Authorization"} {
		if _, ok := headers[name]; ok {
			t.Errorf("%s was recorded: %v", name, headers[name])
		}
	}
	if got := headers["Set-Cookie"]; len(got) != 1 || got[0] != "[redacted]" {
		t.Errorf("Set-Cookie = %v, want [redacted]", got)
	}
}

func TestFollowInterruptedBeforeItStartsExitsZero(t *testing.T) {
	c := newCallHarness(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c.atTerminal()
	if r := c.runContext(ctx, nil, "log", "--follow", "--account", "gmail:work"); r.code != ExitOK {
		t.Errorf("exit = %d, want 0\nstderr: %s", r.code, r.stderr)
	}
}
