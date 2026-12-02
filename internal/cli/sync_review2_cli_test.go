package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
)

// stalledMailbox never answers: every call waits until its context ends. writesOnly stalls writes alone.
type stalledMailbox struct {
	mailbox.Mailbox
	writesOnly bool
}

func (s stalledMailbox) Put(ctx context.Context, _ string, _ []byte) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}

func (s stalledMailbox) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	if s.writesOnly {
		return s.Mailbox.List(ctx, group, cursor)
	}
	<-ctx.Done()
	return nil, "", ctx.Err()
}

func (s stalledMailbox) Get(ctx context.Context, group, name string) ([]byte, error) {
	if s.writesOnly {
		return s.Mailbox.Get(ctx, group, name)
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func (s *syncHarness) stallMailbox(writesOnly bool) {
	s.deps.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
		box, err := mailbox.OpenFolderContext(ctx, location)
		if err != nil {
			return nil, err
		}
		return stalledMailbox{Mailbox: box, writesOnly: writesOnly}, nil
	}
}

func TestAnExplicitSyncGivesUpOnAStalledMailbox(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.stallMailbox(false)
	s.deps.syncCommandTimeout = 50 * time.Millisecond
	done := make(chan result, 1)
	go func() { done <- s.run("sync") }()
	select {
	case r := <-done:
		s.wantError(r, ExitUpstreamServer, "mailbox-timeout")
	case <-time.After(30 * time.Second):
		t.Fatal("`addition sync` waited on a stalled mailbox past its deadline")
	}
}

func TestAWriteWhosePushTimesOutStillSaysItIsLocalOnly(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.stallMailbox(true)
	s.deps.syncTimeout = 50 * time.Millisecond
	r := s.mustRun("accounts", "default", "clickup:main")
	var notice struct {
		Notice struct{ Code string } `json:"notice"`
	}
	if err := json.Unmarshal([]byte(lastLine(r.stderr)), &notice); err != nil || notice.Notice.Code != "sync-pending" {
		t.Errorf("stderr = %q, want a sync-pending notice", r.stderr)
	}
}

// atOther runs addition on the other machine with stdin.
func (s *syncHarness) atOther(stdin string, args ...string) result {
	saved := s.deps
	defer func() { s.deps = saved }()
	lookup := saved.env.LookupEnv
	s.deps.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return s.other, true
		}
		return lookup(key)
	}
	if stdin == "" {
		return s.run(args...)
	}
	return s.runWithStdin(strings.NewReader(stdin), args...)
}

func TestAConnectOfAnAliasUnknownHereAlwaysPullsFirst(t *testing.T) {
	s := newSyncHarness(t)
	s.addTokenApp()
	s.initSync()
	s.pairOther()
	if r := s.runWithStdin(strings.NewReader(pastedToken+"\n"), "connect", tokenApp, "--as", "me", "--token-stdin"); r.code != ExitOK {
		t.Fatalf("connect: %s %s", r.stdout, r.stderr)
	}
	// No clock advance: the other machine pulled moments ago, yet the alias is new to it.
	if r := s.atOther(pastedToken+"\n", "connect", tokenApp, "--as", "me", "--token-stdin"); r.code != ExitOK {
		t.Fatalf("connect on the other machine: %s %s", r.stdout, r.stderr)
	}
	s.mustRun("sync")
	if claims := decodeJSON[[]map[string]any](t, s.mustRun("sync", "conflicts")); len(claims) != 0 {
		t.Errorf("a token connect of an alias new here did not pull first: %v", claims)
	}
}

func TestACompletedConnectPullsBeforeItSaves(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	r := s.atOther("", "connect", "gmail", "--as", "later", "--no-browser")
	if r.code != ExitOK {
		t.Fatalf("start: %s %s", r.stdout, r.stderr)
	}
	pending := decodeJSON[pendingOut](t, r)
	s.connect("later", "gmail") // meanwhile the primary connects the same alias
	landed := s.google.consent(pending.AuthorizeURL)
	if r := s.atOther("", "connect", "--complete", landed); r.code != ExitOK {
		t.Fatalf("complete: %s %s", r.stdout, r.stderr)
	}
	s.atOther("", "sync")
	s.mustRun("sync")
	if claims := decodeJSON[[]map[string]any](t, s.mustRun("sync", "conflicts")); len(claims) != 0 {
		t.Errorf("--complete saved without pulling first: %v", claims)
	}
}
