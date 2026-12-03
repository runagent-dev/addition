package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func TestARemovedDeviceCanJoinAgainWithANewInvite(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	s.mustRun("sync", "remove", other[:8])
	s.tty.Reset()
	s.mustRun("sync", "invite")
	code := inviteCodeText.FindString(s.tty.String())
	s.secrets = append(s.secrets, code)
	s.atTerminal(code) // the other machine has not synced since: only the mailbox knows it was removed
	if r := s.runAt(s.other, "sync", "join", "--mailbox", s.folder); r.code != ExitOK || state(t, r) != "waiting-for-approval" {
		t.Errorf("a removed device's join: exit %d %s %s", r.code, r.stdout, r.stderr)
	}
}

func TestTheMailboxAndTheDataDirNeverNest(t *testing.T) {
	s := newSyncHarness(t)
	s.atTerminal()
	link := filepath.Join(privateTempDir(t), "mailbox-link")
	if err := os.Symlink(s.home, link); err != nil {
		t.Skip("no symlinks here")
	}
	s.wantError(s.run("sync", "init", "--mailbox", link), ExitUsage, "mailbox-in-data-dir")
	s.wantError(s.run("sync", "init", "--mailbox", filepath.Dir(s.home)), ExitUsage, "mailbox-in-data-dir")
	inside := filepath.Join(s.other, "shared")
	if err := os.MkdirAll(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	s.atTerminal()
	s.wantError(s.runAt(s.other, "sync", "join", "--mailbox", inside, "--key-file"), ExitUsage, "mailbox-in-data-dir")
}

func TestSyncHomeNeedsARefreshTokenEvenIfTheAccountGoesAwayDuringConsent(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")
	const elsewhere = "00000000-0000-4000-8000-0000000e15e0"
	h.replaceCredential("gmail", "work", vault.Credential{RefreshHome: elsewhere, IssuerClientID: fakeClientID})
	h.google.mu.Lock()
	h.google.noRefreshToken = true
	h.google.mu.Unlock()
	browse := h.deps.openBrowser
	h.deps.openBrowser = func(authorizeURL string) <-chan error {
		st := h.openVault()
		if err := st.RemoveAccount(context.Background(), "gmail", "work"); err != nil {
			t.Error(err)
		}
		return browse(authorizeURL)
	}
	h.wantError(h.run("sync", "home", "gmail:work"), ExitNeedsConnect, "no-refresh-token")
}

func TestInitAndJoinGiveUpOnAMailboxPathThatStalls(t *testing.T) {
	s := newSyncHarness(t)
	s.deps.syncCommandTimeout = 50 * time.Millisecond
	s.deps.resolveMailbox = func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()
		return "", ctx.Err()
	}
	for _, args := range [][]string{{"sync", "init", "--mailbox", s.folder}, {"sync", "join", "--mailbox", s.folder}} {
		s.atTerminal()
		done := make(chan result, 1)
		go func() { done <- s.run(args...) }()
		select {
		case r := <-done:
			s.wantError(r, ExitUpstreamServer, "mailbox-timeout")
		case <-time.After(30 * time.Second):
			t.Fatalf("%v waited on a stalled mailbox path", args)
		}
	}
}

func TestRemovingADeviceAgainPrintsTheChecklistAgain(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	s.pairOther()
	other := decodeSummary(t, s.runAt(s.other, "sync", "status").stdout)["device"].(string)
	s.atTerminal()
	first := decodeSummary(t, s.mustRun("sync", "remove", other[:8]).stdout)
	again := decodeSummary(t, s.mustRun("sync", "remove", other[:8]).stdout)
	if again["removed"] != other || again["epoch"] != first["epoch"] || len(again["exposed"].([]any)) == 0 {
		t.Errorf("a second remove = %v", again)
	}
}

func TestSyncHomeRefusesAGrantWithoutARefreshTokenEvenIfOneWasInstalledMeanwhile(t *testing.T) {
	h := newHarness(t)
	h.addClient()
	h.connect("work", "gmail")
	const elsewhere = "00000000-0000-4000-8000-0000000e15e0"
	h.replaceCredential("gmail", "work", vault.Credential{RefreshHome: elsewhere, IssuerClientID: fakeClientID})
	h.google.mu.Lock()
	h.google.noRefreshToken = true
	h.google.mu.Unlock()
	browse := h.deps.openBrowser
	h.deps.openBrowser = func(authorizeURL string) <-chan error {
		h.replaceCredential("gmail", "work", vault.Credential{AccessToken: fakeAccessToken, RefreshToken: fakeRefreshToken, IssuerClientID: fakeClientID})
		return browse(authorizeURL)
	}
	h.wantError(h.run("sync", "home", "gmail:work"), ExitNeedsConnect, "no-refresh-token")
}
