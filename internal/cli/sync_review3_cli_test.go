package cli

import (
	"os"
	"path/filepath"
	"testing"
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
