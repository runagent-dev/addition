//go:build unix

package uiserver_test

import (
	"context"
	"os"
	"os/exec"
	"testing"

	"github.com/runagent-dev/addition/internal/vault"
)

const writerEnv = "ADDITION_UISERVER_VAULT_WRITER"

// TestVaultWriterProcess is not a test: it is the other addition process that writes to the vault.
func TestVaultWriterProcess(t *testing.T) {
	if os.Getenv(writerEnv) == "" {
		t.Skip("runs only as a helper process")
	}
	st, err := vault.Open(context.Background(), vault.OSEnv())
	if err != nil {
		os.Exit(98)
	}
	defer st.Close()
	if _, err := st.CreateAccount(context.Background(), vault.Account{Provider: "gmail", Alias: "child", Subject: "sub-child", Status: vault.AccountActive}); err != nil {
		os.Exit(97)
	}
}

func TestEventsPushAChangeCommittedByAnotherOSProcess(t *testing.T) {
	f := newFixture(t)
	srv := f.serve(f.config(), false)
	b := newBrowser(t, srv)
	b.login(f.code())
	resp := b.get("/api/v1/events")
	events := readEvents(t, resp)
	if ev, _ := nextEvent(t, events); ev.name != "ready" {
		t.Fatalf("first event = %+v, want ready", ev)
	}

	child := exec.Command(os.Args[0], "-test.run=^TestVaultWriterProcess$")
	child.Env = append(os.Environ(), writerEnv+"=1", "ADDITION_HOME="+f.home, "ADDITION_MASTER_KEY="+testMasterKey)
	if out, err := child.CombinedOutput(); err != nil {
		t.Fatalf("the writer process failed: %v\n%s", err, out)
	}
	f.tick <- struct{}{}

	if ev, _ := nextEvent(t, events); ev.name != "change" {
		t.Fatalf("after another process wrote: event %+v, want change", ev)
	}
}
