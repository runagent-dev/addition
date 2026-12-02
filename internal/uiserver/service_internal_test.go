package uiserver

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/runagent-dev/addition/internal/service"
)

type answeringPrompter struct{}

func (answeringPrompter) Interactive() bool           { return true }
func (answeringPrompter) ReadSecret() (string, error) { return "secret", nil }

func TestTheServersServiceWritesNoLocalFileAndAsksNoTerminal(t *testing.T) {
	out := filepath.Join(t.TempDir(), "log.jsonl")
	srv, err := NewServer(Config{Service: service.Deps{LocalFiles: true, Prompter: answeringPrompter{}}}, []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = srv.svc.ExportCallLog(context.Background(), service.LogExportOptions{Output: out})
	var typed *service.Error
	if !errors.As(err, &typed) || typed.Code != "bad-output" {
		t.Errorf("export through the server's service = %v, want bad-output", err)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("the server's service wrote %s", out)
	}
	if err := srv.svc.RequireHuman("test"); err == nil {
		t.Error("the server's service treats an HTTP caller as a person at the terminal")
	}
}
