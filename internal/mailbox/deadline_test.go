package mailbox

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// stalled is a file system whose every call hangs until released, like a network share that stopped answering.
type stalled struct{ entered, release chan struct{} }

func (s stalled) hang() { s.entered <- struct{}{}; <-s.release }

func (s stalled) readDir(string) ([]os.DirEntry, error) { s.hang(); return nil, nil }
func (s stalled) readFile(string) ([]byte, error)       { s.hang(); return nil, nil }
func (s stalled) write(string, string, []byte) error    { s.hang(); return nil }

func TestAStalledFolderNeverHoldsACommandPastItsDeadline(t *testing.T) {
	s := stalled{entered: make(chan struct{}, 4), release: make(chan struct{})}
	defer close(s.release)
	box := &Folder{root: t.TempDir(), fs: s}
	group := strings.Repeat("ab", 32)
	for name, call := range map[string]func(context.Context) error{
		"list": func(ctx context.Context) error { _, _, err := box.List(ctx, group, ""); return err },
		"get":  func(ctx context.Context) error { _, err := box.Get(ctx, group, strings.Repeat("0", 64)); return err },
		"put":  func(ctx context.Context) error { _, err := box.Put(ctx, group, []byte("blob")); return err },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- call(ctx) }()
		<-s.entered
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("%s on a stalled folder: %v", name, err)
		}
	}
}

func (s stalled) statRoot() error { s.hang(); return nil }

func TestOpeningAStalledFolderRespectsTheDeadline(t *testing.T) {
	s := stalled{entered: make(chan struct{}, 1), release: make(chan struct{})}
	defer close(s.release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := openFolder(ctx, t.TempDir(), s); done <- err }()
	<-s.entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("opening a stalled folder: %v", err)
	}
}
