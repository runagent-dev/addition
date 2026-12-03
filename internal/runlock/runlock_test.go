package runlock_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/runlock"
)

func TestOneHolderAtATimeAndAProbeNeverTakesIt(t *testing.T) {
	name := filepath.Join(t.TempDir(), "sync-watch.lock")
	if held, err := runlock.Held(name); err != nil || held {
		t.Fatalf("a lock nobody took is held = %v, %v", held, err)
	}
	first, err := runlock.TryLock(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := runlock.TryLock(name); !errors.Is(err, runlock.ErrLocked) {
		t.Fatalf("a second holder = %v", err)
	}
	if held, err := runlock.Held(name); err != nil || !held {
		t.Fatalf("a taken lock is held = %v, %v", held, err)
	}
	runlock.Unlock(first)
	if held, _ := runlock.Held(name); held {
		t.Fatal("a released lock is still held")
	}
	again, err := runlock.TryLock(name)
	if err != nil {
		t.Fatalf("taking a released lock = %v", err)
	}
	runlock.Unlock(again)
}

func TestAProbeOfAMissingDirectoryIsNotHeld(t *testing.T) {
	if held, err := runlock.Held(filepath.Join(t.TempDir(), "absent", "x.lock")); err != nil || held {
		t.Fatalf("held = %v, %v", held, err)
	}
}

// A symlink planted at the lock's name is never followed: taking the lock or writing the owner leaves its
// target alone.
func TestALockNeverFollowsASymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "addition.db")
	if err := os.WriteFile(target, []byte("the vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "sync-watch.lock")); err != nil {
		t.Fatal(err)
	}
	if f, err := runlock.TryLock(filepath.Join(dir, "sync-watch.lock")); err == nil {
		_ = runlock.WriteOwner(f, 4242)
		runlock.Unlock(f)
		t.Error("a symlink at the lock's name was taken as the lock")
	}
	if pid, ok := runlock.Owner(filepath.Join(dir, "sync-watch.lock")); ok {
		t.Errorf("an owner %d was read through a symlink", pid)
	}
	if data, _ := os.ReadFile(target); string(data) != "the vault" {
		t.Errorf("the symlink's target now holds %q", data)
	}
}

// A hard link planted at the lock's name is refused too: writing the owner would rewrite the file it links.
func TestALockRefusesAHardLink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "addition.db")
	if err := os.WriteFile(target, []byte("the vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := filepath.Join(dir, "sync-watch.lock")
	if err := os.Link(target, name); err != nil {
		t.Skip("no hard links here:", err)
	}
	if f, err := runlock.TryLock(name); err == nil {
		_ = runlock.WriteOwner(f, 4242)
		runlock.Unlock(f)
		t.Error("a hard link at the lock's name was taken as the lock")
	}
	if _, ok := runlock.Owner(name); ok {
		t.Error("an owner was read through a hard link")
	}
	if data, _ := os.ReadFile(target); string(data) != "the vault" {
		t.Errorf("the linked file now holds %q", data)
	}
}

// A FIFO at the lock's name never holds a probe, an owner read or a lock: none waits for a writer.
func TestALockRefusesAFIFOWithoutWaiting(t *testing.T) {
	name := filepath.Join(t.TempDir(), "sync-watch.lock")
	if err := mkfifo(name); err != nil {
		t.Skip("no FIFOs here:", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if held, _ := runlock.Held(name); held {
			t.Error("a FIFO counted as a held lock")
		}
		if _, ok := runlock.Owner(name); ok {
			t.Error("an owner was read from a FIFO")
		}
		if f, err := runlock.TryLock(name); err == nil {
			runlock.Unlock(f)
			t.Error("a FIFO was taken as the lock")
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO at the lock's name held the caller")
	}
}
