package runlock_test

import (
	"errors"
	"path/filepath"
	"testing"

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
