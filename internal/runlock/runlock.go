// Package runlock keeps one process of a kind per data dir: an exclusive OS lock on a file, which the OS
// drops when the process dies, so a crash never leaves it taken.
package runlock

import (
	"errors"
	"io/fs"
	"os"
)

// ErrLocked is a lock another process (or another holder in this one) has.
var ErrLocked = errors.New("locked")

// TryLock takes an exclusive lock on name without waiting.
func TryLock(name string) (*os.File, error) {
	f, err := os.OpenFile(name, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lock(f, true); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// Held reports whether someone holds the lock on name. It probes with a shared lock it drops at once, so it
// never keeps a holder out for longer than the probe.
func Held(name string) (bool, error) {
	f, err := os.Open(name)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	switch err := lock(f, false); {
	case errors.Is(err, ErrLocked):
		return true, nil
	case err != nil:
		return false, err
	}
	unlock(f)
	return false, nil
}

// Unlock releases a lock TryLock took.
func Unlock(f *os.File) {
	unlock(f)
	_ = f.Close()
}
