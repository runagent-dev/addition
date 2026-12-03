// Package runlock keeps one process of a kind per data dir: an exclusive OS lock on a file, which the OS
// drops when the process dies, so a crash never leaves it taken.
package runlock

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
)

// ErrLocked is a lock another process (or another holder in this one) has.
var ErrLocked = errors.New("locked")

// TryLock takes an exclusive lock on name without waiting. name is never followed if it is a symlink, so
// give it in a directory whose own path is already resolved.
func TryLock(name string) (*os.File, error) {
	f, err := openNoFollow(name, os.O_RDWR|os.O_CREATE)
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
	f, err := openNoFollow(name, os.O_RDONLY)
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

// WriteOwner records the holder's process id in the lock file it holds.
func WriteOwner(f *os.File, pid int) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err := f.WriteAt([]byte(strconv.Itoa(pid)), 0)
	return err
}

// Owner is the process id the holder of the lock on name recorded, if any.
func Owner(name string) (int, bool) {
	f, err := openNoFollow(name, os.O_RDONLY)
	if err != nil {
		return 0, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 32))
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	return pid, err == nil && pid > 0
}

// ErrTooLarge is a file past what ReadSmall reads.
var ErrTooLarge = errors.New("the file is larger than expected")

// ReadSmall reads name, a regular file of its own of at most limit bytes, never following a link or
// waiting on a FIFO.
func ReadSmall(name string, limit int64) ([]byte, error) {
	f, err := openNoFollow(name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, ErrTooLarge
	}
	return data, nil
}
