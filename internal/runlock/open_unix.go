//go:build unix

package runlock

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// openNoFollow opens name itself, without waiting,, never a symlink planted there, and only a regular file with no other
// name: writing the owner must not rewrite a file a hard link shares.
func openNoFollow(name string, flag int) (*os.File, error) {
	if info, err := os.Lstat(name); err == nil && !info.Mode().IsRegular() {
		return nil, errNotOwnFile // a FIFO, device or link is refused before it is opened, so nothing waits on it
	}
	f, err := os.OpenFile(name, flag|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err == nil {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !info.Mode().IsRegular() || !ok || st.Nlink != 1 {
			err = errNotOwnFile
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

var errNotOwnFile = errors.New("the lock file is not a regular file of its own")
