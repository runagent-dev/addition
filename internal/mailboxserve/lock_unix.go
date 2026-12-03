//go:build unix

package mailboxserve

import (
	"os"

	"golang.org/x/sys/unix"
)

// lockExclusive locks f for this process alone, without waiting; the OS drops it if the process dies.
func lockExclusive(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }

func unlockFile(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_UN) }
