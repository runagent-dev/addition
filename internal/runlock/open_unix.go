//go:build unix

package runlock

import (
	"os"

	"golang.org/x/sys/unix"
)

// openNoFollow opens name itself, never a symlink planted there.
func openNoFollow(name string, flag int) (*os.File, error) {
	return os.OpenFile(name, flag|unix.O_NOFOLLOW, 0o600)
}
