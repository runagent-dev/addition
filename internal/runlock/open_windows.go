//go:build windows

package runlock

import (
	"errors"
	"os"
)

// openNoFollow opens name itself, refusing a symlink or other reparse point planted there.
func openNoFollow(name string, flag int) (*os.File, error) {
	if info, err := os.Lstat(name); err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, errors.New("the lock file is a link")
	}
	return os.OpenFile(name, flag, 0o600)
}
