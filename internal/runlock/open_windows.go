//go:build windows

package runlock

import (
	"errors"
	"os"

	"golang.org/x/sys/windows"
)

// openNoFollow opens name itself, refusing a symlink or other reparse point planted there, and a file
// with another name (a hard link): writing the owner must not rewrite a file it shares.
func openNoFollow(name string, flag int) (*os.File, error) {
	if info, err := os.Lstat(name); err == nil && info.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return nil, errNotOwnFile
	}
	f, err := os.OpenFile(name, flag, 0o600)
	if err != nil {
		return nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(windows.Handle(f.Fd()), &info); err != nil || info.NumberOfLinks != 1 {
		_ = f.Close()
		return nil, errNotOwnFile
	}
	return f, nil
}

var errNotOwnFile = errors.New("the lock file is not a regular file of its own")
