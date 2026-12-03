//go:build windows

package runlock_test

import "errors"

func mkfifo(string) error { return errors.New("no FIFOs on Windows") }
