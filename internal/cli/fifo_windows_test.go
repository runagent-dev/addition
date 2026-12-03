//go:build windows

package cli

import "errors"

func mkfifoAt(string) error { return errors.New("no FIFOs on Windows") }
