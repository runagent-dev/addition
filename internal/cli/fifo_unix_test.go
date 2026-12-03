//go:build unix

package cli

import "golang.org/x/sys/unix"

func mkfifoAt(name string) error { return unix.Mkfifo(name, 0o600) }
