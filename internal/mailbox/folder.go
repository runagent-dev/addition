package mailbox

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
)

// Folder is a mailbox in a directory the user's own tool shares between machines. Each group is a
// subdirectory named by its id; each blob a file named by its hash.
type Folder struct {
	root string
	fs   folderFS
}

// folderFS is the file system a folder mailbox runs on; a call may stall, as on a share that stopped answering.
type folderFS interface {
	readDir(dir string) ([]os.DirEntry, error)
	readFile(path string) ([]byte, error)
	write(dir, name string, data []byte) error
}

// ErrNoFolder is a mailbox path that is not an existing directory.
var ErrNoFolder = errors.New("the mailbox folder does not exist or is not a directory")

// OpenFolder opens the mailbox at path, which must already exist: a folder is shared before sync starts.
func OpenFolder(path string) (*Folder, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrNoFolder
	}
	if info, err := os.Stat(abs); err != nil || !info.IsDir() {
		return nil, ErrNoFolder
	}
	return &Folder{root: abs, fs: osFS{}}, nil
}

func (f *Folder) Root() string { return f.root }

func (f *Folder) groupDir(group string) (string, error) {
	if !ValidName(group) {
		return "", ErrBadName
	}
	return filepath.Join(f.root, group), nil
}

// within runs a file system call so that ctx's deadline bounds the wait, even when the call itself hangs.
func within[T any](ctx context.Context, call func() (T, error)) (T, error) {
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := call()
		done <- result{v, err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		return r.v, r.err
	}
}

// Put writes blob to a temporary file, syncs it, and renames it into place, so a reader or a folder tool
// never sees a partial blob. A rename over an existing name writes the same bytes.
func (f *Folder) Put(ctx context.Context, group string, blob []byte) (string, error) {
	if len(blob) > MaxBlob {
		return "", ErrTooLarge
	}
	dir, err := f.groupDir(group)
	if err != nil {
		return "", err
	}
	name := Name(blob)
	return within(ctx, func() (string, error) {
		if existing, err := f.fs.readFile(filepath.Join(dir, name)); err == nil && Name(existing) == name {
			return name, nil
		}
		if err := f.fs.write(dir, name, blob); err != nil {
			return "", fmt.Errorf("mailbox: %w", err)
		}
		return name, nil
	})
}

// List returns every blob name in the group, sorted; temporary files and anything else are skipped.
func (f *Folder) List(ctx context.Context, group, _ string) ([]string, string, error) {
	dir, err := f.groupDir(group)
	if err != nil {
		return nil, "", err
	}
	entries, err := within(ctx, func() ([]os.DirEntry, error) { return f.fs.readDir(dir) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("mailbox: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.Type().IsRegular() && ValidName(e.Name()) {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	return names, "", nil
}

func (f *Folder) Get(ctx context.Context, group, name string) ([]byte, error) {
	dir, err := f.groupDir(group)
	if err != nil {
		return nil, err
	}
	if !ValidName(name) {
		return nil, ErrBadName
	}
	data, err := within(ctx, func() ([]byte, error) { return f.fs.readFile(filepath.Join(dir, name)) })
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ErrNotFound
	}
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return nil, fmt.Errorf("mailbox: %w", err)
	}
	if len(data) > MaxBlob || Name(data) != name {
		return nil, ErrCorrupt
	}
	return data, nil
}

// osFS is the real file system.
type osFS struct{}

func (osFS) readDir(dir string) ([]os.DirEntry, error) { return os.ReadDir(dir) }

func (osFS) readFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, MaxBlob+1))
}

func (osFS) write(dir, name string, data []byte) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmp := filepath.Join(dir, ".tmp-"+hex.EncodeToString(suffix[:]))
	if err := writeSynced(tmp, data); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	syncDir(dir)
	return nil
}

func writeSynced(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// syncDir makes the rename durable where the platform allows it.
func syncDir(dir string) {
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
}
