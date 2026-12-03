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
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"sync/atomic"
)

// Folder is a mailbox in a directory the user's own tool shares between machines. Each group is a
// subdirectory named by its id; each blob a file named by its hash.
type Folder struct {
	root string
	fs   folderFS
	// gate, when set, keeps a stuck file system call from being joined by another.
	gate *Gate
}

// Gate is shared by the folders a long-running caller opens on one location, one after another: while a
// call it let through is still stuck in the file system, the next one fails at once with
// context.DeadlineExceeded instead of starting another that would hang beside it.
type Gate struct{ busy atomic.Bool }

// OpenGatedFolder is OpenFolderContext with every file system call, opening included, passing gate.
func OpenGatedFolder(ctx context.Context, path string, gate *Gate) (*Folder, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrNoFolder
	}
	return openGatedFolder(ctx, abs, osFS{root: abs, syncDir: fsyncDir}, gate)
}

// folderFS is the file system a folder mailbox runs on, by paths relative to the folder; a call may stall,
// as on a share that stopped answering.
type folderFS interface {
	statRoot() error
	readDir(dir string) ([]os.DirEntry, error)
	readFile(path string) ([]byte, error)
	write(dir, name string, data []byte) error
	// sync makes a directory's entries durable.
	sync(dir string) error
}

// ErrNoFolder is a mailbox path that is not an existing directory.
var ErrNoFolder = errors.New("the mailbox folder does not exist or is not a directory")

// OpenFolder opens the mailbox at path, which must already exist: a folder is shared before sync starts.
func OpenFolder(path string) (*Folder, error) { return OpenFolderContext(context.Background(), path) }

// OpenFolderContext is OpenFolder bounded by ctx, so a folder on a share that stopped answering cannot hold it.
func OpenFolderContext(ctx context.Context, path string) (*Folder, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, ErrNoFolder
	}
	return openFolder(ctx, abs, osFS{root: abs, syncDir: fsyncDir})
}

// ResolveFolder checks, within ctx's deadline, that path is an existing folder and returns its absolute
// path with every symlink resolved.
func ResolveFolder(ctx context.Context, path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrNoFolder
	}
	if _, err := OpenFolderContext(ctx, abs); err != nil {
		return "", err
	}
	return within(ctx, func() (string, error) { return filepath.EvalSymlinks(abs) })
}

func openFolder(ctx context.Context, abs string, fsys folderFS) (*Folder, error) {
	return openGatedFolder(ctx, abs, fsys, nil)
}

func openGatedFolder(ctx context.Context, abs string, fsys folderFS, gate *Gate) (*Folder, error) {
	if _, err := gated(ctx, gate, func() (struct{}, error) { return struct{}{}, fsys.statRoot() }); err != nil {
		if ctx.Err() != nil || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, ErrNoFolder
	}
	return &Folder{root: abs, fs: fsys, gate: gate}, nil
}

// gated is within, letting a call through gate only when no earlier one is still running.
func gated[T any](ctx context.Context, gate *Gate, call func() (T, error)) (T, error) {
	if gate == nil {
		return within(ctx, call)
	}
	var zero T
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	if !gate.busy.CompareAndSwap(false, true) {
		return zero, context.DeadlineExceeded
	}
	type result struct {
		v   T
		err error
	}
	done := make(chan result, 1)
	go func() {
		v, err := call()
		gate.busy.Store(false) // before the answer, so the caller's next call finds the gate open
		done <- result{v, err}
	}()
	select {
	case <-ctx.Done():
		return zero, ctx.Err()
	case r := <-done:
		return r.v, r.err
	}
}

func (f *Folder) Root() string { return f.root }

func (f *Folder) groupDir(group string) (string, error) {
	if !ValidName(group) {
		return "", ErrBadName
	}
	return group, nil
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
	return f.PutChecked(ctx, group, blob, nil)
}

// PutChecked is Put asking check right before the write, after the existence check, in the same call: a
// write that outlived its caller's deadline still asks, and writes nothing once the check fails.
func (f *Folder) PutChecked(ctx context.Context, group string, blob []byte, check func(context.Context) error) (string, error) {
	if len(blob) > MaxBlob {
		return "", ErrTooLarge
	}
	dir, err := f.groupDir(group)
	if err != nil {
		return "", err
	}
	name := Name(blob)
	return gated(ctx, f.gate, func() (string, error) {
		if existing, err := f.fs.readFile(path.Join(dir, name)); err == nil && Name(existing) == name {
			if err := f.fs.sync(dir); err != nil { // a retry after a failed directory sync: ack only once it holds
				return "", fmt.Errorf("mailbox: %w", err)
			}
			return name, nil
		}
		if check != nil {
			if err := check(ctx); err != nil {
				return "", err
			}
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
	entries, err := gated(ctx, f.gate, func() ([]os.DirEntry, error) { return f.fs.readDir(dir) })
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
	data, err := gated(ctx, f.gate, func() ([]byte, error) { return f.fs.readFile(path.Join(dir, name)) })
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

// osFS is the real file system under the folder, reached through os.Root: no path, symlink included,
// leads out of the folder.
type osFS struct {
	root string
	// syncDir makes a directory's entries durable; nil syncs it for real.
	syncDir func(r *os.Root, dir string) error
}

func (o osFS) statRoot() error {
	info, err := os.Stat(o.root)
	if err == nil && !info.IsDir() {
		err = ErrNoFolder
	}
	return err
}

func (o osFS) open() (*os.Root, error) { return os.OpenRoot(o.root) }

func (o osFS) readDir(dir string) ([]os.DirEntry, error) {
	r, err := o.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	d, err := r.Open(dir)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return d.ReadDir(-1)
}

func (o osFS) readFile(name string) ([]byte, error) {
	r, err := o.open()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	file, err := r.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return io.ReadAll(io.LimitReader(file, MaxBlob+1))
}

// write writes data to a temporary file, syncs it, and renames it into place, all inside the folder.
func (o osFS) write(dir, name string, data []byte) error {
	r, err := o.open()
	if err != nil {
		return err
	}
	defer r.Close()
	syncDir := o.syncDir
	if syncDir == nil {
		syncDir = fsyncDir
	}
	_, statErr := r.Stat(dir)
	if err := r.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if errors.Is(statErr, fs.ErrNotExist) {
		if err := syncDir(r, "."); err != nil { // the new group dir must survive a crash too
			return err
		}
	}
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmp := path.Join(dir, ".tmp-"+hex.EncodeToString(suffix[:]))
	if err := writeSynced(r, tmp, data); err != nil {
		_ = r.Remove(tmp)
		return err
	}
	if err := r.Rename(tmp, path.Join(dir, name)); err != nil {
		_ = r.Remove(tmp)
		return err
	}
	return syncDir(r, dir) // an unsynced rename is not acknowledged
}

func (o osFS) sync(dir string) error {
	r, err := o.open()
	if err != nil {
		return err
	}
	defer r.Close()
	if o.syncDir != nil {
		return o.syncDir(r, dir)
	}
	return fsyncDir(r, dir)
}

func fsyncDir(r *os.Root, dir string) error {
	if runtime.GOOS == "windows" {
		return nil // Windows cannot flush a directory handle; NTFS journals the rename
	}
	d, err := r.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

func writeSynced(r *os.Root, name string, data []byte) error {
	file, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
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

// DeleteGroup removes a group's directory and every blob in it.
func (f *Folder) DeleteGroup(ctx context.Context, group string) error {
	dir, err := f.groupDir(group)
	if err != nil {
		return err
	}
	_, err = gated(ctx, f.gate, func() (struct{}, error) {
		r, err := os.OpenRoot(f.root)
		if err != nil {
			return struct{}{}, err
		}
		defer r.Close()
		if err := r.RemoveAll(dir); err != nil {
			return struct{}{}, err
		}
		return struct{}{}, fsyncDir(r, ".")
	})
	return err
}
