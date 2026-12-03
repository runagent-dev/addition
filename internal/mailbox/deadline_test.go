package mailbox

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// stalled is a file system whose every call hangs until released, like a network share that stopped answering.
type stalled struct{ entered, release chan struct{} }

func (s stalled) hang() { s.entered <- struct{}{}; <-s.release }

func (s stalled) readDir(string) ([]os.DirEntry, error) { s.hang(); return nil, nil }
func (s stalled) readFile(string) ([]byte, error)       { s.hang(); return nil, nil }
func (s stalled) write(string, string, []byte) error    { s.hang(); return nil }
func (s stalled) sync(string) error                     { s.hang(); return nil }

func TestAStalledFolderNeverHoldsACommandPastItsDeadline(t *testing.T) {
	s := stalled{entered: make(chan struct{}, 4), release: make(chan struct{})}
	defer close(s.release)
	box := &Folder{root: t.TempDir(), fs: s}
	group := strings.Repeat("ab", 32)
	for name, call := range map[string]func(context.Context) error{
		"list": func(ctx context.Context) error { _, _, err := box.List(ctx, group, ""); return err },
		"get":  func(ctx context.Context) error { _, err := box.Get(ctx, group, strings.Repeat("0", 64)); return err },
		"put":  func(ctx context.Context) error { _, err := box.Put(ctx, group, []byte("blob")); return err },
	} {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- call(ctx) }()
		<-s.entered
		cancel()
		if err := <-done; !errors.Is(err, context.Canceled) {
			t.Errorf("%s on a stalled folder: %v", name, err)
		}
	}
}

func (s stalled) statRoot() error { s.hang(); return nil }

func TestOpeningAStalledFolderRespectsTheDeadline(t *testing.T) {
	s := stalled{entered: make(chan struct{}, 1), release: make(chan struct{})}
	defer close(s.release)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := openFolder(ctx, t.TempDir(), s); done <- err }()
	<-s.entered
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("opening a stalled folder: %v", err)
	}
}

func TestAFailedDirectorySyncIsAnErrorAndANewGroupSyncsTheFolder(t *testing.T) {
	root := t.TempDir()
	var synced []string
	box := &Folder{root: root, fs: osFS{root: root, syncDir: func(r *os.Root, dir string) error {
		synced = append(synced, dir)
		return nil
	}}}
	group := strings.Repeat("ab", 32)
	if _, err := box.Put(context.Background(), group, []byte("first")); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(synced, ".") || !slices.Contains(synced, group) {
		t.Errorf("synced %v, want the new group's parent and the group dir", synced)
	}
	failing := &Folder{root: root, fs: osFS{root: root, syncDir: func(*os.Root, string) error { return errors.New("fsync failed") }}}
	if _, err := failing.Put(context.Background(), group, []byte("second")); err == nil {
		t.Error("a blob whose directory did not sync was acknowledged")
	}
}

func TestARetriedPutOfABlobAlreadyThereSyncsItsDirectoryBeforeAcknowledging(t *testing.T) {
	root := t.TempDir()
	group := strings.Repeat("ab", 32)
	failing := &Folder{root: root, fs: osFS{root: root, syncDir: func(_ *os.Root, dir string) error {
		if dir == group {
			return errors.New("fsync failed") // after the rename: the blob is there, its entry not durable
		}
		return nil
	}}}
	if _, err := failing.Put(context.Background(), group, []byte("blob")); err == nil {
		t.Fatal("the failed directory sync was acknowledged")
	}
	var synced []string
	retry := &Folder{root: root, fs: osFS{root: root, syncDir: func(_ *os.Root, dir string) error {
		synced = append(synced, dir)
		return nil
	}}}
	if _, err := retry.Put(context.Background(), group, []byte("blob")); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(synced, group) {
		t.Error("a blob already there was acknowledged without syncing its directory")
	}
}

// A gated folder starts no new call while an earlier one is still stuck: the next one times out at once.
func TestAGatedFolderNeverPilesUpStalledCalls(t *testing.T) {
	s := stalled{entered: make(chan struct{}, 4), release: make(chan struct{})}
	defer close(s.release)
	gate := &Gate{}
	box := &Folder{root: t.TempDir(), fs: s, gate: gate}
	group := strings.Repeat("ab", 32)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, _, err := box.List(ctx, group, ""); done <- err }()
	<-s.entered
	cancel()
	<-done
	for range 3 {
		_, _, err := box.List(context.Background(), group, "")
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("a call while one is stuck = %v", err)
		}
	}
	if len(s.entered) != 0 {
		t.Errorf("%d more calls reached the stalled file system", len(s.entered))
	}
	reopened, err := openGatedFolder(context.Background(), t.TempDir(), s, gate)
	if reopened != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("opening again through the gate = %v, %v", reopened, err)
	}
}

// quick is a file system that answers at once.
type quick struct{}

func (quick) statRoot() error                       { return nil }
func (quick) readDir(string) ([]os.DirEntry, error) { return nil, nil }
func (quick) readFile(string) ([]byte, error)       { return nil, nil }
func (quick) write(string, string, []byte) error    { return nil }
func (quick) sync(string) error                     { return nil }

func TestAGatedFolderLetsEveryFinishedCallBeFollowedAtOnce(t *testing.T) {
	group := strings.Repeat("ab", 32)
	failures := make(chan error, 8)
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			box := &Folder{root: t.TempDir(), fs: quick{}, gate: &Gate{}}
			for range 100000 {
				if _, _, err := box.List(context.Background(), group, ""); err != nil {
					failures <- err
					return
				}
			}
		}()
	}
	wg.Wait()
	close(failures)
	for err := range failures {
		t.Fatalf("a call right after the one before = %v", err)
	}
}

// stallingRead is a file system whose reads hang until released, counting the writes that follow.
type stallingRead struct {
	quick
	entered, release chan struct{}
	writes           *atomic.Int32
	wrote            chan struct{}
}

func (s stallingRead) readFile(string) ([]byte, error) {
	s.entered <- struct{}{}
	<-s.release
	return nil, os.ErrNotExist
}

func (s stallingRead) write(string, string, []byte) error {
	s.writes.Add(1)
	s.wrote <- struct{}{}
	return nil
}

// A folder put whose existence check stalled past its caller asks its check again before it writes.
func TestAFolderPutChecksAgainAfterAStalledExistenceCheck(t *testing.T) {
	var writes atomic.Int32
	fsys := stallingRead{entered: make(chan struct{}, 1), release: make(chan struct{}), writes: &writes, wrote: make(chan struct{}, 1)}
	box := &Folder{root: t.TempDir(), fs: fsys}
	var moved atomic.Bool
	checked := make(chan struct{}, 4)
	check := func(context.Context) error {
		checked <- struct{}{}
		if moved.Load() {
			return errors.New("the step's config moved")
		}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { _, err := box.PutChecked(ctx, strings.Repeat("ab", 32), []byte("late"), check); done <- err }()
	<-fsys.entered
	cancel()
	<-done
	moved.Store(true)
	for len(checked) > 0 {
		<-checked
	}
	close(fsys.release)
	select {
	case <-fsys.wrote:
	case <-checked:
	case <-time.After(5 * time.Second):
	}
	if writes.Load() != 0 {
		t.Error("the stalled put wrote its blob after its step had moved on")
	}
}
