package cli

import (
	"context"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/zalando/go-keyring"

	"github.com/runagent-dev/addition/internal/vault"
)

// The S1c walk-through tests run in parallel: their environment is injected rather than set, and the paired
// machines most of them start from are built once per shape and copied.

var keyringMock sync.Once

// isolatedEnv is isolatedHome for a test that runs in parallel: the data-dir variables reach addition through an
// injected lookup, never the process environment.
func isolatedEnv(t *testing.T) (string, vault.Env) {
	t.Helper()
	keyringMock.Do(keyring.MockInit)
	home := filepath.Join(privateTempDir(t), "addition")
	vars := map[string]string{"ADDITION_HOME": home, "HOME": privateTempDir(t), "XDG_DATA_HOME": privateTempDir(t)}
	env := vault.OSEnv()
	env.LookupEnv = func(key string) (string, bool) {
		if v, ok := vars[key]; ok {
			return v, true
		}
		if key == "ADDITION_MASTER_KEY" {
			return "", false
		}
		return os.LookupEnv(key)
	}
	return home, env
}

var parallelTests sync.Map

// markParallel runs t in parallel, once however many harnesses it builds.
func markParallel(t *testing.T) {
	if _, marked := parallelTests.LoadOrStore(t, true); !marked {
		t.Parallel()
	}
}

// parallelHarness is newHarness for a test that runs in parallel: its environment is injected, never set.
func parallelHarness(t *testing.T) *harness {
	t.Helper()
	markParallel(t)
	home, env := isolatedEnv(t)
	return buildHarness(t, home, env, true)
}

// newParallelSyncHarness is newSyncHarness for a test that runs in parallel.
func newParallelSyncHarness(t *testing.T) *syncHarness {
	t.Helper()
	return syncHarnessOn(bundleHarnessOn(parallelHarness(t)))
}

// rotateSnapshot is a rotate harness's machines after some setup: the primary's and the other machine's data
// dirs, the mailbox folder, what the fake issued, and the other machine's device id.
type rotateSnapshot struct {
	dir    string
	issued map[string][]string
	tokens int
	other  string
}

var (
	snapshotRoot  string
	snapshotsMu   sync.Mutex
	snapshotsMade = map[string]*rotateSnapshot{}
)

func TestMain(m *testing.M) {
	code := m.Run()
	if snapshotRoot != "" {
		_ = os.RemoveAll(snapshotRoot)
	}
	os.Exit(code)
}

// rotateFrom is a parallel rotate harness in the state build leaves a fresh one in: the first test of a shape
// builds it and keeps a copy, later ones start from that copy. build returns the other machine's device id.
func rotateFrom(t *testing.T, shape string, build func(*rotateHarness) string) (*rotateHarness, string) {
	t.Helper()
	markParallel(t)
	return snapshotOrBuild(t, shape, build)
}

// snapshotOrBuild is rotateFrom for a test that already runs in parallel.
func snapshotOrBuild(t *testing.T, shape string, build func(*rotateHarness) string) (*rotateHarness, string) {
	t.Helper()
	snapshotsMu.Lock()
	defer snapshotsMu.Unlock()
	if snap := snapshotsMade[shape]; snap != nil {
		r := rotateHarnessOn(t, false)
		r.restore(snap)
		return r, snap.other
	}
	r := rotateHarnessOn(t, true)
	other := build(r)
	snapshotsMade[shape] = r.snapshot(shape, other)
	return r, other
}

// removedRotateHarness is newRotateHarness after removeOther.
func removedRotateHarness(t *testing.T) *rotateHarness {
	t.Helper()
	r, _ := rotateFrom(t, "removed", func(r *rotateHarness) string { r.removeOther(); return "" })
	return r
}

// movedRotateHarness is newRotateHarness after movedHome; it returns the new home's device id.
func movedRotateHarness(t *testing.T) (*rotateHarness, string) {
	t.Helper()
	return rotateFrom(t, "moved", (*rotateHarness).movedHome)
}

func (r *rotateHarness) snapshot(shape, other string) *rotateSnapshot {
	r.t.Helper()
	if snapshotRoot == "" {
		dir, err := os.MkdirTemp("", "addition-s1c-snapshots-")
		if err != nil {
			r.t.Fatal(err)
		}
		snapshotRoot = dir
	}
	dir := filepath.Join(snapshotRoot, shape)
	for name, src := range map[string]string{"home": r.home, "other": r.other, "folder": r.folder} {
		copyTree(r.t, src, filepath.Join(dir, name))
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	issued := map[string][]string{}
	for app, tokens := range r.issued {
		issued[app] = slices.Clone(tokens)
	}
	return &rotateSnapshot{dir: dir, issued: issued, tokens: r.tokens, other: other}
}

// restore fills this harness's data dirs and mailbox from snap and points both machines at this mailbox.
func (r *rotateHarness) restore(snap *rotateSnapshot) {
	r.t.Helper()
	for name, dst := range map[string]string{"home": r.home, "other": r.other, "folder": r.folder} {
		copyTree(r.t, filepath.Join(snap.dir, name), dst)
	}
	r.mu.Lock()
	r.issued = map[string][]string{}
	maps.Copy(r.issued, snap.issued)
	for app, tokens := range r.issued {
		r.issued[app] = slices.Clone(tokens)
	}
	r.tokens = snap.tokens
	r.mu.Unlock()
	for _, home := range []string{r.home, r.other} {
		r.pointAtMailbox(home)
	}
}

// pointAtMailbox rewrites the mailbox location the machine at home keeps to this harness's folder.
func (r *rotateHarness) pointAtMailbox(home string) {
	ctx := context.Background()
	st := openVaultAt(r.t, r.deps.env, home)
	err := st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		raw, found, err := tx.SyncValue(ctx, "config")
		if err != nil || !found {
			return err
		}
		var cfg map[string]any
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			return err
		}
		cfg["location"] = r.folder
		data, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		return tx.SetSyncValue(ctx, "config", string(data))
	})
	if err != nil {
		r.t.Fatal(err)
	}
	_ = st.Close()
}

// copyTree copies the files under src into dst, keeping their modes.
func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			if err := os.MkdirAll(target, info.Mode().Perm()); err != nil {
				return err
			}
			return os.Chmod(target, info.Mode().Perm())
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, info.Mode().Perm())
	})
	if err != nil {
		t.Fatal(err)
	}
}
