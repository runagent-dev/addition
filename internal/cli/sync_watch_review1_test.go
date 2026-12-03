package cli

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/mailboxserve"
	"github.com/runagent-dev/addition/internal/runlock"
)

func TestSyncWatchRefusesAnIntervalOutOfRange(t *testing.T) {
	s := newSyncHarness(t)
	for _, interval := range []string{"0", "9s", "100000h"} {
		s.wantError(s.run("sync", "watch", "--interval", interval), ExitUsage, "usage")
	}
}

// unreachableMailbox is a mailbox that cannot be opened.
func unreachableMailbox(d *deps) {
	d.openMailbox = func(context.Context, string) (mailbox.Mailbox, error) { return nil, mailbox.ErrUnreachable }
}

// A removal this device already recorded (by another command's pull) stops the watch even while its own
// mailbox cannot be reached.
func TestSyncWatchSeesALocallyRecordedRemovalWithoutTheMailbox(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, unreachableMailbox, "--interval", "1m")
	w.until(5, "a failed first step", has("error"))
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	r.runAt(r.other, "sync")
	w.until(120, "the removal", has("removed"))
	w.until(5, "an exit", func([]watchEvent) bool { return w.exited })
	if w.exit != ExitPolicyDenied {
		t.Errorf("exit %d", w.exit)
	}
}

// A device removed and then moved away from in one pull is removed: it has no group to rejoin by itself.
func TestSyncWatchTakesARemovalOverAMove(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	r.tty.Reset()
	r.atTerminal()
	r.mustRun("sync", "move", privateTempDir(t))
	w := startWatch(t, r.deps, r.other, nil, "--interval", "1m")
	events := w.until(10, "the removal", has("removed"))
	if find(events, "moved") != nil {
		t.Errorf("a removed device was told to follow the move: %+v", events)
	}
	w.until(5, "an exit", func([]watchEvent) bool { return w.exited })
	if w.exit != ExitPolicyDenied {
		t.Errorf("exit %d", w.exit)
	}
}

// A takeover the very first pull brings is reported: the baseline comes from what the device knew before.
func TestSyncWatchReportsATakeoverItsFirstPullFinds(t *testing.T) {
	r, _, key := pairedWatchHarness(t)
	r.atTerminal(key)
	if res := r.runAt(r.other, "sync", "primary", "--take"); res.code != ExitOK {
		t.Fatalf("take: %d %s", res.code, res.stderr)
	}
	w := startWatch(t, r.deps, r.home, nil)
	events := w.until(10, "the removal", has("removed"))
	if find(events, "takeover") == nil {
		t.Errorf("no takeover event: %+v", events)
	}
}

// failingPuts refuses every upload; listings and reads work.
type failingPuts struct{ mailbox.Mailbox }

func (failingPuts) Put(context.Context, string, []byte) (string, error) {
	return "", mailbox.ErrUnreachable
}

func TestSyncWatchReportsThePullBeforeAFailedPush(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	st := openVaultAt(t, s.deps.env, s.home)
	if err := st.RemoveAccount(context.Background(), "clickup", "main"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return failingPuts{box}, err
		}
	})
	events := w.until(5, "the failed push", has("error"))
	if len(events) < 3 || events[1].Event != "pulled" || events[2].Event != "error" {
		t.Errorf("events = %+v, want started, pulled, error", events)
	}
}

// blockedOutput is a stdout nobody reads: every write hangs until the test ends.
type blockedOutput struct {
	entered chan struct{}
	release chan struct{}
}

func (b blockedOutput) Write(p []byte) (int, error) {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return len(p), nil
}

func TestSyncWatchStopsAndLetsGoOfItsLockWhenStdoutIsStuck(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	out := blockedOutput{entered: make(chan struct{}, 1), release: make(chan struct{})}
	t.Cleanup(func() { close(out.release) })
	w := startWatchWriting(t, out, s.deps, s.home, nil)
	select {
	case <-out.entered:
	case <-time.After(30 * time.Second):
		t.Fatal("the watch never wrote")
	}
	w.stop()
	status := decodeSummary(t, s.mustRun("sync", "status").stdout)
	if watcher, _ := status["watcher"].(map[string]any); watcher["running"] != false {
		t.Errorf("after the stop, watcher = %v", status["watcher"])
	}
}

// A record left by another process, beside a lock its pid does not hold, is not a running watch.
func TestSyncStatusTrustsOnlyARecordOfTheLockHolder(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	lock, err := runlock.TryLock(filepath.Join(s.home, "sync-watch.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer runlock.Unlock(lock)
	if _, err := lock.WriteString("999999"); err != nil {
		t.Fatal(err)
	}
	record, _ := json.Marshal(map[string]any{"pid": 12345, "started_at": time.Now(), "last_activity": time.Now()})
	if err := os.WriteFile(filepath.Join(s.home, "sync-watch.json"), record, 0o600); err != nil {
		t.Fatal(err)
	}
	status := decodeSummary(t, s.mustRun("sync", "status").stdout)
	if watcher, _ := status["watcher"].(map[string]any); watcher["running"] != false || watcher["pid"] != nil {
		t.Errorf("a record of another pid = %v", status["watcher"])
	}
}

func TestSyncStatusShowsTheWatcherWhenTheMailboxIsUnreachable(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	w := startWatch(t, s.deps, s.home, nil)
	w.until(5, "a first pull", has("pulled"))
	unreachableMailbox(&s.deps)
	r := s.run("sync", "status")
	if r.code != ExitOK {
		t.Fatalf("status with the mailbox unreachable: %d %s", r.code, r.stderr)
	}
	if watcher, _ := decodeSummary(t, r.stdout)["watcher"].(map[string]any); watcher["running"] != true || watcher["pid"] != float64(os.Getpid()) {
		t.Errorf("watcher = %v", watcher)
	}
}

// The watch keeps its runtime files where the vault was opened, even if the data dir's symlink is pointed
// elsewhere afterwards.
func TestSyncWatchKeepsItsFilesInTheDataDirItOpened(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	link := filepath.Join(privateTempDir(t), "link")
	if err := os.Symlink(s.home, link); err != nil {
		t.Fatal(err)
	}
	w := startWatch(t, s.deps, link, nil, "--interval", "10s")
	w.until(5, "a first pull", has("pulled"))
	elsewhere := privateTempDir(t)
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, link); err != nil {
		t.Fatal(err)
	}
	pulls := len(all(w.events(), "pulled"))
	w.until(30, "another pull", func(events []watchEvent) bool { return len(all(events, "pulled")) > pulls })
	if entries, _ := os.ReadDir(elsewhere); len(entries) != 0 {
		t.Errorf("the watch wrote %v into the retargeted link", entries)
	}
	data, err := os.ReadFile(filepath.Join(s.home, "sync-watch.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rec struct {
		LastActivity time.Time `json:"last_activity"`
	}
	if json.Unmarshal(data, &rec) != nil || rec.LastActivity.Before(w.events()[0].At.Add(10*time.Second)) {
		t.Errorf("the record in the data dir was not kept current: %s", data)
	}
}

// Every step talks to a network mailbox over the same connections, not a new client each time.
func TestSyncWatchReusesItsConnectionsToANetworkMailbox(t *testing.T) {
	s := newSyncHarness(t)
	srv, err := mailboxserve.New(mailboxserve.Config{Dir: privateTempDir(t), Now: s.clock.Now, Log: discard{},
		Limits: mailboxserve.Limits{PerSecond: 1e6, Burst: 1 << 30}})
	if err != nil {
		t.Fatal(err)
	}
	var conns atomic.Int32
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	ts.Start()
	t.Cleanup(func() { ts.Close(); _ = srv.Close() })
	s.initSyncAt(ts.URL, s.setupCode(srv))
	w := startWatch(t, s.deps, s.home, nil, "--interval", "10s")
	w.until(5, "a first pull", has("pulled"))
	before := conns.Load()
	w.until(200, "fifteen pulls", func(events []watchEvent) bool { return len(all(events, "pulled")) >= 16 })
	if grew := conns.Load() - before; grew > 2 {
		t.Errorf("fifteen pulls opened %d new connections", grew)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

// An environment-started watch never writes its environment's bucket credentials over the sealed copy a
// later command renewed; it uses the sealed copy.
func TestSyncWatchNeverClobbersRenewedBucketCredentials(t *testing.T) {
	s := newSyncHarness(t)
	bucket := &fakeBucket{objects: map[string][]byte{}, expired: map[string]bool{}}
	ts := httptest.NewServer(bucket)
	t.Cleanup(ts.Close)
	s.secrets = append(s.secrets, s3TestSecret, "session-token-one", "session-token-two")
	location := "s3://bucket/sync?endpoint=" + url.QueryEscape(ts.URL) + "&region=us-east-1"
	lookup := s.deps.env.LookupEnv
	var mu sync.Mutex
	token, withEnv := "session-token-one", true
	envWith := func(fixed string) func(string) (string, bool) {
		return func(key string) (string, bool) {
			mu.Lock()
			on, current := withEnv, token
			mu.Unlock()
			if fixed != "" {
				on, current = true, fixed
			}
			if on {
				switch key {
				case "AWS_ACCESS_KEY_ID":
					return s3TestKeyID, true
				case "AWS_SECRET_ACCESS_KEY":
					return s3TestSecret, true
				case "AWS_SESSION_TOKEN":
					return current, true
				}
			}
			return lookup(key)
		}
	}
	s.deps.env.LookupEnv = envWith("")
	s.initSyncAt(location)
	watchEnv := envWith("session-token-one")
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.env.LookupEnv = func(key string) (string, bool) {
			if key == "ADDITION_HOME" {
				return s.home, true
			}
			return watchEnv(key)
		}
	}, "--interval", "10s")
	w.until(5, "a first pull", has("pulled"))

	bucket.mu.Lock()
	bucket.expired["session-token-one"] = true
	bucket.mu.Unlock()
	mu.Lock()
	token = "session-token-two"
	mu.Unlock()
	s.mustRun("sync") // renews the sealed copy from the environment
	pulls := len(all(w.events(), "pulled"))
	events := w.until(30, "a pull after the renewal", func(events []watchEvent) bool {
		return len(all(events, "pulled")) > pulls || len(all(events, "error")) > 0
	})
	if errs := all(events, "error"); len(errs) > 0 {
		t.Fatalf("the watch used its stale environment: %+v", errs[0].Error)
	}
	w.stop()
	mu.Lock()
	withEnv = false
	mu.Unlock()
	if r := s.run("sync"); r.code != ExitOK {
		t.Fatalf("the sealed copy was overwritten by the watch: exit %d %s", r.code, r.stderr)
	}
}

// A step whose mailbox always times out still reads the device's own membership, on a context of its own.
func TestSyncWatchChecksMembershipAfterAStepThatTimedOut(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, func(d *deps) {
		d.syncCommandTimeout = 50 * time.Millisecond
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return stalledMailbox{Mailbox: box}, err
		}
	}, "--interval", "1m")
	w.until(5, "a timed-out first step", has("error"))
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	r.runAt(r.other, "sync")
	w.until(120, "the removal", has("removed"))
}

// The watch names its mailbox the way a moved change's is shown: a folder by its last element only.
func TestSyncWatchShowsOnlyTheSanitisedLocation(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	w := startWatch(t, s.deps, s.home, nil)
	started := w.until(5, "a first pull", has("pulled"))[0]
	if started.Mailbox != "folder "+filepath.Base(s.folder) {
		t.Errorf("started names its mailbox %q", started.Mailbox)
	}
}

// When the sealed bucket credentials are refused and the watch's own environment holds others, it tries
// those once, without storing them.
func TestSyncWatchFallsBackToItsEnvironmentWhenTheSealedCredentialsAreRefused(t *testing.T) {
	s := newSyncHarness(t)
	bucket := &fakeBucket{objects: map[string][]byte{}, expired: map[string]bool{}}
	ts := httptest.NewServer(bucket)
	t.Cleanup(ts.Close)
	s.secrets = append(s.secrets, s3TestSecret, "session-token-one", "session-token-two")
	location := "s3://bucket/sync?endpoint=" + url.QueryEscape(ts.URL) + "&region=us-east-1"
	lookup := s.deps.env.LookupEnv
	envWith := func(token string) func(string) (string, bool) {
		return func(key string) (string, bool) {
			switch key {
			case "AWS_ACCESS_KEY_ID":
				return s3TestKeyID, true
			case "AWS_SECRET_ACCESS_KEY":
				return s3TestSecret, true
			case "AWS_SESSION_TOKEN":
				if token != "" {
					return token, true
				}
			}
			return lookup(key)
		}
	}
	s.deps.env.LookupEnv = envWith("session-token-one")
	s.initSyncAt(location)
	bucket.mu.Lock()
	bucket.expired["session-token-one"] = true
	bucket.mu.Unlock()
	watchEnv := envWith("session-token-two")
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.env.LookupEnv = func(key string) (string, bool) {
			if key == "ADDITION_HOME" {
				return s.home, true
			}
			return watchEnv(key)
		}
	})
	events := w.until(5, "a first step", func(events []watchEvent) bool { return has("pulled")(events) || has("error")(events) })
	if errs := all(events, "error"); len(errs) > 0 {
		t.Fatalf("the watch did not fall back to its environment: %+v", errs[0].Error)
	}
	w.stop()
	s.deps.env.LookupEnv = lookup
	s.wantError(s.run("sync"), ExitPolicyDenied, "mailbox-denied") // the sealed copy is still the old one
}

// A removal another process records is noticed by the push its commit schedules, even with nothing to push.
func TestSyncWatchChecksMembershipAfterANoOpPush(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, nil, "--interval", "1h")
	w.until(5, "a first pull", has("pulled"))
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	r.runAt(r.other, "sync")
	w.until(30, "the removal", has("removed"))
}

// An error event never carries a path or an operating system's own words.
func TestSyncWatchErrorEventsCarryNoPathOrSystemText(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.openMailbox = func(context.Context, string) (mailbox.Mailbox, error) {
			return nil, &os.PathError{Op: "open", Path: "/secret/share/addition", Err: os.ErrPermission}
		}
	})
	events := w.until(5, "an error", has("error"))
	for _, e := range all(events, "error") {
		if e.Error == nil || strings.Contains(e.Error.Message, "/secret") || strings.Contains(e.Error.Message, "permission denied") {
			t.Errorf("error event = %+v", e.Error)
		}
	}
}

// putsFailOnce refuses the first upload only.
type putsFailOnce struct {
	mailbox.Mailbox
	failed *atomic.Bool
}

func (p putsFailOnce) Put(ctx context.Context, group string, blob []byte) (string, error) {
	if p.failed.CompareAndSwap(false, true) {
		return "", mailbox.ErrUnreachable
	}
	return p.Mailbox.Put(ctx, group, blob)
}

// A backlog whose first push fails is pushed again after the backoff, not at the next pull.
func TestSyncWatchRetriesAFailedBacklogPushAfterTheBackoff(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	st := openVaultAt(t, s.deps.env, s.home)
	if err := st.RemoveAccount(context.Background(), "clickup", "main"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	var failed atomic.Bool
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return putsFailOnce{Mailbox: box, failed: &failed}, err
		}
	}, "--interval", "1h")
	w.until(30, "the backlog pushed", has("pushed"))
}

// countingLists counts the mailbox listings a watch makes.
type countingLists struct {
	mailbox.Mailbox
	lists *atomic.Int32
}

func (c countingLists) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	c.lists.Add(1)
	return c.Mailbox.List(ctx, group, cursor)
}

// A device whose group moved, holding changes it cannot send until it rejoins, stays quiet: its own futile
// pushes do not wake it again and again.
func TestSyncWatchStaysIdleWhileMovedWithQueuedChanges(t *testing.T) {
	r, _, _ := pairedWatchHarness(t)
	r.tty.Reset()
	r.atTerminal()
	r.mustRun("sync", "move", privateTempDir(t))
	st := openVaultAt(t, r.deps.env, r.other)
	if err := st.RemoveAccount(context.Background(), "github", "old"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	var lists atomic.Int32
	w := startWatch(t, r.deps, r.other, func(d *deps) {
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return countingLists{Mailbox: box, lists: &lists}, err
		}
	}, "--interval", "1h")
	w.until(10, "the move", has("moved"))
	for range 5 {
		w.tick()
	}
	settled := lists.Load()
	for range 40 {
		w.tick()
	}
	if more := lists.Load() - settled; more > 0 {
		t.Errorf("a moved device kept reading its old mailbox: %d more listings in 40 idle rounds", more)
	}
}

// The watch reads the config and the membership it reports on as one snapshot: a switch committed between
// the two never mixes them (here it would hide a recorded removal behind another group's config).
func TestSyncWatchReadsConfigAndMembershipTogether(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	r.runAt(r.other, "sync")
	var once sync.Once
	w := startWatch(t, r.deps, r.other, func(d *deps) {
		d.beforeWatchStatus = func() {
			once.Do(func() {
				st := openVaultAt(t, r.deps.env, r.other)
				defer st.Close()
				ctx := context.Background()
				raw, _, err := st.SyncValue(ctx, "config")
				if err != nil {
					t.Error(err)
					return
				}
				var cfg map[string]any
				_ = json.Unmarshal([]byte(raw), &cfg)
				cfg["group"] = strings.Repeat("cd", 32)
				data, _ := json.Marshal(cfg)
				if err := st.SetSyncValue(ctx, "config", string(data)); err != nil {
					t.Error(err)
				}
			})
		}
	}, "--interval", "1h")
	w.until(10, "the removal", has("removed"))
}

// sync status reads the watch record only from a small regular file: a FIFO never holds it, and an
// oversized record is not trusted.
func TestSyncStatusReadsTheWatchRecordSafely(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	lock, err := runlock.TryLock(filepath.Join(s.home, "sync-watch.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer runlock.Unlock(lock)
	if err := runlock.WriteOwner(lock, os.Getpid()); err != nil {
		t.Fatal(err)
	}
	record := filepath.Join(s.home, "sync-watch.json")
	status := func() map[string]any {
		t.Helper()
		done := make(chan result, 1)
		go func() { done <- s.run("sync", "status") }()
		select {
		case r := <-done:
			if r.code != ExitOK {
				t.Fatalf("status: %d %s", r.code, r.stderr)
			}
			watcher, _ := decodeSummary(t, r.stdout)["watcher"].(map[string]any)
			return watcher
		case <-time.After(10 * time.Second):
			t.Fatal("sync status hung on the watch record")
			return nil
		}
	}
	if err := mkfifoAt(record); err == nil {
		if watcher := status(); watcher["running"] != false {
			t.Errorf("a FIFO record = %v", watcher)
		}
		_ = os.Remove(record)
	}
	body, _ := json.Marshal(map[string]any{"pid": os.Getpid(), "started_at": time.Now(), "last_activity": time.Now()})
	if err := os.WriteFile(record, append(body, []byte(strings.Repeat(" ", 128<<10))...), 0o600); err != nil {
		t.Fatal(err)
	}
	if watcher := status(); watcher["running"] != false {
		t.Errorf("an oversized record = %v", watcher)
	}
}
