package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/vault"
)

// watchRun is `addition sync watch` running in the background on one machine, on a clock the test turns:
// the watch parks at every wait, and each tick lets it run one more round.
type watchRun struct {
	t      *testing.T
	out    *syncBuffer
	errOut *syncBuffer
	cancel context.CancelFunc
	done   chan int
	exit   int
	exited bool
	parked bool

	mu     sync.Mutex
	now    time.Time
	asleep chan time.Duration
	wake   chan struct{}
}

// startWatch runs `sync watch` with ADDITION_HOME at home; tweak adjusts that machine's edges first.
func startWatch(t *testing.T, base deps, home string, tweak func(*deps), args ...string) *watchRun {
	t.Helper()
	return startWatchWriting(t, nil, base, home, tweak, args...)
}

// startWatchWriting is startWatch with stdout going to out as well as to the events the test reads.
func startWatchWriting(t *testing.T, out io.Writer, base deps, home string, tweak func(*deps), args ...string) *watchRun {
	t.Helper()
	start := time.Now()
	if base.env.Now != nil {
		start = base.env.Now()
	}
	w := &watchRun{t: t, out: &syncBuffer{}, errOut: &syncBuffer{}, done: make(chan int, 1),
		now: start.UTC().Truncate(time.Second), asleep: make(chan time.Duration), wake: make(chan struct{})}
	stdout := io.Writer(w.out)
	if out != nil {
		stdout = out
	}
	d := base
	lookup := base.env.LookupEnv
	d.env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return home, true
		}
		return lookup(key)
	}
	d.env.Now = w.clock
	d.sleep = w.sleep
	d.watchJitter = func(d time.Duration) time.Duration { return d }
	if tweak != nil {
		tweak(&d)
	}
	ctx, cancel := context.WithCancel(context.Background())
	w.cancel = cancel
	go func() { w.done <- executeContext(ctx, append([]string{"sync", "watch"}, args...), stdout, w.errOut, d) }()
	t.Cleanup(func() {
		if !w.exited {
			w.stop()
		}
	})
	return w
}

func (w *watchRun) clock() time.Time {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.now
}

func (w *watchRun) sleep(ctx context.Context, d time.Duration) error {
	select {
	case w.asleep <- d:
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-w.wake:
	case <-ctx.Done():
		return ctx.Err()
	}
	w.mu.Lock()
	w.now = w.now.Add(d)
	w.mu.Unlock()
	return nil
}

// park waits until the watch is asleep (its round done) or has exited.
func (w *watchRun) park() {
	w.t.Helper()
	if w.parked || w.exited {
		return
	}
	select {
	case <-w.asleep:
		w.parked = true
	case w.exit = <-w.done:
		w.exited = true
	case <-time.After(30 * time.Second):
		w.t.Fatalf("the watch neither waited nor exited; events so far:\n%s\nstderr: %s", w.out.String(), w.errOut.String())
	}
}

// tick lets one round run and waits for it to end.
func (w *watchRun) tick() {
	w.t.Helper()
	w.park()
	if w.exited {
		return
	}
	w.wake <- struct{}{}
	w.parked = false
	w.park()
}

// untilUploading lets rounds run until one starts an upload, which then holds it.
func (w *watchRun) untilUploading(max int, putting <-chan struct{}) {
	w.t.Helper()
	for range max {
		w.park()
		w.wake <- struct{}{}
		w.parked = false
		select {
		case <-putting:
			return
		case <-w.asleep:
			w.parked = true
		case <-time.After(30 * time.Second):
			w.t.Fatalf("the watch is stuck; events:\n%s", w.out.String())
		}
	}
	w.t.Fatalf("the watch never started the upload: %s", w.out.String())
}

// until ticks until pred holds over the events, or fails after max rounds.
func (w *watchRun) until(max int, what string, pred func([]watchEvent) bool) []watchEvent {
	w.t.Helper()
	w.park()
	for range max {
		if events := w.events(); pred(events) {
			return events
		}
		if w.exited {
			break
		}
		w.tick()
	}
	if events := w.events(); pred(events) {
		return events
	}
	w.t.Fatalf("the watch never reported %s; events:\n%s\nstderr: %s", what, w.out.String(), w.errOut.String())
	return nil
}

// stop is SIGINT or SIGTERM: the context ends, and the exit code is returned.
func (w *watchRun) stop() int {
	w.t.Helper()
	w.cancel()
	if !w.exited {
		select {
		case w.exit = <-w.done:
		case <-time.After(30 * time.Second):
			w.t.Fatal("the watch did not stop when asked")
		}
		w.exited = true
	}
	return w.exit
}

type watchEvent struct {
	Event     string    `json:"event"`
	At        time.Time `json:"at"`
	Device    string    `json:"device"`
	Group     string    `json:"group"`
	Pushed    int       `json:"pushed"`
	Pulled    int       `json:"pulled"`
	RetryInMS int64     `json:"retry_in_ms"`
	Mailbox   string    `json:"mailbox"`
	Primary   string    `json:"primary"`
	Next      string    `json:"next"`
	Message   string    `json:"message"`
	Error     *struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

func (w *watchRun) events() []watchEvent {
	w.t.Helper()
	var out []watchEvent
	for _, line := range strings.Split(strings.TrimSpace(w.out.String()), "\n") {
		if line == "" {
			continue
		}
		var e watchEvent
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			w.t.Fatalf("a watch line is not JSON: %q", line)
		}
		out = append(out, e)
	}
	return out
}

func has(kind string) func([]watchEvent) bool {
	return func(events []watchEvent) bool { return find(events, kind) != nil }
}

func find(events []watchEvent, kind string) *watchEvent {
	for i := range events {
		if events[i].Event == kind {
			return &events[i]
		}
	}
	return nil
}

func all(events []watchEvent, kind string) []watchEvent {
	var out []watchEvent
	for _, e := range events {
		if e.Event == kind {
			out = append(out, e)
		}
	}
	return out
}

// pairedWatchHarness is two paired machines (the primary and r.other), copied from one snapshot; it returns
// the other machine's device id and the recovery key.
func pairedWatchHarness(t *testing.T) (*rotateHarness, string, string) {
	t.Helper()
	r, both := rotateFrom(t, "watch-paired", func(r *rotateHarness) string {
		key := r.initSync()
		r.pairOther()
		other := decodeSummary(r.t, r.runAt(r.other, "sync", "status").stdout)["device"].(string)
		return other + " " + key
	})
	other, key, _ := strings.Cut(both, " ")
	r.secrets = append(r.secrets, key, strings.ReplaceAll(key, "-", ""))
	return r, other, key
}

func TestSyncWatchNeedsSyncSetUp(t *testing.T) {
	s := newSyncHarness(t)
	s.wantError(s.run("sync", "watch"), ExitUsage, "sync-not-configured")
	s.wantError(s.run("sync", "watch", "--interval", "1ms"), ExitUsage, "usage")
}

// Device B's watch takes A's change without a manual sync, and pushes B's own local write (made as the UI
// server makes it, with no push after it) once the vault has been quiet for the debounce.
func TestSyncWatchKeepsAnotherDeviceCurrentAndPushesLocalWrites(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, nil, "--interval", "1m")
	events := w.until(5, "started and a first pull", has("pulled"))
	if started := events[0]; started.Event != "started" || started.Device != other || started.Group == "" {
		t.Fatalf("the first event = %+v", started)
	}

	if res := r.mustRun("accounts", "remove", "github:old"); strings.Contains(res.stderr, "sync-pending") {
		t.Fatalf("the primary's change stayed local: %s", res.stderr)
	}
	pulls := len(all(w.events(), "pulled"))
	w.until(90, "a pull that took the primary's change", func(events []watchEvent) bool {
		got := all(events, "pulled")
		return len(got) > pulls && got[len(got)-1].Pulled > 0
	})
	ctx := context.Background()
	st := openVaultAt(t, r.deps.env, r.other)
	if _, err := st.GetAccount(ctx, "github", "old"); !errors.Is(err, vault.ErrNotFound) {
		t.Fatalf("the other machine still has github:old after the watch pulled: %v", err)
	}

	// An agent command runs on the watched machine meanwhile.
	if res := r.runAt(r.other, "accounts", "list"); res.code != ExitOK {
		t.Fatalf("accounts list beside the watch: %d %s", res.code, res.stderr)
	}

	w.park()
	wrote := w.clock()
	if err := st.RemoveAccount(ctx, "google-drive", "work"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	events = w.until(20, "a push of the local write", has("pushed"))
	pushed := find(events, "pushed")
	if pushed.Pushed != 1 || pushed.At.Sub(wrote) < 2*time.Second {
		t.Errorf("pushed %d ops at %v after the write; want 1, after the 2s debounce", pushed.Pushed, pushed.At.Sub(wrote))
	}
	r.mustRun("sync")
	if rows := decodeJSON[[]accountRow](t, r.mustRun("accounts", "list")); containsAccount(rows, "google-drive", "work") {
		t.Error("the primary still lists google-drive:work after the watch pushed its removal")
	}

	if code := w.stop(); code != ExitOK {
		t.Fatalf("a stopped watch exits %d: %s", code, w.errOut.String())
	}
	if last := w.events(); last[len(last)-1].Event != "stopped" {
		t.Errorf("the last event = %+v", last[len(last)-1])
	}
	assertOutputHoldsNoSecret(t, w.out.String()+w.errOut.String(), append(r.secrets, fakeClientSecret, fakeRefreshToken, fakeAccessToken, pastedToken, githubOAuthToken)...)
}

func containsAccount(rows []accountRow, provider, alias string) bool {
	for _, row := range rows {
		if row.Provider == provider && row.Alias == alias {
			return true
		}
	}
	return false
}

func assertOutputHoldsNoSecret(t *testing.T, output string, needles ...string) {
	t.Helper()
	for _, needle := range needles {
		if needle != "" && strings.Contains(output, needle) {
			t.Errorf("the watch's output holds %q", needle)
		}
	}
}

// flakyMailbox fails listings as its script says, then passes them through.
type flakyMailbox struct {
	mailbox.Mailbox
	script *[]error
	mu     *sync.Mutex
}

func (f flakyMailbox) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	f.mu.Lock()
	var err error
	if len(*f.script) > 0 {
		err, *f.script = (*f.script)[0], (*f.script)[1:]
	}
	f.mu.Unlock()
	if err != nil {
		return nil, "", err
	}
	return f.Mailbox.List(ctx, group, cursor)
}

func TestSyncWatchBacksOffOnFailuresAndWaitsAsLongAsTheMailboxAsks(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	script := []error{mailbox.ErrUnreachable, mailbox.ErrUnreachable, mailbox.ErrUnreachable, &mailbox.BusyError{RetryAfter: 2 * time.Minute}}
	var mu sync.Mutex
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return flakyMailbox{Mailbox: box, script: &script, mu: &mu}, err
		}
	}, "--interval", "1h")
	events := w.until(400, "a pull after the failures", has("pulled"))
	failures := all(events, "error")
	if len(failures) != 4 {
		t.Fatalf("errors = %+v", failures)
	}
	start := events[0].At
	wantAt := []time.Duration{0, 5 * time.Second, 15 * time.Second, 35 * time.Second}
	wantWait := []int64{5000, 10000, 20000, 120000}
	wantCode := []string{"mailbox-unreachable", "mailbox-unreachable", "mailbox-unreachable", "mailbox-busy"}
	for i, f := range failures {
		if f.At.Sub(start) != wantAt[i] || f.RetryInMS != wantWait[i] || f.Error == nil || f.Error.Code != wantCode[i] {
			t.Errorf("failure %d at +%v, retry in %dms, %+v; want +%v, %dms, %s", i, f.At.Sub(start), f.RetryInMS, f.Error, wantAt[i], wantWait[i], wantCode[i])
		}
	}
	if pulled := find(events, "pulled"); pulled.At.Sub(start) != 155*time.Second {
		t.Errorf("the pull after the rate limit came at +%v, want +155s", pulled.At.Sub(start))
	}

	// One watch per vault; sync status names it.
	s.wantError(s.run("sync", "watch"), ExitUsage, "sync-watch-running")
	status := decodeSummary(t, s.mustRun("sync", "status").stdout)
	watcher, _ := status["watcher"].(map[string]any)
	if watcher["running"] != true || watcher["pid"] != float64(os.Getpid()) || watcher["last_activity"] == nil {
		t.Errorf("sync status while a watch runs: watcher = %v", status["watcher"])
	}
	if code := w.stop(); code != ExitOK {
		t.Fatalf("exit %d: %s", code, w.errOut.String())
	}
	status = decodeSummary(t, s.mustRun("sync", "status").stdout)
	if watcher, _ := status["watcher"].(map[string]any); watcher["running"] != false || watcher["pid"] != nil {
		t.Errorf("sync status after the watch stopped: watcher = %v", status["watcher"])
	}
}

// pausedPut holds every upload until its context ends, telling the test when one started.
type pausedPut struct {
	mailbox.Mailbox
	putting chan struct{}
}

func (p pausedPut) Put(ctx context.Context, _ string, _ []byte) (string, error) {
	select {
	case p.putting <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return "", ctx.Err()
}

// While the watch is stuck uploading, agent commands read and write as usual; stopping it then leaves the
// queued op to be sent by the next sync, once.
func TestSyncWatchNeverBlocksCommandsAndStopsCleanlyMidUpload(t *testing.T) {
	s := newSyncHarness(t)
	s.initSync()
	putting := make(chan struct{}, 1)
	w := startWatch(t, s.deps, s.home, func(d *deps) {
		d.openMailbox = func(ctx context.Context, location string) (mailbox.Mailbox, error) {
			box, err := mailbox.OpenFolderContext(ctx, location)
			return pausedPut{Mailbox: box, putting: putting}, err
		}
	})
	w.until(5, "a first pull", has("pulled"))
	st := openVaultAt(t, s.deps.env, s.home)
	if err := st.RemoveAccount(context.Background(), "clickup", "main"); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()
	w.untilUploading(10, putting)
	s.deps.syncTimeout = 200 * time.Millisecond
	if r := s.run("accounts", "list"); r.code != ExitOK {
		t.Fatalf("accounts list while the watch uploads: %d %s", r.code, r.stderr)
	}
	if r := s.run("accounts", "remove", "slack:team"); r.code != ExitOK {
		t.Fatalf("a write while the watch uploads: %d %s", r.code, r.stderr)
	}
	if code := w.stop(); code != ExitOK {
		t.Fatalf("a watch stopped mid-upload exits %d: %s", code, w.errOut.String())
	}
	if last := w.events(); last[len(last)-1].Event != "stopped" {
		t.Errorf("the last event = %+v", last[len(last)-1])
	}
	s.deps.syncTimeout = 0
	s.mustRun("sync")
	if status := decodeSummary(t, s.mustRun("sync", "status").stdout); status["unpushed"] != 0.0 {
		t.Errorf("after a sync, unpushed = %v", status["unpushed"])
	}
}

func TestSyncWatchStopsWhenThisDeviceIsRemoved(t *testing.T) {
	r, other, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, nil, "--interval", "1m")
	w.until(5, "a first pull", has("pulled"))
	r.atTerminal()
	r.mustRun("sync", "remove", other[:8])
	events := w.until(120, "the removal", has("removed"))
	if !w.exited {
		w.until(5, "an exit", func([]watchEvent) bool { return w.exited })
	}
	if w.exit != ExitPolicyDenied {
		t.Fatalf("a removed device's watch exits %d", w.exit)
	}
	env := decodeError(t, lastLine(w.errOut.String()))
	if env.Error.Code != "device-removed" {
		t.Errorf("error = %+v", env.Error)
	}
	if removed := find(events, "removed"); !strings.Contains(removed.Next, "sync join") {
		t.Errorf("the removed event gives no way back: %+v", removed)
	}
}

func TestSyncWatchReportsATakeoverThatRemovedThisDevice(t *testing.T) {
	r, _, key := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.home, nil, "--interval", "1m")
	w.until(5, "a first pull", has("pulled"))
	r.atTerminal(key)
	if res := r.runAt(r.other, "sync", "primary", "--take"); res.code != ExitOK {
		t.Fatalf("take: %d %s %s", res.code, res.stdout, res.stderr)
	}
	other := decodeSummary(t, r.runAt(r.other, "sync", "status").stdout)["device"].(string)
	events := w.until(120, "the takeover", has("removed"))
	takeover := find(events, "takeover")
	if takeover == nil || takeover.Primary != other {
		t.Errorf("takeover event = %+v", takeover)
	}
	w.until(5, "an exit", func([]watchEvent) bool { return w.exited })
	if w.exit != ExitPolicyDenied {
		t.Errorf("exit %d", w.exit)
	}
}

func TestSyncWatchFollowsAMoveWithGuidanceAndNeverJoins(t *testing.T) {
	r, _, _ := pairedWatchHarness(t)
	w := startWatch(t, r.deps, r.other, nil, "--interval", "1m")
	w.until(5, "a first pull", has("pulled"))
	r.tty.Reset()
	r.atTerminal()
	r.mustRun("sync", "move", privateTempDir(t))
	if key := recoveryKeyText.FindString(r.tty.String()); key != "" {
		r.secrets = append(r.secrets, key, strings.ReplaceAll(key, "-", ""))
	}
	events := w.until(120, "the move", has("moved"))
	moved := find(events, "moved")
	if !strings.Contains(moved.Next, "sync join") {
		t.Errorf("moved event = %+v", moved)
	}
	for range 70 {
		w.tick()
	}
	if w.exited {
		t.Fatalf("the watch stopped after a move: %d %s", w.exit, w.errOut.String())
	}
	if n := len(all(w.events(), "moved")); n != 1 {
		t.Errorf("the move was reported %d times", n)
	}
	if status := decodeSummary(t, r.runAt(r.other, "sync", "status").stdout); status["role"] != "moved" {
		t.Errorf("the watched device's role after the move = %v", status["role"])
	}
	if code := w.stop(); code != ExitOK {
		t.Errorf("exit %d", code)
	}
}
