package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/runlock"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// `sync watch` timing (docs/sync-plan.md §5.11).
const (
	MinWatchInterval = 10 * time.Second
	// watchDebounce is how long the vault must stay quiet after a local write before it is pushed;
	// watchMaxDelay bounds that wait while writes keep coming.
	watchDebounce    = 2 * time.Second
	watchMaxDelay    = 10 * time.Second
	watchBackoffBase = 5 * time.Second
	watchBackoffMax  = 10 * time.Minute
	watchLockFile    = "sync-watch.lock"
	watchRecordFile  = "sync-watch.json"
)

// WatchOptions are `sync watch`'s: how often it pulls, and where its JSON lines go.
type WatchOptions struct {
	Interval time.Duration
	Events   io.Writer
}

// WatchEvent is one JSON line of `sync watch`. It names devices and groups, never an account or a secret.
type WatchEvent struct {
	Event     string    `json:"event"`
	At        time.Time `json:"at"`
	Group     string    `json:"group,omitempty"`
	Device    string    `json:"device,omitempty"`
	Mailbox   string    `json:"mailbox,omitempty"`
	IntervalS int64     `json:"pull_interval_s,omitempty"`
	*syncengine.Report
	Primary   string      `json:"primary,omitempty"`
	Takeovers int64       `json:"takeovers,omitempty"`
	Devices   []string    `json:"devices,omitempty"`
	Remaining int         `json:"remaining,omitempty"`
	Error     *ErrorFrame `json:"error,omitempty"`
	RetryInMS int64       `json:"retry_in_ms,omitempty"`
	Message   string      `json:"message,omitempty"`
	Next      string      `json:"next,omitempty"`
}

// ErrorFrame is an error inside a watch event, shaped like the error envelope.
type ErrorFrame struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// Watch event kinds.
const (
	watchStarted     = "started"
	watchPushed      = "pushed"
	watchPulled      = "pulled"
	watchError       = "error"
	watchRemoved     = "removed"
	watchMoved       = "moved"
	watchJoined      = "joined"
	watchWaiting     = "waiting"
	watchTakeover    = "takeover"
	watchHalted      = "halted"
	watchMisbehaving = "misbehaving"
	watchRotation    = "rotation"
	watchStopped     = "stopped"
)

// WatcherStatus is what `sync status` says about a running `sync watch`, read from its lock and record.
type WatcherStatus struct {
	Running      bool       `json:"running"`
	PID          int        `json:"pid,omitempty"`
	StartedAt    *time.Time `json:"started_at,omitempty"`
	LastActivity *time.Time `json:"last_activity,omitempty"`
}

type watchRecord struct {
	PID          int       `json:"pid"`
	StartedAt    time.Time `json:"started_at"`
	LastActivity time.Time `json:"last_activity"`
}

// SyncWatch keeps this device current until ctx ends: it pushes soon after a local write, pulls every
// interval, backs off while the mailbox fails, and reports each step as a JSON line. It never prompts and
// never changes membership. A device removed from its group stops it with `device-removed`.
func (s *Service) SyncWatch(ctx context.Context, o WatchOptions) error {
	if o.Interval == 0 {
		o.Interval = defaultSyncPullInterval
	}
	if o.Interval < MinWatchInterval {
		return usageError(fmt.Sprintf("--interval must be at least %v", MinWatchInterval))
	}
	c, err := s.loadCatalog()
	if err != nil {
		return err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err == nil && !found {
		err = syncengine.ErrNotConfigured
	}
	if err != nil {
		return syncError(err)
	}
	home, err := vault.ResolveHome(s.d.Env)
	if err != nil {
		return vaultError(err)
	}
	lock, err := s.claimWatch(ctx, home)
	if err != nil {
		return err
	}
	defer runlock.Unlock(lock)
	changes, err := st.WatchChanges(ctx)
	if err != nil {
		return vaultError(err)
	}
	defer changes.Close()
	w := &watch{s: s, catalog: c, store: st, changes: changes, home: home, interval: o.Interval,
		out: json.NewEncoder(o.Events), started: s.now(), group: cfg.Group}
	w.out.SetEscapeHTML(false)
	return w.run(ctx)
}

// claimWatch takes the vault's watch lock; a status probe holds it only for an instant, so a refusal is
// tried again before it is believed.
func (s *Service) claimWatch(ctx context.Context, home string) (*os.File, error) {
	name := filepath.Join(home, watchLockFile)
	for attempt := 0; ; attempt++ {
		f, err := runlock.TryLock(name)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, runlock.ErrLocked) {
			return nil, &Error{Code: "vault", Exit: ExitInternal, Message: "cannot take the sync watch lock in the data dir"}
		}
		if attempt == 2 {
			return nil, &Error{Code: "sync-watch-running", Exit: ExitUsage,
				Message: "another `addition sync watch` already keeps this vault current; `addition sync status` shows it"}
		}
		t := time.NewTimer(20 * time.Millisecond)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, interrupted()
		case <-t.C:
		}
	}
}

// watcherStatus reads the watch lock and record in the data dir; it changes nothing.
func (s *Service) watcherStatus() WatcherStatus {
	home, err := vault.ResolveHome(s.d.Env)
	if err != nil {
		return WatcherStatus{}
	}
	if held, err := runlock.Held(filepath.Join(home, watchLockFile)); err != nil || !held {
		return WatcherStatus{}
	}
	out := WatcherStatus{Running: true}
	var rec watchRecord
	if data, err := os.ReadFile(filepath.Join(home, watchRecordFile)); err == nil && json.Unmarshal(data, &rec) == nil {
		out.PID, out.StartedAt, out.LastActivity = rec.PID, &rec.StartedAt, &rec.LastActivity
	}
	return out
}

// watch is one run of `sync watch`.
type watch struct {
	s        *Service
	catalog  *catalog.Catalog
	store    *vault.Store
	changes  *vault.ChangeWatcher
	home     string
	interval time.Duration
	out      *json.Encoder
	started  time.Time

	nextPull    time.Time
	pushDue     time.Time
	firstChange time.Time
	retryAt     time.Time
	failures    int

	// What the device last reported, so each membership event is told once.
	group       string
	checked     bool
	takeovers   int64
	halted      bool
	misbehaving []string
	movedGroup  string
	waiting     bool
	remaining   int
}

func (w *watch) run(ctx context.Context) error {
	if err := w.emit(WatchEvent{Event: watchStarted, Group: w.group, Device: w.device(ctx), Mailbox: w.mailbox(ctx),
		IntervalS: int64(w.interval / time.Second)}); err != nil {
		return err
	}
	w.nextPull = w.s.now()
	w.noteActivity()
	for {
		now := w.s.now()
		if changed, err := w.changes.Changed(ctx); err == nil && changed {
			w.schedulePush(now)
		}
		if !now.Before(w.retryAt) {
			var err error
			switch {
			case !now.Before(w.nextPull):
				err = w.step(ctx, w.pull)
			case !w.pushDue.IsZero() && !now.Before(w.pushDue):
				err = w.step(ctx, w.push)
			}
			if err != nil {
				return err
			}
		}
		if ctx.Err() != nil || w.s.sleep(ctx, w.s.d.PollInterval) != nil || ctx.Err() != nil {
			return w.emit(WatchEvent{Event: watchStopped})
		}
	}
}

// schedulePush pushes once the vault has been quiet for the debounce, or the first write waited long enough.
func (w *watch) schedulePush(now time.Time) {
	if w.pushDue.IsZero() {
		w.firstChange = now
	}
	w.pushDue = now.Add(watchDebounce)
	if limit := w.firstChange.Add(watchMaxDelay); w.pushDue.After(limit) {
		w.pushDue = limit
	}
}

// step runs one push or pull, bounded like an explicit sync command, then, when it reached the mailbox,
// reports membership news. Only a stop (ctx ended) or this device's removal ends the watch; any other
// failure waits and tries again.
func (w *watch) step(ctx context.Context, do func(context.Context, *syncengine.Engine) (bool, error)) error {
	stepCtx, cancel := w.s.commandContext(ctx, false)
	defer cancel()
	eng, cfg, err := w.engine(stepCtx)
	if err == nil && cfg.Joining != nil {
		w.pushDue, w.nextPull = time.Time{}, w.s.now().Add(w.interval)
		return w.waitForJoin()
	}
	w.waiting = false
	reached := false
	if err == nil {
		reached, err = do(stepCtx, eng)
	}
	if ctx.Err() != nil {
		return nil
	}
	if err != nil {
		if failed := w.failed(err); failed != nil {
			return failed
		}
	} else {
		w.failures, w.retryAt = 0, time.Time{}
	}
	w.noteActivity()
	if eng == nil || !reached && err == nil {
		return nil
	}
	return w.check(stepCtx, eng, cfg)
}

func (w *watch) engine(ctx context.Context) (*syncengine.Engine, syncengine.Config, error) {
	cfg, found, err := syncengine.LoadConfig(ctx, w.store)
	if err == nil && !found {
		err = syncengine.ErrNotConfigured
	}
	if err != nil {
		return nil, cfg, err
	}
	eng, err := w.s.newEngine(ctx, w.catalog, w.store, cfg.Location)
	return eng, cfg, err
}

func (w *watch) waitForJoin() error {
	if w.waiting {
		return nil
	}
	w.waiting = true
	return w.emit(WatchEvent{Event: watchWaiting, Message: "this device's join is not finished",
		Next: "finish it with `addition sync join` at a terminal; the watch carries on once it is confirmed"})
}

// push uploads this device's queued ops; a commit that queued none (a pull's own, say) costs one local read.
func (w *watch) push(ctx context.Context, eng *syncengine.Engine) (bool, error) {
	if n, err := eng.Unpushed(ctx); err != nil || n == 0 {
		if err == nil {
			w.pushDue = time.Time{}
		}
		return false, err
	}
	n, err := eng.Push(ctx)
	if err != nil {
		return true, err
	}
	w.pushDue = time.Time{}
	if n == 0 {
		return true, nil
	}
	return true, w.emit(WatchEvent{Event: watchPushed, Report: &syncengine.Report{Pushed: n}})
}

// pull pulls and pushes whatever is queued, as `addition sync` does.
func (w *watch) pull(ctx context.Context, eng *syncengine.Engine) (bool, error) {
	report, err := eng.Sync(ctx)
	if err != nil {
		return true, err
	}
	w.pushDue = time.Time{}
	w.nextPull = w.s.now().Add(w.jitter(w.interval))
	return true, w.emit(WatchEvent{Event: watchPulled, Report: &report})
}

// failed reports a failed step and sets when to try again: an exponential backoff from the first failure,
// or longer when the mailbox asked for longer.
func (w *watch) failed(err error) error {
	if output, ok := errors.AsType[*Error](err); ok && output.Code == "output" {
		return err
	}
	w.failures++
	wait := w.jitter(min(watchBackoffBase<<min(w.failures-1, 16), watchBackoffMax))
	if asked, ok := mailbox.RetryAfter(err); ok && asked > wait {
		wait = asked
	}
	w.retryAt = w.s.now().Add(wait)
	failure := syncError(err)
	return w.emit(WatchEvent{Event: watchError, Error: &ErrorFrame{Code: failure.Code, Message: failure.Message}, RetryInMS: wait.Milliseconds()})
}

func (w *watch) jitter(d time.Duration) time.Duration {
	if w.s.d.WatchJitter != nil {
		return w.s.d.WatchJitter(d)
	}
	return time.Duration(float64(d) * (0.9 + 0.2*rand.Float64())) // spreads devices that started together
}

// check reads this device's view of its group, locally, and reports what changed since the last look.
func (w *watch) check(ctx context.Context, eng *syncengine.Engine, cfg syncengine.Config) error {
	st, err := eng.Status(ctx)
	if err != nil {
		return nil // a busy vault only delays the news to the next step
	}
	first := !w.checked
	w.checked = true
	if cfg.Group != w.group {
		w.group, w.takeovers, w.halted, w.misbehaving, w.remaining = cfg.Group, st.Takeovers, false, nil, 0
		if err := w.emit(WatchEvent{Event: watchJoined, Group: cfg.Group, Device: st.Device, Mailbox: mailboxText(cfg.Location)}); err != nil {
			return err
		}
	}
	if first {
		w.takeovers = st.Takeovers
	}
	if st.Takeovers > w.takeovers {
		w.takeovers = st.Takeovers
		if err := w.emit(WatchEvent{Event: watchTakeover, Takeovers: st.Takeovers, Primary: primaryOf(st),
			Message: "the primary role was taken with the recovery key; every other device was removed and may rejoin"}); err != nil {
			return err
		}
	}
	if st.Role == syncengine.RoleRemoved {
		if err := w.emit(WatchEvent{Event: watchRemoved, Device: st.Device, Message: "this device was removed from the sync group",
			Next: "ask the primary for an invite and run `addition sync join` at a terminal, then start the watch again"}); err != nil {
			return err
		}
		return &Error{Code: "device-removed", Exit: ExitPolicyDenied,
			Message: "this device was removed from the sync group; ask the primary for an invite and run `addition sync join` at a terminal"}
	}
	if st.Halted && !w.halted {
		w.halted = true
		if err := w.emit(WatchEvent{Event: watchHalted, Message: "membership is halted: the primary signed two different changes on one parent; accounts keep syncing",
			Next: "run `addition sync primary --take` at a terminal on a device you trust"}); err != nil {
			return err
		}
	}
	if fresh := newEntries(st.Misbehaving, w.misbehaving); len(fresh) > 0 {
		w.misbehaving = append(w.misbehaving, fresh...)
		if err := w.emit(WatchEvent{Event: watchMisbehaving, Devices: fresh, Message: "these devices signed two different changes at one place in their log",
			Next: "remove them on the primary with `addition sync remove <device>` at a terminal"}); err != nil {
			return err
		}
	}
	if st.Moved != nil && w.movedGroup != cfg.Group {
		w.movedGroup = cfg.Group
		if err := w.emit(WatchEvent{Event: watchMoved, Mailbox: mailboxText(st.Moved.Mailbox), Message: "the sync group moved to another mailbox; changes made here wait for the rejoin",
			Next: "ask the primary for an invite and run `addition sync join` at a terminal; the watch follows once this device rejoins"}); err != nil {
			return err
		}
	}
	return w.reportRotation(ctx, eng, st)
}

// reportRotation refreshes the rotation plan, as `sync` does, and tells when steps were added; it never acts.
func (w *watch) reportRotation(ctx context.Context, eng *syncengine.Engine, st syncengine.Status) error {
	plan, err := refreshRotationPlan(ctx, eng, w.catalog, w.store, st)
	if err != nil {
		return nil
	}
	remaining := plan.summary().Remaining
	grew := remaining > w.remaining
	w.remaining = remaining
	if !grew {
		return nil
	}
	return w.emit(WatchEvent{Event: watchRotation, Remaining: remaining, Message: "a device removal left credentials to rotate",
		Next: "run `addition sync rotate` at a terminal"})
}

func primaryOf(st syncengine.Status) string {
	for _, d := range st.Devices {
		if d.Primary {
			return d.ID
		}
	}
	return ""
}

func newEntries(now, known []string) []string {
	var fresh []string
	for _, id := range now {
		if !slices.Contains(known, id) {
			fresh = append(fresh, id)
		}
	}
	return fresh
}

func (w *watch) device(ctx context.Context) string {
	dev, err := w.store.Device(ctx)
	if err != nil {
		return ""
	}
	return dev.ID
}

func (w *watch) mailbox(ctx context.Context) string {
	cfg, _, err := syncengine.LoadConfig(ctx, w.store)
	if err != nil {
		return ""
	}
	return mailboxText(cfg.Location)
}

func (w *watch) emit(e WatchEvent) error {
	e.At = w.s.now().UTC()
	if err := w.out.Encode(e); err != nil {
		return &Error{Code: "output", Exit: ExitInternal, Message: "writing the watch's events failed"} // nobody reads them any more
	}
	return nil
}

// noteActivity records when the watch last worked, for `sync status`; a failure only leaves it older.
func (w *watch) noteActivity() {
	data, err := json.Marshal(watchRecord{PID: os.Getpid(), StartedAt: w.started.UTC(), LastActivity: w.s.now().UTC()})
	if err != nil {
		return
	}
	tmp, err := os.CreateTemp(w.home, ".sync-watch-*")
	if err != nil {
		return
	}
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	if werr != nil || cerr != nil || os.Rename(tmp.Name(), filepath.Join(w.home, watchRecordFile)) != nil {
		_ = os.Remove(tmp.Name())
	}
}
