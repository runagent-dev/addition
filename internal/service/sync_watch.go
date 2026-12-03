package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/runlock"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// `sync watch` timing (docs/sync-plan.md §5.11).
const (
	MinWatchInterval     = 10 * time.Second
	MaxWatchInterval     = 24 * time.Hour
	DefaultWatchInterval = defaultSyncPullInterval
	// watchDebounce is how long the vault must stay quiet after a local write before it is pushed;
	// watchMaxDelay bounds that wait while writes keep coming.
	watchDebounce    = 2 * time.Second
	watchMaxDelay    = 10 * time.Second
	watchBackoffBase = 5 * time.Second
	watchBackoffMax  = 10 * time.Minute
	watchLockFile    = "sync-watch.lock"
	watchRecordFile  = "sync-watch.json"
	// watchFlushWait bounds how long a round waits for stdout to take its events; past it they queue, and
	// past the queue they are dropped and counted.
	watchFlushWait = time.Second
	// watchCheckTimeout bounds reading the device's membership from the vault after a step.
	watchCheckTimeout = 30 * time.Second
	watchQueuedMost   = 64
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
	Count     int64       `json:"count,omitempty"`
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
	watchDropped     = "dropped"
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
	if o.Interval < MinWatchInterval || o.Interval > MaxWatchInterval {
		return usageError(fmt.Sprintf("--interval must be between %v and %v", MinWatchInterval, MaxWatchInterval))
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
	home := st.Home()
	lock, err := s.claimWatch(ctx, home)
	if err != nil {
		return err
	}
	defer runlock.Unlock(lock)
	w := &watch{s: s, catalog: c, store: st, home: home, interval: o.Interval, started: s.now(), group: cfg.Group,
		out: newEmitter(o.Events, s.now)}
	w.noteActivity()
	changes, err := st.WatchChanges(ctx)
	if err != nil {
		return vaultError(err)
	}
	defer changes.Close()
	w.changes = changes
	defer w.closeLink()
	err = w.run(ctx)
	w.out.close()
	return err
}

// claimWatch takes the vault's watch lock and writes this process's id into it; a status probe holds the
// lock only for an instant, so a refusal is tried again before it is believed.
func (s *Service) claimWatch(ctx context.Context, home string) (*os.File, error) {
	name := filepath.Join(home, watchLockFile)
	for attempt := 0; ; attempt++ {
		f, err := runlock.TryLock(name)
		if err == nil {
			if err := runlock.WriteOwner(f, os.Getpid()); err != nil {
				runlock.Unlock(f)
				return nil, &Error{Code: "vault", Exit: ExitInternal, Message: "cannot write the sync watch lock in the data dir"}
			}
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

// watcherStatus reads the watch lock and record in the data dir home; it changes nothing. A record that is
// not the lock holder's (left by a process that is gone) is not a running watch.
func watcherStatus(home string) WatcherStatus {
	name := filepath.Join(home, watchLockFile)
	if held, err := runlock.Held(name); err != nil || !held {
		return WatcherStatus{}
	}
	owner, ok := runlock.Owner(name)
	var rec watchRecord
	data, err := runlock.ReadSmall(filepath.Join(home, watchRecordFile), 64<<10)
	if !ok || err != nil || json.Unmarshal(data, &rec) != nil || rec.PID != owner {
		return WatcherStatus{}
	}
	return WatcherStatus{Running: true, PID: rec.PID, StartedAt: &rec.StartedAt, LastActivity: &rec.LastActivity}
}

// watch is one run of `sync watch`.
type watch struct {
	s        *Service
	catalog  *catalog.Catalog
	store    *vault.Store
	changes  *vault.ChangeWatcher
	home     string
	interval time.Duration
	out      *emitter
	started  time.Time
	link     mailboxLink

	nextPull    time.Time
	pushDue     time.Time
	firstChange time.Time
	retryAt     time.Time
	failures    int

	// What the device last reported, so each membership event is told once.
	group       string
	takeover    string
	halted      bool
	misbehaving []string
	movedGroup  string
	waiting     bool
	remaining   int
	baselined   bool
}

// mailboxLink is what the watch keeps for one mailbox location across steps: one HTTP client, so its
// connections are reused, and one gate, so a stuck folder call is never joined by another.
type mailboxLink struct {
	location string
	client   *http.Client
	gate     *mailbox.Gate
	listing  *mailbox.S3ListResume
}

func (w *watch) linkFor(location string) mailboxLink {
	if w.link.location != location || w.link.client == nil {
		w.closeLink()
		w.link = mailboxLink{location: location, client: mailbox.NewClient(), gate: &mailbox.Gate{}, listing: &mailbox.S3ListResume{}}
	}
	return w.link
}

func (w *watch) closeLink() {
	if w.link.client != nil {
		w.link.client.CloseIdleConnections()
	}
}

func (w *watch) run(ctx context.Context) error {
	if err := w.out.emit(WatchEvent{Event: watchStarted, Group: w.group, Device: w.device(ctx), Mailbox: w.mailbox(ctx),
		IntervalS: int64(w.interval / time.Second)}); err != nil {
		return err
	}
	if err := w.checkLocally(ctx); err != nil { // the baseline, before the first pull can change it
		return err
	}
	w.nextPull = w.s.now()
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
		w.out.flush(ctx)
		if ctx.Err() != nil || w.s.sleep(ctx, w.s.d.PollInterval) != nil || ctx.Err() != nil {
			return w.out.emit(WatchEvent{Event: watchStopped})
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

// step runs one push or pull on one reading of the config, bounded like an explicit sync command, then
// reads the device's membership locally, even when the mailbox could not be reached. Only a stop (ctx
// ended) or this device's removal ends the watch; any other failure waits and tries again.
func (w *watch) step(ctx context.Context, do func(context.Context, *syncengine.Engine) error) error {
	stepCtx, cancel := w.s.commandContext(ctx, false)
	defer cancel()
	pin, err := syncengine.PinNow(stepCtx, w.store)
	if err == nil && pin.Config.Recovering {
		err = syncengine.ErrNotConfigured
	}
	cfg := pin.Config
	if err == nil && cfg.Joining != nil {
		w.pushDue, w.nextPull = time.Time{}, w.s.now().Add(w.interval)
		return w.waitForJoin()
	}
	w.waiting = false
	if err == nil {
		err = w.run1(stepCtx, pin, do, false)
		if errors.Is(err, mailbox.ErrDenied) && w.s.hasEnvironmentFallback(pin.Config.Location) {
			err = w.run1(stepCtx, pin, do, true) // the sealed copy was refused: once more on this process's own
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	switch {
	case errors.Is(err, syncengine.ErrConfigChanged):
		w.nextPull = w.s.now() // a move or rejoin landed meanwhile: the next round works on the new config
	case err != nil:
		if failed := w.failed(err); failed != nil {
			return failed
		}
	default:
		w.failures, w.retryAt = 0, time.Time{}
	}
	w.noteActivity()
	checkCtx, cancelCheck := context.WithTimeout(ctx, watchCheckTimeout) // the step's own may have run out
	defer cancelCheck()
	return w.checkLocally(checkCtx)
}

// run1 opens the step's engine and runs do on it; fromEnvironment opens a bucket with this process's own
// credentials instead of the sealed copy.
func (w *watch) run1(ctx context.Context, pin syncengine.Pin, do func(context.Context, *syncengine.Engine) error, fromEnvironment bool) error {
	eng, err := w.engine(ctx, pin, fromEnvironment)
	if err != nil {
		return err
	}
	return do(ctx, eng)
}

// engine opens the mailbox cfg names and an engine pinned to cfg, so nothing it sends can be for another
// group or mailbox than the one opened.
func (w *watch) engine(ctx context.Context, pin syncengine.Pin, fromEnvironment bool) (*syncengine.Engine, error) {
	box, err := w.s.openWatchMailbox(ctx, w.store, w.linkFor(pin.Config.Location), fromEnvironment)
	if err != nil {
		return nil, err
	}
	return syncengine.New(syncengine.Options{Store: w.store, Mailbox: box, Rotates: rotationPolicy(w.catalog),
		IdentityRoot: identityRootOf(w.catalog), Now: w.s.now, Pinned: &pin}), nil
}

// hasEnvironmentFallback is whether a bucket step refused on the sealed credentials can be tried on this
// process's own.
func (s *Service) hasEnvironmentFallback(location string) bool {
	_, ok := s.environmentBucketCredentials()
	return ok && mailbox.KindOf(location) == mailbox.KindS3
}

// openWatchMailbox is openMailbox for a long-running watch: it reuses the link's client and gate, and takes
// bucket credentials from the sealed copy, which explicit commands keep current, or from its own
// environment when there is none or fromEnvironment asks; it never stores them.
func (s *Service) openWatchMailbox(ctx context.Context, st *vault.Store, link mailboxLink, fromEnvironment bool) (mailbox.Mailbox, error) {
	if s.d.OpenMailbox != nil {
		return s.d.OpenMailbox(ctx, link.location)
	}
	switch mailbox.KindOf(link.location) {
	case mailbox.KindFolder:
		return mailbox.OpenGatedFolder(ctx, link.location, link.gate)
	case mailbox.KindServe:
		return mailbox.OpenRemote(link.location, mailbox.RemoteOptions{Client: link.client, Now: s.now})
	case mailbox.KindS3:
		creds, err := syncengine.MailboxCredentials(ctx, st, link.location)
		if errors.Is(err, syncengine.ErrNoMailboxCredentials) || fromEnvironment {
			if env, ok := s.environmentBucketCredentials(); ok {
				creds, err = env, nil
			}
		}
		if err != nil {
			return nil, err
		}
		return mailbox.OpenS3(link.location, creds, mailbox.S3Options{Client: link.client, Now: s.now, Resume: link.listing})
	}
	return nil, mailbox.ErrBadLocation
}

func (w *watch) waitForJoin() error {
	if w.waiting {
		return nil
	}
	w.waiting = true
	return w.out.emit(WatchEvent{Event: watchWaiting, Message: "this device's join is not finished",
		Next: "finish it with `addition sync join` at a terminal; the watch carries on once it is confirmed"})
}

// push uploads this device's queued ops; a commit that queued none (a pull's own, say) costs one local read.
func (w *watch) push(ctx context.Context, eng *syncengine.Engine) error {
	if cannotUpload(eng) {
		w.pushDue = time.Time{}
		return nil
	}
	if n, err := eng.Unpushed(ctx); err != nil || n == 0 {
		if err == nil {
			w.pushDue = time.Time{}
		}
		return err
	}
	if err := w.upload(ctx, eng); err != nil {
		return err
	}
	w.pushDue = time.Time{}
	return nil
}

// upload pushes and reports what the mailbox acknowledged, even when the push then failed.
func (w *watch) upload(ctx context.Context, eng *syncengine.Engine) error {
	n, err := eng.Push(ctx)
	if n > 0 {
		if emitErr := w.out.emit(WatchEvent{Event: watchPushed, Report: &syncengine.Report{Pushed: n}}); emitErr != nil {
			return emitErr
		}
	}
	return err
}

// pull pulls, reports it, then pushes whatever is queued, as `addition sync` does.
func (w *watch) pull(ctx context.Context, eng *syncengine.Engine) error {
	report, err := eng.Pull(ctx)
	if err != nil {
		return err
	}
	w.nextPull = w.s.now().Add(w.jitter(w.interval))
	if err := w.out.emit(WatchEvent{Event: watchPulled, Report: &report}); err != nil {
		return err
	}
	if cannotUpload(eng) {
		w.pushDue = time.Time{}
		return nil
	}
	if n, err := eng.Unpushed(ctx); err != nil || n == 0 {
		if err == nil {
			w.pushDue = time.Time{}
		}
		return err
	}
	if err := w.upload(ctx, eng); err != nil {
		w.pushDue = w.s.now() // pushed again once the backoff allows, not at the next pull
		return err
	}
	w.pushDue = time.Time{}
	return nil
}

// cannotUpload is a step on a group that moved: what is queued waits for the rejoin, so nothing is read or
// written for it, and the watch is not woken by writes of its own.
func cannotUpload(eng *syncengine.Engine) bool {
	pin := eng.Pinned()
	return pin != nil && pin.Moved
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
	return w.out.emit(WatchEvent{Event: watchError, Error: watchFailure(err), RetryInMS: wait.Milliseconds()})
}

// watchFailure is a failed step as its event shows it: the stable code and the fixed text that goes with it,
// never the error's own text, which can carry a path or an operating system's words.
func watchFailure(err error) *ErrorFrame {
	failure := syncError(err)
	for _, c := range syncErrorCodes {
		if errors.Is(err, c.err) {
			return &ErrorFrame{Code: failure.Code, Message: c.err.Error()}
		}
	}
	switch failure.Code {
	case "mailbox-timeout":
		return &ErrorFrame{Code: failure.Code, Message: failure.Message}
	case "sync-not-configured":
		return &ErrorFrame{Code: failure.Code, Message: syncengine.ErrNotConfigured.Error()}
	}
	return &ErrorFrame{Code: failure.Code, Message: "this sync step failed; `addition sync` shows why"}
}

// jitter spreads d by up to a tenth either way, so devices that started together drift apart. d is at
// most a day, so the arithmetic stays far from overflowing.
func (w *watch) jitter(d time.Duration) time.Duration {
	d = min(d, MaxWatchInterval)
	if w.s.d.WatchJitter != nil {
		return w.s.d.WatchJitter(d)
	}
	spread := int64(d / 10)
	if spread <= 0 {
		return d
	}
	return d - time.Duration(spread) + time.Duration(rand.Int64N(2*spread+1))
}

// checkLocally reads this device's view of its group from the vault alone and reports what changed since
// the last look.
func (w *watch) checkLocally(ctx context.Context) error {
	cfg, st, ok := w.readMembership(ctx)
	if !ok {
		return nil // a busy vault only delays the news to the next step
	}
	if cfg.Group != w.group {
		w.group, w.halted, w.misbehaving, w.remaining = cfg.Group, false, nil, 0
		if err := w.out.emit(WatchEvent{Event: watchJoined, Group: cfg.Group, Device: st.Device, Mailbox: locationText(cfg.Location)}); err != nil {
			return err
		}
		w.takeover = st.Takeover
	}
	if !w.checkedOnce() {
		w.takeover = st.Takeover
	}
	if st.Takeover != "" && st.Takeover != w.takeover { // another winner, even under the same number
		w.takeover = st.Takeover
		if err := w.out.emit(WatchEvent{Event: watchTakeover, Takeovers: st.Takeovers, Primary: st.TakeoverPrimary,
			Message: "the primary role was taken with the recovery key; every other device was removed and may rejoin"}); err != nil {
			return err
		}
	}
	if st.Role == syncengine.RoleRemoved || slices.Contains(st.Removed, st.Device) { // removed wins over a later move
		if err := w.out.emit(WatchEvent{Event: watchRemoved, Device: st.Device, Message: "this device was removed from the sync group",
			Next: "ask the primary for an invite and run `addition sync join` at a terminal, then start the watch again"}); err != nil {
			return err
		}
		return &Error{Code: "device-removed", Exit: ExitPolicyDenied,
			Message: "this device was removed from the sync group; ask the primary for an invite and run `addition sync join` at a terminal"}
	}
	if st.Halted && !w.halted {
		w.halted = true
		if err := w.out.emit(WatchEvent{Event: watchHalted, Message: "membership is halted: the primary signed two different changes on one parent; accounts keep syncing",
			Next: "run `addition sync primary --take` at a terminal on a device you trust"}); err != nil {
			return err
		}
	}
	if fresh := newEntries(st.Misbehaving, w.misbehaving); len(fresh) > 0 {
		w.misbehaving = append(w.misbehaving, fresh...)
		if err := w.out.emit(WatchEvent{Event: watchMisbehaving, Devices: fresh, Message: "these devices signed two different changes at one place in their log",
			Next: "remove them on the primary with `addition sync remove <device>` at a terminal"}); err != nil {
			return err
		}
	}
	if st.Moved != nil && w.movedGroup != cfg.Group {
		w.movedGroup = cfg.Group
		if err := w.out.emit(WatchEvent{Event: watchMoved, Mailbox: locationText(st.Moved.Mailbox), Message: "the sync group moved to another mailbox; changes made here wait for the rejoin",
			Next: "ask the primary for an invite and run `addition sync join` at a terminal; the watch follows once this device rejoins"}); err != nil {
			return err
		}
	}
	eng := syncengine.New(syncengine.Options{Store: w.store, Rotates: rotationPolicy(w.catalog), IdentityRoot: identityRootOf(w.catalog), Now: w.s.now})
	return w.reportRotation(ctx, eng, st)
}

// readMembership reads the config and the membership it governs in one read transaction, so a move or
// rejoin committing meanwhile never pairs one group's config with another's membership. ok is false while
// sync is not set up, a join is unfinished, or the vault cannot be read.
func (w *watch) readMembership(ctx context.Context) (syncengine.Config, syncengine.Status, bool) {
	view, done, err := w.store.ReadView(ctx)
	if err != nil {
		return syncengine.Config{}, syncengine.Status{}, false
	}
	defer done()
	cfg, found, err := syncengine.LoadConfig(ctx, view)
	if err != nil || !found || cfg.Joining != nil {
		return cfg, syncengine.Status{}, false
	}
	if w.s.d.BeforeWatchStatus != nil {
		w.s.d.BeforeWatchStatus()
	}
	st, err := syncengine.New(syncengine.Options{Store: view, Rotates: rotationPolicy(w.catalog), IdentityRoot: identityRootOf(w.catalog), Now: w.s.now}).Status(ctx)
	return cfg, st, err == nil
}

// checkedOnce marks the first local check, whose takeover count is the baseline.
func (w *watch) checkedOnce() bool {
	seen := w.baselined
	w.baselined = true
	return seen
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
	return w.out.emit(WatchEvent{Event: watchRotation, Remaining: remaining, Message: "a device removal left credentials to rotate",
		Next: "run `addition sync rotate` at a terminal"})
}

// locationText is how a watch event or a moved warning shows a mailbox location, which for a moved change
// another device signed: only its kind and host, or a folder's last element, never the rest of what was
// written there.
func locationText(raw string) string {
	if raw == syncengine.MailboxFolder {
		return "a shared folder"
	}
	switch mailbox.KindOf(raw) {
	case mailbox.KindFolder:
		if base := filepath.Base(raw); filepath.IsAbs(raw) && base != "" && !strings.ContainsFunc(base, controlRune) {
			return "folder " + base
		}
	case mailbox.KindServe:
		if host, ok := locationHost(raw); ok {
			return "https://" + host
		}
	case mailbox.KindS3:
		if loc, err := mailbox.ParseS3(raw); err == nil && plainText(loc.Bucket) {
			return "s3://" + loc.Bucket
		}
	}
	return "another mailbox"
}

// locationHost is the host of a mailbox URL, when it is a plain, printable one.
func locationHost(raw string) (string, bool) {
	rest, ok := strings.CutPrefix(raw, "https://")
	if !ok {
		rest, ok = strings.CutPrefix(raw, "http://")
	}
	host, _, _ := strings.Cut(rest, "/")
	if !ok || host == "" || strings.ContainsAny(host, "@?#%") || !plainText(host) {
		return "", false
	}
	return host, true
}

func controlRune(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Bidi_Control, r) }

func plainText(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return r < 0x21 || r == 0x7f || r > 0x7e })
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
	return locationText(cfg.Location)
}

// noteActivity records when the watch last worked, for `sync status`, replacing the record whole; a
// failure only leaves it older.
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

// emitter writes the watch's events from a goroutine of its own, so a stdout nobody reads never holds the
// watch: a round waits for its events at most watchFlushWait, a full queue drops events and says how many.
type emitter struct {
	now     func() time.Time
	mu      sync.Mutex
	closed  bool
	lines   chan []byte
	pending atomic.Int64
	drained chan struct{}
	dropped atomic.Int64
	failed  atomic.Bool
}

func newEmitter(out io.Writer, now func() time.Time) *emitter {
	e := &emitter{now: now, lines: make(chan []byte, watchQueuedMost), drained: make(chan struct{}, 1)}
	go e.write(out)
	return e
}

func (e *emitter) write(out io.Writer) {
	for line := range e.lines {
		if n := e.dropped.Swap(0); n > 0 && !e.failed.Load() {
			note, _ := json.Marshal(WatchEvent{Event: watchDropped, At: e.now().UTC(), Count: n,
				Message: "stdout did not keep up; these events were not written"})
			e.put(out, append(note, '\n'))
		}
		if !e.failed.Load() {
			e.put(out, line)
		}
		if e.pending.Add(-1) == 0 {
			select {
			case e.drained <- struct{}{}:
			default:
			}
		}
	}
}

func (e *emitter) put(out io.Writer, line []byte) {
	if _, err := out.Write(line); err != nil {
		e.failed.Store(true)
	}
}

func (e *emitter) emit(ev WatchEvent) error {
	if e.failed.Load() {
		return &Error{Code: "output", Exit: ExitInternal, Message: "writing the watch's events failed"} // nobody reads them any more
	}
	ev.At = e.now().UTC()
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return nil
	}
	e.pending.Add(1)
	select {
	case e.lines <- append(line, '\n'):
	default:
		e.pending.Add(-1)
		e.dropped.Add(1)
	}
	return nil
}

// flush waits until every queued event is written, ctx ends, or watchFlushWait passes.
func (e *emitter) flush(ctx context.Context) {
	if e.pending.Load() == 0 {
		return
	}
	t := time.NewTimer(watchFlushWait)
	defer t.Stop()
	for e.pending.Load() > 0 {
		select {
		case <-e.drained:
		case <-ctx.Done():
			return
		case <-t.C:
			return
		}
	}
}

// close lets queued events out for a moment more, then takes no more.
func (e *emitter) close() {
	e.flush(context.Background())
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.closed {
		e.closed = true
		close(e.lines)
	}
}
