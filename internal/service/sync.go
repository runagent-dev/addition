package service

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// Sync defaults (docs/sync-plan.md §5.7): a command never waits on the mailbox longer than syncTimeout,
// and reads pull when the last pull is older than syncPullInterval.
const (
	defaultSyncTimeout      = 2 * time.Second
	defaultSyncPullInterval = 5 * time.Minute
	defaultSyncWait         = syncengine.InviteLifetime
	defaultSyncPoll         = 2 * time.Second
)

// LinePrompter is a prompter that can also read a visible line, for answers that are not secret.
type LinePrompter interface {
	ReadLine() (string, error)
}

func (s *Service) readLine() (string, error) {
	if lp, ok := s.d.Prompter.(LinePrompter); ok {
		return lp.ReadLine()
	}
	return s.d.Prompter.ReadSecret()
}

// rotationPolicy is the catalog's: a provider rotates its refresh tokens unless it says otherwise.
func rotationPolicy(c *catalog.Catalog) vault.RotationPolicy {
	return func(provider string) bool { return !refreshPortable(c, provider) }
}

var syncErrorCodes = []struct {
	err  error
	code string
	exit int
}{
	{syncengine.ErrNotConfigured, "sync-not-configured", ExitUsage},
	{syncengine.ErrConfigured, "sync-configured", ExitUsage},
	{syncengine.ErrNotPrimary, "not-primary", ExitPolicyDenied},
	{syncengine.ErrHalted, "membership-halted", ExitPolicyDenied},
	{syncengine.ErrNotMember, "not-a-member", ExitPolicyDenied},
	{syncengine.ErrNoDevice, "unknown-device", ExitUsage},
	{syncengine.ErrAmbiguous, "unknown-device", ExitUsage},
	{syncengine.ErrWrongRecoveryKey, "wrong-recovery-key", ExitPolicyDenied},
	{syncengine.ErrInvite, "invalid-invite", ExitUsage},
	{syncengine.ErrNoChain, "no-chain", ExitUsage},
	{syncengine.ErrNotPending, "not-pending", ExitUsage},
	{syncengine.ErrNotAccepted, "not-accepted", ExitUsage},
	{syncengine.ErrSelf, "usage", ExitUsage},
	{syncengine.ErrPairingChanged, "pairing-changed", ExitPolicyDenied},
	{mailbox.ErrNoFolder, "no-mailbox", ExitUsage},
}

func syncError(err error) *Error {
	if errors.Is(err, context.Canceled) {
		return interrupted()
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return &Error{Code: "mailbox-timeout", Message: "the sync mailbox did not answer in time", Exit: ExitUpstreamServer}
	}
	for _, c := range syncErrorCodes {
		if errors.Is(err, c.err) {
			return &Error{Code: c.code, Message: err.Error(), Exit: c.exit}
		}
	}
	if failure := vaultError(err); failure.Code != "vault" {
		return failure
	}
	return &Error{Code: "sync", Message: err.Error(), Exit: ExitInternal}
}

// syncSession is an open vault with its sync engine, when sync is set up.
type syncSession struct {
	catalog *catalog.Catalog
	store   *vault.Store
	engine  *syncengine.Engine
	config  syncengine.Config
}

func (ss *syncSession) Close() { _ = ss.store.Close() }

func (s *Service) newEngine(c *catalog.Catalog, st *vault.Store, location string) (*syncengine.Engine, error) {
	box, err := mailbox.OpenFolder(location)
	if err != nil {
		return nil, err
	}
	return syncengine.New(syncengine.Options{Store: st, Mailbox: box, Rotates: rotationPolicy(c), Now: s.now, Random: rand.Reader}), nil
}

// openSync opens the vault and its configured sync engine.
func (s *Service) openSync(ctx context.Context) (*syncSession, error) {
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err == nil && !found {
		err = syncengine.ErrNotConfigured
	}
	var eng *syncengine.Engine
	if err == nil {
		eng, err = s.newEngine(c, st, cfg.Location)
	}
	if err != nil {
		_ = st.Close()
		return nil, syncError(err)
	}
	return &syncSession{catalog: c, store: st, engine: eng, config: cfg}, nil
}

func (s *Service) syncTimeout() time.Duration {
	if s.d.SyncTimeout > 0 {
		return s.d.SyncTimeout
	}
	return defaultSyncTimeout
}

// syncBeforeRead pushes queued ops and pulls when the last pull is stale, never for longer than the sync
// timeout; a slow or missing mailbox leaves the local copy in use. It does nothing without sync.
func (s *Service) syncBeforeRead(ctx context.Context, c *catalog.Catalog, st *vault.Store, force bool) bool {
	if !s.d.Sync {
		return false
	}
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err != nil || !found {
		return false
	}
	eng, err := s.newEngine(c, st, cfg.Location)
	if err != nil {
		s.syncFailed.Store(true)
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, s.syncTimeout())
	defer cancel()
	if n, err := eng.Unpushed(ctx); err == nil && n > 0 {
		if _, err := eng.Push(ctx); err != nil {
			s.syncFailed.Store(true)
		}
	}
	interval := s.d.SyncPullInterval
	if interval == 0 {
		interval = defaultSyncPullInterval
	}
	if !force && s.now().Sub(cfg.LastPull) < interval {
		return false
	}
	if _, err = eng.Pull(ctx); err != nil {
		s.syncFailed.Store(true)
	}
	return err == nil
}

// SyncNotice is what a command that ran sync around its reads and writes must say on stderr: which of
// its changes exist only on this device, or that the mailbox could not be reached. Empty when all is well.
func (s *Service) SyncNotice(ctx context.Context) (code, message string) {
	if !s.d.Sync || !s.syncOn.Load() {
		return "", ""
	}
	left := s.pushAfterWrite(ctx)
	switch {
	case left > 0:
		return "sync-pending", fmt.Sprintf("%d changes exist only on this device until a push to the sync mailbox succeeds; run `addition sync` later", left)
	case s.syncFailed.Load():
		return "sync-unavailable", "the sync mailbox could not be reached in time, so this command used the copy on this device"
	}
	return "", ""
}

// pushAfterWrite uploads this device's queued ops, bounded by the sync timeout, and returns how many remain
// only on this device, counted even when the mailbox cannot be reached.
func (s *Service) pushAfterWrite(ctx context.Context) int {
	c, err := s.loadCatalog()
	if err != nil {
		return 0
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.syncTimeout())
	defer cancel()
	st, err := vault.Open(ctx, s.d.Env)
	if err != nil {
		return 0
	}
	defer st.Close()
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err != nil || !found {
		return 0
	}
	counter := syncengine.New(syncengine.Options{Store: st, Rotates: rotationPolicy(c), Now: s.now})
	if n, err := counter.Unpushed(ctx); err != nil || n == 0 {
		return 0
	}
	if eng, err := s.newEngine(c, st, cfg.Location); err == nil {
		_, _ = eng.Push(ctx)
	}
	n, _ := counter.Unpushed(ctx)
	return n
}

// SyncInitResult is `sync init`'s output; the recovery kit goes only to the terminal.
type SyncInitResult struct {
	Group   string `json:"group"`
	Device  string `json:"device"`
	Mailbox string `json:"mailbox"`
	Pushed  int    `json:"pushed"`
}

// SyncInit creates a sync group with this device as its primary, for a person at a terminal: the
// recovery kit is shown there once, before anything is written.
func (s *Service) SyncInit(ctx context.Context, location string) (*SyncInitResult, error) {
	if err := s.RequireHuman("sync init"); err != nil {
		return nil, err
	}
	location, err := absoluteFolder(location)
	if err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	if _, found, err := syncengine.LoadConfig(ctx, st); err != nil || found {
		if err == nil {
			err = syncengine.ErrConfigured
		}
		return nil, syncError(err)
	}
	eng, err := s.newEngine(c, st, location)
	if err != nil {
		return nil, syncError(err)
	}
	rk, err := syncrypto.NewRecoveryKey(rand.Reader)
	if err != nil {
		return nil, syncError(err)
	}
	showKit := func(group string) error {
		if _, err := fmt.Fprintf(tty, "Sync is on. Your recovery kit, shown once; keep it apart from your machines:\n\n"+
			"    Recovery key:  %s\n    Group id:      %s\n    Mailbox:       folder %s\n\n"+
			"With it, `addition sync primary --take` (or `addition sync join --recovery` on a new machine) brings the group back.\n",
			rk.Text(), group, location); err != nil {
			return &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the recovery kit on the terminal; sync was not turned on"}
		}
		return nil
	}
	created, err := eng.Init(ctx, location, rk, showKit)
	if failure, ok := errors.AsType[*Error](err); ok {
		return nil, failure
	}
	if err != nil {
		return nil, syncError(err)
	}
	return &SyncInitResult{Group: created.Group, Device: created.Device, Mailbox: location, Pushed: created.Pushed}, nil
}

func absoluteFolder(location string) (string, error) {
	if location == "" {
		return "", usageError("name the mailbox folder with --mailbox <path>: a folder your machines share")
	}
	abs, err := filepath.Abs(location)
	if err != nil {
		return "", usageError("the mailbox path cannot be resolved")
	}
	if _, err := mailbox.OpenFolder(abs); err != nil {
		return "", syncError(err)
	}
	return abs, nil
}

// InviteResult is `sync invite`'s output; the code goes only to the terminal.
type InviteResult struct {
	ExpiresAt time.Time `json:"expires_at"`
}

func (s *Service) SyncInvite(ctx context.Context) (*InviteResult, error) {
	if err := s.RequireHuman("sync invite"); err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	inv, err := ss.engine.Invite(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	if _, err := fmt.Fprintf(tty, "Invite code (one use, valid until %s):\n\n    %s\n\nOn the new device run `addition sync join --mailbox <its path to the folder>` and type it there.\n",
		inv.Expires.Local().Format(time.Kitchen), inv.Code); err != nil {
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the invite code on the terminal"}
	}
	return &InviteResult{ExpiresAt: inv.Expires}, nil
}

// JoinOptions are `sync join`'s flags.
type JoinOptions struct {
	Mailbox  string
	Recovery bool
	KeyFile  bool
}

// PairingState is where a join or an approval stands; Next says what to run when it is not done.
type PairingState struct {
	State  string `json:"state"`
	Device string `json:"device,omitempty"`
	Group  string `json:"group,omitempty"`
	Next   string `json:"next,omitempty"`
}

const (
	stateWaitingApproval = "waiting-for-approval"
	stateWaitingConfirm  = "waiting-for-confirm"
	stateWaitingAccept   = "waiting-for-accept"
	stateJoined          = "joined"
	stateApproved        = "approved"
	stateRecovered       = "recovered"
	stateNoRequests      = "no-requests"
)

// SyncJoin joins this device to a group with an invite code typed at the terminal, or, with Recovery,
// takes a lost group over with the recovery kit. A machine with no vault gets one first, as `init` makes.
// It waits for the other side as long as the invite lives, and can be run again to continue.
func (s *Service) SyncJoin(ctx context.Context, o JoinOptions) (*PairingState, error) {
	if err := s.RequireHuman("sync join"); err != nil {
		return nil, err
	}
	location, err := absoluteFolder(o.Mailbox)
	if err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	if _, err := s.Init(ctx, vault.InitOptions{KeyFile: o.KeyFile}); err != nil {
		return nil, err
	}
	c, err := s.loadCatalog()
	if err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	eng, err := s.newEngine(c, st, location)
	if err != nil {
		return nil, syncError(err)
	}
	if o.Recovery {
		return s.recoverJoin(ctx, tty, eng, location)
	}
	cfg, found, err := syncengine.LoadConfig(ctx, st)
	if err != nil {
		return nil, syncError(err)
	}
	if found && cfg.Joining != nil {
		stale, err := eng.StaleJoin(ctx)
		if err != nil {
			return nil, syncError(err)
		}
		if stale {
			_, _ = fmt.Fprintln(tty, "The earlier join request expired or was cancelled; type a new invite code.")
			if err := eng.AbandonJoin(ctx); err != nil {
				return nil, syncError(err)
			}
			found = false
		}
	}
	if !found || cfg.Joining == nil {
		if found {
			if role, err := roleOf(ctx, eng); err != nil || role != syncengine.RoleRemoved {
				return nil, syncError(syncengine.ErrConfigured)
			}
		}
		_, _ = fmt.Fprint(tty, "Invite code: ")
		code, err := s.d.Prompter.ReadSecret()
		if err != nil {
			return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the invite code"}
		}
		if err := eng.RequestJoin(ctx, code, location); err != nil {
			return nil, syncError(err)
		}
	}
	return s.continueJoin(ctx, tty, eng)
}

func roleOf(ctx context.Context, eng *syncengine.Engine) (string, error) {
	st, err := eng.Status(ctx)
	return st.Role, err
}

func (s *Service) continueJoin(ctx context.Context, tty io.Writer, eng *syncengine.Engine) (*PairingState, error) {
	var pairing syncengine.Pairing
	enrolled := false
	err := s.waitFor(ctx, func() (bool, error) {
		var err error
		pairing, enrolled, err = eng.MyPairing(ctx)
		return enrolled, err
	})
	if err != nil {
		return nil, syncError(err)
	}
	if !enrolled {
		return &PairingState{State: stateWaitingApproval, Next: "run `addition sync approve` on the primary, then `addition sync join` here again"}, nil
	}
	for attempt := 0; !pairing.Accepted && !pairing.Confirmed; attempt++ {
		if attempt == maxWordAttempts {
			return nil, syncError(syncengine.ErrPairingChanged)
		}
		ok, err := s.confirmWords(tty, pairing.Words, "the primary")
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, &Error{Code: "words-mismatch", Exit: ExitPolicyDenied,
				Message: "the words did not match, so nothing was accepted; on the primary, `addition sync remove` the pending device and invite again"}
		}
		err = eng.Accept(ctx, pairing.Enroll)
		if errors.Is(err, syncengine.ErrPairingChanged) {
			_, _ = fmt.Fprintln(tty, "The enrollment changed while you were comparing; compare the new words.")
			if pairing, _, err = eng.MyPairing(ctx); err != nil {
				return nil, syncError(err)
			}
			continue
		}
		if err != nil {
			return nil, syncError(err)
		}
		pairing.Accepted = true
		_, _ = fmt.Fprintln(tty, "Accepted. Now confirm the same words on the primary (`addition sync approve`).")
	}
	err = s.waitFor(ctx, func() (bool, error) {
		var err error
		pairing, _, err = eng.MyPairing(ctx)
		return pairing.Confirmed, err
	})
	if err != nil {
		return nil, syncError(err)
	}
	if !pairing.Confirmed {
		return &PairingState{State: stateWaitingConfirm, Device: pairing.Device,
			Next: "confirm the words on the primary with `addition sync approve`, then run `addition sync` here"}, nil
	}
	if _, err := eng.Sync(ctx); err != nil {
		return nil, syncError(err)
	}
	st, err := eng.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	return &PairingState{State: stateJoined, Device: st.Device, Group: st.Group}, nil
}

func (s *Service) recoverJoin(ctx context.Context, tty io.Writer, eng *syncengine.Engine, location string) (*PairingState, error) {
	rk, err := s.readRecoveryKey(tty)
	if err != nil {
		return nil, err
	}
	_, _ = fmt.Fprint(tty, "Group id: ")
	group, err := s.readLine()
	if err != nil {
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the group id"}
	}
	group = strings.TrimSpace(strings.ToLower(group))
	if !mailbox.ValidName(group) {
		return nil, usageError("that is not a group id: it is the 64-character hex id in the recovery kit")
	}
	if err := eng.Recover(ctx, rk, group, location); err != nil {
		return nil, syncError(err)
	}
	st, err := eng.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	_, _ = fmt.Fprintf(tty, "This device is now the primary and the only member. Accounts whose refresh token rotates must be connected again.\n"+
		"Newest change seen in the mailbox: %s. If that is older than you expect, the mailbox may be showing an old copy.\n", newestSeen(st))
	return &PairingState{State: stateRecovered, Device: st.Device, Group: st.Group}, nil
}

func newestSeen(st syncengine.Status) string {
	if st.NewestSeen == nil {
		return "none"
	}
	return st.NewestSeen.Format(time.RFC3339)
}

func (s *Service) readRecoveryKey(tty io.Writer) (syncrypto.RecoveryKey, error) {
	_, _ = fmt.Fprint(tty, "Recovery key: ")
	typed, err := s.d.Prompter.ReadSecret()
	if err != nil {
		return syncrypto.RecoveryKey{}, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the recovery key"}
	}
	rk, err := syncrypto.ParseRecoveryKey(typed)
	if err != nil {
		return rk, &Error{Code: "invalid-recovery-key", Exit: ExitUsage, Message: "that is not a recovery key: it is 13 groups of four letters and digits"}
	}
	return rk, nil
}

// confirmWords shows the pairing words on the terminal and asks the person whether the other screen shows the same.
func (s *Service) confirmWords(tty io.Writer, words []string, other string) (bool, error) {
	if _, err := fmt.Fprintf(tty, "Pairing words:\n\n    %s\n\nDo they match the words on %s? Type yes to confirm: ", strings.Join(words, " "), other); err != nil {
		return false, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the pairing words on the terminal"}
	}
	answer, err := s.readLine()
	if err != nil {
		return false, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the answer"}
	}
	return strings.EqualFold(strings.TrimSpace(answer), "yes"), nil
}

// waitFor polls done until it reports true or the sync wait runs out.
func (s *Service) waitFor(ctx context.Context, done func() (bool, error)) error {
	deadline := s.now().Add(s.syncWait())
	for {
		ok, err := done()
		if err != nil || ok || !s.now().Before(deadline) {
			return err
		}
		if err := s.sleep(ctx, s.syncPoll()); err != nil {
			return err
		}
	}
}

func (s *Service) syncWait() time.Duration {
	if s.d.SyncWait != nil {
		return *s.d.SyncWait
	}
	return defaultSyncWait
}

func (s *Service) syncPoll() time.Duration {
	if s.d.SyncPoll > 0 {
		return s.d.SyncPoll
	}
	return defaultSyncPoll
}

// SyncApprove, on the primary, enrolls a device that asked to join, shows the pairing words, and once
// the new device accepted and the person confirms, seals the group key to it.
func (s *Service) SyncApprove(ctx context.Context, device string) (*PairingState, error) {
	if err := s.RequireHuman("sync approve"); err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	eng := ss.engine
	var pending []syncengine.PendingJoin
	err = s.waitFor(ctx, func() (bool, error) {
		var err error
		pending, err = eng.JoinRequests(ctx)
		return len(pending) > 0, err
	})
	if err != nil {
		return nil, syncError(err)
	}
	target, err := pickJoin(ctx, eng, pending, device)
	if err != nil || target == "" {
		if err == nil {
			return &PairingState{State: stateNoRequests, Next: "run `addition sync join` on the new device first"}, nil
		}
		return nil, err
	}
	pairing, err := eng.Enroll(ctx, target)
	if err != nil {
		return nil, syncError(err)
	}
	if !pairing.Accepted {
		_, _ = fmt.Fprintf(tty, "Pairing words for %s:\n\n    %s\n\nConfirm them on the new device first (`addition sync join`).\n", short(target), strings.Join(pairing.Words, " "))
		err = s.waitFor(ctx, func() (bool, error) {
			var err error
			pairing, err = eng.PendingPairing(ctx, target)
			return pairing.Accepted, err
		})
		if err != nil {
			return nil, syncError(err)
		}
		if !pairing.Accepted {
			return &PairingState{State: stateWaitingAccept, Device: target,
				Next: "confirm the words on the new device with `addition sync join`, then run `addition sync approve` here again"}, nil
		}
	}
	for attempt := 0; ; attempt++ {
		if attempt == maxWordAttempts {
			return nil, syncError(syncengine.ErrPairingChanged)
		}
		ok, err := s.confirmWords(tty, pairing.Words, "the new device")
		if err != nil {
			return nil, err
		}
		if !ok {
			if _, err := eng.Remove(ctx, target); err != nil {
				return nil, syncError(err)
			}
			return nil, &Error{Code: "words-mismatch", Exit: ExitPolicyDenied,
				Message: "the words did not match, so the pending device was removed and holds no key; invite again"}
		}
		err = eng.Confirm(ctx, target, pairing.Enroll)
		if errors.Is(err, syncengine.ErrPairingChanged) {
			_, _ = fmt.Fprintln(tty, "The enrollment changed while you were comparing; compare the new words.")
			if pairing, err = eng.PendingPairing(ctx, target); err != nil {
				return nil, syncError(err)
			}
			continue
		}
		if err != nil {
			return nil, syncError(err)
		}
		break
	}
	return &PairingState{State: stateApproved, Device: target, Group: ss.config.Group}, nil
}

func pickJoin(ctx context.Context, eng *syncengine.Engine, pending []syncengine.PendingJoin, device string) (string, error) {
	if device == "" {
		switch len(pending) {
		case 0:
			return "", nil
		case 1:
			return pending[0].Device, nil
		}
		ids := make([]string, len(pending))
		for i, p := range pending {
			ids[i] = p.Device
		}
		return "", usageError("several devices asked to join (" + strings.Join(ids, ", ") + "); name one: `addition sync approve <device>`")
	}
	for _, p := range pending {
		if strings.HasPrefix(p.Device, strings.ToLower(device)) {
			return p.Device, nil
		}
	}
	return "", syncError(syncengine.ErrNotPending)
}

// maxWordAttempts is how often a person is asked to compare words when the enrollment keeps changing.
const maxWordAttempts = 3

func short(id string) string { return id[:min(8, len(id))] }

// ExposureStep is one entry of the §5.4 list: something a removed device could have read, and what to do.
type ExposureStep struct {
	Account  string `json:"account,omitempty"`
	Client   string `json:"client,omitempty"`
	Identity string `json:"identity,omitempty"`
	Stored   bool   `json:"stored"`
	Step     string `json:"step"`
}

// RemoveSyncResult is `sync remove`'s output.
type RemoveSyncResult struct {
	Removed string         `json:"removed"`
	Cutoff  int64          `json:"cutoff_seq"`
	Epoch   int64          `json:"epoch"`
	Exposed []ExposureStep `json:"exposed"`
	Next    string         `json:"next"`
}

// SyncRemove cuts a device off on the primary and lists everything it could have read, with the step for each.
func (s *Service) SyncRemove(ctx context.Context, device string) (*RemoveSyncResult, error) {
	if err := s.RequireHuman("sync remove"); err != nil {
		return nil, err
	}
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	id, err := ss.engine.ResolveDevice(ctx, device)
	if err != nil {
		return nil, syncError(err)
	}
	removed, err := ss.engine.Remove(ctx, id)
	if err != nil {
		return nil, syncError(err)
	}
	steps, err := exposureList(ctx, ss.catalog, ss.store, id)
	if err != nil {
		return nil, err
	}
	return &RemoveSyncResult{Removed: id, Cutoff: removed.Seq, Epoch: removed.Epoch, Exposed: steps,
		Next: "run `addition sync` on every remaining device before connecting anything new"}, nil
}

// exposureList is everything the group held, from the credential history and the clients, with the
// provider's step for each (docs/sync-plan.md §5.4).
func exposureList(ctx context.Context, c *catalog.Catalog, st *vault.Store, removed string) ([]ExposureStep, error) {
	history, err := st.CredentialHistory(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	snap, err := st.Snapshot(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	current := map[string]vault.Account{}
	for _, a := range snap.Accounts {
		current[a.ConnectionID] = a
	}
	out := []ExposureStep{}
	for _, h := range history {
		ref := h.Provider + ":" + h.Alias
		acct, stored := current[h.ConnectionID]
		step := ExposureStep{Account: ref, Identity: h.Identity, Stored: stored}
		p, _ := c.Provider(h.Provider)
		cred := snap.Credentials[acct.ID]
		switch {
		case slices.Contains(h.RefreshHomes, removed) || stored && cred.RefreshHome == removed:
			step.Step = "its refresh token lived on the removed device: revoke the app's access on the provider's account page, then `addition connect " + h.Provider + " --as " + h.Alias + "`"
		case h.Kind == vault.KindAPIKey && stored:
			step.Step = "rotate the token on the provider's token page, then `addition connect " + h.Provider + " --as " + h.Alias + "` with the new one"
		case h.Kind == vault.KindAPIKey:
			step.Step = "no longer stored: delete every token ever connected to Addition on the provider's token page"
		case !stored:
			step.Step = "no longer stored: revoke the app's access wholesale on the provider's third-party access page"
		case p != nil && p.OAuth2 != nil && p.OAuth2.RevokeURL == "":
			step.Step = "the provider has no revoke endpoint: revoke the app on the provider's authorized-apps page, then reconnect"
		case p != nil && p.OAuth2 != nil && p.OAuth2.RevokesGrant():
			step.Step = "revoke the grant with `addition accounts remove " + ref + " --revoke --and-siblings` (it lists what it takes down), then reconnect each"
		default:
			step.Step = "`addition accounts remove " + ref + " --revoke`, then `addition connect " + h.Provider + " --as " + h.Alias + "`"
		}
		out = append(out, step)
	}
	for _, cl := range snap.Clients {
		out = append(out, ExposureStep{Client: cl.Provider, Stored: true,
			Step: "rotate the client secret in the provider's console, then `addition client add " + cl.Provider + " --file client_secret.json` on any device; it syncs"})
	}
	return out, nil
}

// SyncPrimary hands the primary role to another device, or, with take, takes it with the recovery key.
func (s *Service) SyncPrimary(ctx context.Context, device string, take bool) (*syncengine.Status, error) {
	if err := s.RequireHuman("sync primary"); err != nil {
		return nil, err
	}
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	if take {
		tty, closeTTY, err := s.terminal()
		if err != nil {
			return nil, err
		}
		defer closeTTY()
		rk, err := s.readRecoveryKey(tty)
		if err != nil {
			return nil, err
		}
		if err := ss.engine.Take(ctx, rk); err != nil {
			return nil, syncError(err)
		}
		_, _ = fmt.Fprintln(tty, "This device is now the primary and the only member. Invite back the devices you want with `addition sync invite`.")
	} else {
		id, err := ss.engine.ResolveDevice(ctx, device)
		if err != nil {
			return nil, syncError(err)
		}
		if err := ss.engine.Handover(ctx, id); err != nil {
			return nil, syncError(err)
		}
	}
	st, err := ss.engine.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	return &st, nil
}

// SyncNow pushes the queue and pulls, now.
func (s *Service) SyncNow(ctx context.Context) (*syncengine.Report, error) {
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	r, err := ss.engine.Sync(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	return &r, nil
}

// SyncStatusResult is `sync status`: the engine's view, with exposed records and conflicts named.
type SyncStatusResult struct {
	syncengine.Status
	ExposedAccounts []string `json:"exposed_accounts"`
	Conflicts       int      `json:"conflicts"`
	Warnings        []string `json:"warnings"`
}

func (s *Service) SyncStatus(ctx context.Context) (*SyncStatusResult, error) {
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	st, err := ss.engine.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	out := &SyncStatusResult{Status: st, ExposedAccounts: []string{}, Warnings: []string{}}
	snap, err := ss.store.Snapshot(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	for _, x := range st.Exposed {
		for _, a := range snap.Accounts {
			if a.RecordID == x.Record && !slices.Contains(out.ExposedAccounts, a.Provider+":"+a.Alias) {
				out.ExposedAccounts = append(out.ExposedAccounts, a.Provider+":"+a.Alias)
			}
		}
	}
	conflicts, err := ss.store.Conflicts(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	out.Conflicts = len(conflicts)
	out.Warnings = statusWarnings(st, out)
	return out, nil
}

func statusWarnings(st syncengine.Status, out *SyncStatusResult) []string {
	var w []string
	if st.Halted {
		w = append(w, "membership is halted: the primary signed two different changes on one parent; run `addition sync primary --take` from a device you trust")
	}
	for _, d := range st.Misbehaving {
		w = append(w, "device "+d+" signed two different changes at one place in its log; remove it with `addition sync remove "+short(d)+"`")
	}
	if st.Role == syncengine.RoleRemoved {
		w = append(w, "this device was removed from the group; ask the primary for an invite and run `addition sync join`")
	}
	for _, d := range st.Devices {
		if d.Stale {
			w = append(w, "device "+short(d.ID)+" has not been heard from for over a week")
		}
	}
	if len(out.ExposedAccounts) > 0 {
		w = append(w, "some records were written under an epoch a removed device held; rotate them: "+strings.Join(out.ExposedAccounts, ", "))
	}
	if out.Conflicts > 0 {
		w = append(w, "two devices created the same alias or client while apart; see `addition sync conflicts` and choose with `addition sync pick`")
	}
	if st.Unpushed > 0 {
		w = append(w, fmt.Sprintf("%d changes exist only on this device until a push succeeds; run `addition sync`", st.Unpushed))
	}
	if w == nil {
		w = []string{}
	}
	return w
}

func (s *Service) SyncDevices(ctx context.Context) ([]syncengine.DeviceStatus, error) {
	ss, err := s.openSync(ctx)
	if err != nil {
		return nil, err
	}
	defer ss.Close()
	st, err := ss.engine.Status(ctx)
	if err != nil {
		return nil, syncError(err)
	}
	if st.Devices == nil {
		st.Devices = []syncengine.DeviceStatus{}
	}
	return st.Devices, nil
}

// SyncConflicts lists every record that claims a conflicted alias or client, the holder first.
func (s *Service) SyncConflicts(ctx context.Context) ([]vault.ConflictClaim, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	claims, err := st.ConflictClaims(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	if claims == nil {
		claims = []vault.ConflictClaim{}
	}
	return claims, nil
}

// PickResult is `sync pick`'s output.
type PickResult struct {
	Kept     string `json:"kept"`
	Provider string `json:"provider"`
	Alias    string `json:"alias,omitempty"`
}

// SyncPick settles a conflict for a person at a terminal: ref is app:alias for an alias conflict or an
// identity root for a client conflict; record is the claimant to keep (a prefix of its id).
func (s *Service) SyncPick(ctx context.Context, ref, record string) (*PickResult, error) {
	if err := s.RequireHuman("sync pick"); err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	claims, err := st.ConflictClaims(ctx)
	if err != nil {
		return nil, vaultError(err)
	}
	provider, alias, isAlias := strings.Cut(ref, ":")
	kind := vault.ConflictClient
	if isAlias {
		kind = vault.ConflictAlias
	}
	var match []string
	for _, c := range claims {
		if c.Kind == kind && c.Provider == provider && c.Alias == alias && record != "" && strings.HasPrefix(c.RecordID, strings.ToLower(record)) {
			match = append(match, c.RecordID)
		}
	}
	if len(match) != 1 {
		return nil, &Error{Code: "unknown-record", Exit: ExitUsage, Message: "name an alias or identity root and one of its records as `addition sync conflicts` lists them"}
	}
	err = st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if isAlias {
			return tx.PickAlias(ctx, provider, alias, match[0])
		}
		return tx.PickClient(ctx, provider, match[0])
	})
	if err != nil {
		return nil, vaultError(err)
	}
	return &PickResult{Kept: match[0], Provider: provider, Alias: alias}, nil
}

// SyncHome moves a rotating account's refresh token to this device: a fresh consent here gives it its
// own token, and the connection op names this device as the home.
func (s *Service) SyncHome(ctx context.Context, ref string, f ConnectOptions) (ConnectOutcome, error) {
	a, err := s.openAccountSession(ctx)
	if err != nil {
		return ConnectOutcome{}, err
	}
	acct, err := a.account(ctx, ref)
	if err != nil {
		_ = a.store.Close()
		return ConnectOutcome{}, err
	}
	cred, _, err := a.credential(ctx, acct)
	_ = a.store.Close()
	if err != nil {
		return ConnectOutcome{}, err
	}
	if cred.RefreshHome == "" {
		return ConnectOutcome{}, &Error{Code: "already-home", Exit: ExitUsage, Message: ref + " can already be refreshed on this device"}
	}
	f.App, f.Alias, f.Method = acct.Provider, acct.Alias, vault.KindOAuth2
	return s.Connect(ctx, f)
}

// refreshOwnedElsewhere is the failure of a call that needs a rotating refresh token another device keeps.
func refreshOwnedElsewhere(acct vault.Account, home string) *Error {
	return &Error{Code: "refresh-owned-elsewhere", Exit: ExitNeedsConnect, Message: fmt.Sprintf(
		"the refresh token of %s:%s rotates and stays on device %s; use the account there, or run `addition sync home %s:%s` to move it here",
		acct.Provider, acct.Alias, short(home), acct.Provider, acct.Alias)}
}
