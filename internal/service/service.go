// Package service holds the logic of every addition command, returning typed results and typed errors
// so the CLI and other front ends stay thin callers.
package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// Deps are the edges of the process the service touches; tests swap them for fakes.
type Deps struct {
	CatalogFS  fs.FS
	GuideFS    fs.FS
	Env        vault.Env
	HTTPClient *http.Client
	// BrokerHTTPClient reaches a broker; nil sends https through the environment's proxy, loopback http directly.
	BrokerHTTPClient *http.Client
	OpenBrowser      func(url string) (exited <-chan error)
	// OpenPage shows a provider page to the person at the terminal; nil only prints its address.
	OpenPage        func(url string) error
	LoopbackTimeout time.Duration
	// Sleep replaces waiting between retries.
	Sleep func(ctx context.Context, d time.Duration) error
	// Until waits for the clock to reach t, which ends a prompt nobody answers; nil uses a timer.
	Until func(ctx context.Context, t time.Time) error
	// Prompter reads a secret from a person at a terminal; nil means there is none, and nothing is ever asked.
	Prompter SecretPrompter
	// Terminal opens where to write what only the person at the keyboard may see; nil means there is no terminal.
	Terminal func() (w io.Writer, closeFn func(), err error)
	// Version is addition's version, sent as the User-Agent and reported by doctor and the guide.
	Version string
	// LoopbackProviders lets providers list host:port API hosts and be reached over http; tests only.
	LoopbackProviders bool

	// BeforeLiveToken and BeforeRemoveCommit are for tests: they run just before the credential a live check
	// reads, and just before `accounts remove` takes the writer lock, so a test can change the vault in that window.
	BeforeLiveToken    func()
	BeforeRemoveCommit func()
	// AfterSiblingSelection runs in a revoking remove once the grant's siblings are chosen, before the revocation.
	AfterSiblingSelection func()
	// AfterRemoveSelection runs in `accounts remove` once the account to remove is chosen.
	AfterRemoveSelection func()
	// BeforeCallLog runs just before a call's started event is written.
	BeforeCallLog func()
	// BeforeRotationRevoke runs in `sync rotate` before it reads the connection it will revoke, BeforeRotationSend
	// just before the request, and AfterRotationRevoke once the provider answered, before the answer is recorded.
	BeforeRotationRevoke, BeforeRotationSend, AfterRotationRevoke func()
	// BeforeRotationClientAdd runs in `sync rotate` once a client file was read and checked, before it is stored;
	// BeforeRotationFinish once the person said an item is done, before it is judged and marked.
	BeforeRotationClientAdd, BeforeRotationFinish func()
	// Caller reports who is running the command, for the call log; nil records nobody.
	Caller func() Caller
	// PollInterval is how often `log --follow` looks for new events.
	PollInterval time.Duration
	// SyncTimeout bounds how long a command waits on the mailbox; SyncPullInterval is how stale the last
	// pull may be before a read pulls again. SyncWait is how long join and approve wait for the other
	// device (nil means the invite's lifetime), checking every SyncPoll. Zero means the default.
	// Sync lets commands push to and pull from the sync mailbox around their reads and writes. The CLI sets
	// it; the UI server leaves it off, so its changes reach the mailbox on the next CLI command.
	Sync             bool
	SyncTimeout      time.Duration
	SyncPullInterval time.Duration
	SyncWait         *time.Duration
	SyncPoll         time.Duration
	// SyncCommandTimeout bounds an explicit sync command's mailbox work; zero means a minute.
	SyncCommandTimeout time.Duration
	// WatchJitter spreads `sync watch`'s waits; nil varies each by up to a tenth. Tests make it exact.
	WatchJitter func(time.Duration) time.Duration
	// BeforeWatchStatus runs in `sync watch` between reading the config and the membership; tests only.
	BeforeWatchStatus func()
	// OpenMailbox opens the mailbox at a location; nil opens a folder. Tests swap it for a stalled one.
	OpenMailbox func(ctx context.Context, location string) (mailbox.Mailbox, error)
	// ResolveMailbox checks a mailbox folder exists and returns its path with symlinks resolved; nil uses the
	// file system. Tests swap it for one that stalls.
	ResolveMailbox func(ctx context.Context, location string) (string, error)

	// Limits; zero means the default.
	VerifyTimeout  time.Duration
	ProbeTimeout   time.Duration
	AuditTimeout   time.Duration
	MaxRequestBody int64
	// LocalFiles lets callers name local files to write, as `call -o` does; an HTTP caller leaves it false.
	LocalFiles bool
	// ReadOnly makes the read paths (listings, the call log, doctor, the redactor and the vault watcher) open the
	// vault read-only: no migration, pruning, classification or file removal. PrepareVault does those once.
	ReadOnly bool
	// LinkInDirectory publishes a file without replacing one; tests swap it for a file system without hard links.
	LinkInDirectory func(dir *os.Root, oldName, newName string) error
}

// SecretPrompter asks a person for a secret without echoing it.
type SecretPrompter interface {
	// Interactive reports whether a person is at the terminal, so asking can work.
	Interactive() bool
	ReadSecret() (string, error)
}

// Service runs addition's commands against one set of Deps.
type Service struct {
	d Deps
	// syncOn records that a vault this service opened is in a sync group, so a command pushes after it.
	syncOn atomic.Bool
	// syncFailed records that a sync step around this command could not reach the mailbox.
	syncFailed atomic.Bool
	// givenBucket is the bucket credentials this command was given explicitly (--s3-credentials), by location:
	// for this command they win over the environment.
	givenBucket sync.Map
	// redactor keeps the vault's secrets in every form between calls to Redactor, until the vault changes.
	redactor redactorCache
	// hooks let internal tests count expensive reads.
	hooks testHooks
}

type testHooks struct {
	secretsLoaded func()
	detailsOpened func()
}

func (h testHooks) count(hook func()) {
	if hook != nil {
		hook()
	}
}

// Close releases what the service keeps open between calls; a service that is still used reopens it.
func (s *Service) Close() {
	s.redactor.reset()
}

// New returns a Service over d, filling unset limits with their defaults.
func New(d Deps) *Service {
	if d.Env.Now == nil {
		d.Env.Now = time.Now
	}
	if d.LoopbackTimeout == 0 {
		d.LoopbackTimeout = 5 * time.Minute
	}
	if d.VerifyTimeout == 0 {
		d.VerifyTimeout = 15 * time.Second
	}
	if d.ProbeTimeout == 0 {
		d.ProbeTimeout = DefaultProbeTimeout
	}
	if d.AuditTimeout == 0 {
		d.AuditTimeout = 5 * time.Second
	}
	if d.PollInterval == 0 {
		d.PollInterval = time.Second
	}
	if d.MaxRequestBody == 0 {
		d.MaxRequestBody = 64 << 20
	}
	if d.LinkInDirectory == nil {
		d.LinkInDirectory = func(dir *os.Root, oldName, newName string) error { return dir.Link(oldName, newName) }
	}
	return &Service{d: d}
}

func (s *Service) loadCatalog() (*catalog.Catalog, error) {
	c, err := catalog.LoadWithOptions(s.d.CatalogFS, catalog.Options{AllowHostPorts: s.d.LoopbackProviders})
	if err != nil {
		return nil, &Error{Code: "catalog", Message: err.Error(), Exit: ExitInternal}
	}
	return c, nil
}

func (s *Service) now() time.Time { return s.d.Env.Now() }

// terminal is where to write for the person at the keyboard, never stdout or stderr, which an agent may read.
func (s *Service) terminal() (io.Writer, func(), error) {
	if s.d.Terminal == nil {
		return nil, nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "cannot open the terminal to show this to you"}
	}
	return s.d.Terminal()
}

func (s *Service) openVault(ctx context.Context) (*vault.Store, error) {
	st, err := vault.Open(ctx, s.d.Env)
	if err != nil {
		return nil, vaultError(err)
	}
	if err := s.classifyRefreshTokens(ctx, st); err != nil {
		_ = st.Close()
		return nil, err
	}
	if _, found, err := syncengine.LoadConfig(ctx, st); err == nil && found {
		s.syncOn.Store(true)
	}
	return st, nil
}

// openForReading opens the vault for a read path: read-only when the caller asked for that, else as usual.
func (s *Service) openForReading(ctx context.Context) (*vault.Store, error) {
	if !s.d.ReadOnly {
		return s.openVault(ctx)
	}
	st, err := vault.OpenReadOnly(ctx, s.d.Env)
	if err != nil {
		return nil, vaultError(err)
	}
	return st, nil
}

// PrepareVault applies once what a read-only caller's reads never do: migrations, refresh-token classification,
// leftover key files, the call log's retention, and summaries for rows stored without one. A vault not
// initialised yet needs none.
func (s *Service) PrepareVault(ctx context.Context) error {
	st, err := s.openVault(ctx)
	if typed, ok := errors.AsType[*Error](err); ok && typed.Code == "not-initialized" {
		return nil
	}
	if err != nil {
		return err
	}
	defer st.Close()
	if err := pruneExpiredCalls(ctx, st); err != nil {
		return err
	}
	if _, err := st.BackfillCallSummaries(ctx, summarizeDetails); err != nil {
		return vaultError(err)
	}
	return nil
}

// classifyRefreshTokens tells an upgraded vault, once, which refresh tokens may sync: those of providers
// that do not rotate them. Only the catalog knows.
func (s *Service) classifyRefreshTokens(ctx context.Context, st *vault.Store) error {
	pending, err := st.RefreshClassificationPending(ctx)
	if err != nil {
		return vaultError(err)
	}
	if !pending {
		return nil
	}
	c, err := s.loadCatalog()
	if err != nil {
		return err
	}
	// A failure leaves the mark for the next command to retry; the tokens stay home meanwhile, which is safe.
	_ = st.ClassifyRefreshTokens(ctx, func(provider string) bool { return refreshPortable(c, provider) },
		func(provider string) bool {
			p, ok := c.Provider(provider)
			return !ok || p.OAuth2 == nil || p.OAuth2.RefreshSupported
		})
	return nil
}

func (s *Service) userAgent() string { return "addition/" + s.d.Version }

// writeJSON prints v without HTML escaping, so URLs stay copyable.
func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	return enc.Encode(v)
}
