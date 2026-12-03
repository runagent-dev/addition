package cli

import (
	"context"
	"io"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

// deps are the edges of the process that commands touch; tests swap them for fakes.
type deps struct {
	catalogFS   fs.FS
	guideFS     fs.FS
	env         vault.Env
	httpClient  *http.Client
	openBrowser func(url string) (exited <-chan error)
	// openPage shows a provider page to the person; nil only prints its address.
	openPage        func(url string) error
	loopbackTimeout time.Duration
	// stdin replaces the process's standard input when set; sleep replaces waiting between retries.
	stdin io.Reader
	sleep func(ctx context.Context, d time.Duration) error
	// until replaces waiting for a time, such as an invite's expiry.
	until func(ctx context.Context, t time.Time) error
	// ipv6Loopback replaces the probe for [::1], where `serve` puts its web UI.
	ipv6Loopback func(ctx context.Context) bool
	// prompter reads a secret from a person at a terminal; nil means there is none, and nothing is ever asked.
	prompter secretPrompter
	// tty receives what only the person at the terminal may see, such as a generated passphrase; nil opens the terminal.
	tty io.Writer
	// beforeLiveToken and beforeRemoveCommit are for tests: they run just before the credential a live check
	// reads, and just before `accounts remove` takes the writer lock, so a test can change the vault in that window.
	beforeLiveToken    func()
	beforeRemoveCommit func()
	// afterSiblingSelection runs in `accounts remove --revoke` once the grant's siblings are chosen, before the revocation.
	afterSiblingSelection func()
	// afterRemoveSelection runs in `accounts remove` once the account to remove is chosen.
	afterRemoveSelection func()
	// beforeCallLog runs just before a call's started event is written.
	beforeCallLog func()
	// beforeRotationRevoke and afterRotationRevoke run around the revocation `sync rotate` sends.
	beforeRotationRevoke, beforeRotationSend, afterRotationRevoke, beforeRotationClientAdd, beforeRotationFinish func()
	// loopbackProviders is for tests: providers may list host:port API hosts and be reached over http.
	loopbackProviders bool
	// syncWait bounds how long `sync join` and `sync approve` wait for the other device; nil is the default.
	syncWait *time.Duration
	// syncTimeout, syncCommandTimeout and openMailbox are for tests: shorter deadlines and a mailbox that stalls.
	syncTimeout, syncCommandTimeout time.Duration
	openMailbox                     func(ctx context.Context, location string) (mailbox.Mailbox, error)
	resolveMailbox                  func(ctx context.Context, location string) (string, error)
	// brokerHTTPClient is for tests: it stands between a thin client and its broker.
	brokerHTTPClient *http.Client
	// brokerReady is for tests: it gets the address `serve` listens on once it does.
	brokerReady func(url string)
	// watchJitter replaces the random spread of `sync watch`'s waits.
	watchJitter func(time.Duration) time.Duration
	// beforeWatchStatus runs in `sync watch` between reading the config and the membership.
	beforeWatchStatus func()
}

func productionDeps() deps {
	return deps{
		catalogFS:       shared.FS,
		guideFS:         shared.Guide,
		env:             vault.OSEnv(),
		httpClient:      &http.Client{Timeout: 30 * time.Second},
		openBrowser:     openSystemBrowser,
		openPage:        openSystemPage,
		loopbackTimeout: 5 * time.Minute,
		prompter:        terminalPrompter{fd: int(os.Stdin.Fd())},
	}
}

type secretPrompter = service.SecretPrompter

// Package-level so tests can shorten or shrink them; service.New fills in the same defaults.
var (
	verifyTimeout         = 15 * time.Second
	probeTimeout          = defaultProbeTimeout
	auditTimeout          = 5 * time.Second
	maxRequestBody  int64 = 64 << 20
	linkInDirectory       = func(dir *os.Root, oldName, newName string) error { return dir.Link(oldName, newName) }
)

const defaultProbeTimeout = service.DefaultProbeTimeout

// service builds the service the commands call from these edges.
func (d deps) service() *service.Service { return service.New(d.serviceDeps()) }

func (d deps) serviceDeps() service.Deps {
	return service.Deps{
		CatalogFS: d.catalogFS, GuideFS: d.guideFS, Env: d.env, HTTPClient: d.httpClient,
		OpenBrowser: d.openBrowser, OpenPage: d.openPage, LoopbackTimeout: d.loopbackTimeout, Sleep: d.sleep, Until: d.until, Prompter: d.prompter,
		Terminal: d.terminal, Version: currentBuild().Version, LoopbackProviders: d.loopbackProviders,
		BeforeLiveToken: d.beforeLiveToken, BeforeRemoveCommit: d.beforeRemoveCommit, AfterSiblingSelection: d.afterSiblingSelection,
		AfterRemoveSelection: d.afterRemoveSelection,
		BeforeCallLog:        d.beforeCallLog, Caller: d.observeCaller,
		BeforeRotationRevoke: d.beforeRotationRevoke, BeforeRotationSend: d.beforeRotationSend, AfterRotationRevoke: d.afterRotationRevoke,
		BeforeRotationClientAdd: d.beforeRotationClientAdd, BeforeRotationFinish: d.beforeRotationFinish,
		VerifyTimeout: verifyTimeout, ProbeTimeout: probeTimeout, AuditTimeout: auditTimeout,
		MaxRequestBody: maxRequestBody, LinkInDirectory: linkInDirectory, LocalFiles: true, Sync: true, SyncWait: d.syncWait,
		SyncTimeout: d.syncTimeout, SyncCommandTimeout: d.syncCommandTimeout, OpenMailbox: d.openMailbox, ResolveMailbox: d.resolveMailbox,
		WatchJitter: d.watchJitter, BeforeWatchStatus: d.beforeWatchStatus, BrokerHTTPClient: d.brokerHTTPClient,
	}
}

// terminalPrompter reads from the controlling terminal on fd.
type terminalPrompter struct{ fd int }

func (p terminalPrompter) Interactive() bool { return term.IsTerminal(p.fd) }

func (p terminalPrompter) ReadSecret() (string, error) {
	secret, err := term.ReadPassword(p.fd)
	return string(secret), err
}

// ReadLine reads one visible line, byte by byte so nothing past it is consumed.
func (p terminalPrompter) ReadLine() (string, error) {
	in := os.NewFile(uintptr(p.fd), "stdin")
	var line []byte
	buf := make([]byte, 1)
	for {
		n, err := in.Read(buf)
		if n == 1 && buf[0] != '\n' {
			line = append(line, buf[0])
			continue
		}
		if n == 1 || err == io.EOF && len(line) > 0 {
			return strings.TrimRight(string(line), "\r"), nil
		}
		if err != nil {
			return "", err
		}
	}
}

// terminal is where to write for the person at the keyboard, never stdout or stderr, which an agent may read.
func (d deps) terminal() (io.Writer, func(), error) {
	if d.tty != nil {
		return d.tty, func() {}, nil
	}
	name := "/dev/tty"
	if runtime.GOOS == "windows" {
		name = "CONOUT$"
	}
	f, err := os.OpenFile(name, os.O_WRONLY, 0)
	if err != nil {
		return nil, nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "cannot open the terminal to show this to you"}
	}
	return f, func() { _ = f.Close() }, nil
}

// openSystemBrowser hands url to the platform's launcher and reports, later, how it exited.
func openSystemBrowser(url string) <-chan error {
	switch runtime.GOOS {
	case "darwin":
		return launch(exec.Command("open", url))
	case "windows":
		return launch(exec.Command("rundll32", "url.dll,FileProtocolHandler", url))
	}
	return launch(exec.Command("xdg-open", url))
}

// openSystemPage opens url in the system browser without waiting for it.
func openSystemPage(url string) error {
	select {
	case err := <-openSystemBrowser(url):
		return err
	default:
		return nil
	}
}

// launch starts cmd and yields, once, its start failure or its exit status.
func launch(cmd *exec.Cmd) <-chan error {
	exited := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		exited <- err
		return exited
	}
	go func() { exited <- cmd.Wait() }()
	return exited
}

// lookupEnv reads the process environment through the injected one.
func (d deps) lookupEnv(name string) (string, bool) {
	if d.env.LookupEnv == nil {
		return os.LookupEnv(name)
	}
	return d.env.LookupEnv(name)
}
