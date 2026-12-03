package uiserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/service"
)

const (
	lockFile = "ui.lock"
	infoFile = "ui.json"
	// findAttempts and findWait bound how long a launch waits for the lock owner to publish a live record.
	findAttempts = 20
	findWait     = 100 * time.Millisecond
	// streamsGrace is how much longer than shutdownGrace stopping waits for event streams to end before
	// releasing the lock regardless.
	streamsGrace = 10 * time.Second
	// callsGrace is how long stopping waits for calls to end: a started token refresh must finish and commit.
	callsGrace = 45 * time.Second
)

// shutdownGrace is how long stopping waits for requests before closing their connections; a variable for tests.
var shutdownGrace = 5 * time.Second

// readHeaderTimeout bounds how long a client may take to send its request headers; a variable for tests.
var readHeaderTimeout = 10 * time.Second

// errLocked is returned by tryLock when another process holds the lock.
var errLocked = errors.New("locked")

// instanceInfo is what a running server leaves in the data dir for the next `addition ui` to find it.
type instanceInfo struct {
	PID      int    `json:"pid"`
	URL      string `json:"url"`
	Instance string `json:"instance"`
	Secret   string `json:"secret"`
	// The running server's settings, which a second launch follows instead of its own.
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	AllowHosts []string `json:"allow_hosts"`
	HTTPSProxy bool     `json:"https_proxy"`
	OnlyHost   bool     `json:"only_host"`
}

// Instance is a running UI server: this process's own, or the one another launch already started.
type Instance struct {
	baseURL string
	secret  []byte
	now     func() time.Time
	codeTTL time.Duration
	home    string
	cfg     Config
	// ignored is set when a running server was found whose settings differ from those this launch was given.
	ignored bool
	// headerTimeout is readHeaderTimeout as it was at launch.
	headerTimeout time.Duration
	// pages are the login pages this process wrote, removed when it stops.
	pagesMu sync.Mutex
	pages   []string

	owned    bool
	lock     *os.File
	listener net.Listener
	server   *Server
	closeMu  sync.Once
}

// Login is a fresh single-use link for the terminal, and a private page for the browser launcher that redirects
// to a link with a code of its own, so opening the local browser never spends the link another device needs.
type Login struct {
	URL  string
	Page string
}

// ErrRunning is a data dir whose UI lock another process holds.
var ErrRunning = errors.New("another process holds the UI lock")

// Reserve keeps any UI from starting for cfg's data dir until release is called, without running one.
func Reserve(cfg Config) (release func(), err error) {
	home, err := service.New(cfg.withDefaults().Service).PrepareDataDir()
	if err != nil {
		return nil, err
	}
	lock, err := tryLock(filepath.Join(home, lockFile))
	switch {
	case errors.Is(err, errLocked):
		return nil, ErrRunning
	case err != nil:
		return nil, unavailable("cannot take the UI lock in the data dir")
	}
	return func() { unlock(lock) }, nil
}

// Launch starts the UI server for cfg, unless one already runs for this data dir; then it returns that one,
// once it has answered as the instance its record names. The lock that decides this is held until the server stops.
func Launch(ctx context.Context, cfg Config) (*Instance, error) {
	cfg = cfg.withDefaults()
	svc := service.New(cfg.Service)
	home, err := svc.PrepareDataDir()
	if err != nil {
		return nil, err
	}
	inst := &Instance{now: cfg.Service.Env.Now, codeTTL: cfg.CodeTTL, home: home, cfg: cfg, headerTimeout: readHeaderTimeout}
	for attempt := 1; ; attempt++ {
		inst.lock, err = tryLock(filepath.Join(home, lockFile))
		if err == nil {
			inst.owned = true
			if err := inst.start(ctx, cfg); err != nil {
				inst.Close()
				return nil, err
			}
			return inst, nil
		}
		if !errors.Is(err, errLocked) {
			return nil, unavailable("cannot take the UI lock in the data dir")
		}
		if inst.findRunning(ctx) {
			return inst, nil
		}
		if attempt == findAttempts {
			return nil, unavailable("another addition ui, or an `addition serve` without a web UI, holds the lock but does not answer; " +
				"stop it, or try again in a moment")
		}
		if err := wait(ctx, cfg.Service.Sleep, findWait); err != nil {
			return nil, unavailable("interrupted while looking for the running addition ui")
		}
	}
}

func wait(ctx context.Context, sleep func(context.Context, time.Duration) error, d time.Duration) error {
	if sleep != nil {
		return sleep(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// findRunning trusts the record only when its URL is a loopback IP, or this launch's own --host, and the server
// there answers with the instance id the record names.
func (i *Instance) findRunning(ctx context.Context) bool {
	data, err := os.ReadFile(filepath.Join(i.home, infoFile))
	var info instanceInfo
	if err != nil || json.Unmarshal(data, &info) != nil || info.Instance == "" || !mayProbe(info) {
		return false
	}
	secret, err := hex.DecodeString(info.Secret)
	if err != nil || instanceID(secret) != info.Instance || answeringInstance(ctx, info.URL) != info.Instance {
		return false
	}
	running := i.cfg
	running.Host, running.Port, running.AllowHosts, running.HTTPSProxy = info.Host, info.Port, info.AllowHosts, info.HTTPSProxy
	running.OnlyHost = info.OnlyHost
	i.ignored = differentSettings(i.cfg, running)
	i.baseURL, i.secret, i.cfg = info.URL, secret, running
	return true
}

// mayProbe accepts only http://<ip>:<port> where the IP is loopback or the bind IP the record names.
func mayProbe(info instanceInfo) bool {
	u, err := url.Parse(info.URL)
	if err != nil || u.Scheme != "http" || u.Path != "" || u.Port() == "" {
		return false
	}
	addr, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback() || addr.Unmap().String() == hostname(info.Host)
}

// differentSettings reports whether a second launch was given flags that the running server does not have.
func differentSettings(given, running Config) bool {
	sameHosts := slices.Equal(normalizedHosts(given.AllowHosts), normalizedHosts(running.AllowHosts))
	return (hostname(given.Host) != "127.0.0.1" && hostname(given.Host) != hostname(running.Host)) ||
		(given.Port != 0 && given.Port != running.Port) ||
		(len(given.AllowHosts) > 0 && !sameHosts) ||
		(given.HTTPSProxy && !running.HTTPSProxy)
}

// normalizedHosts is hosts in canonical form, in the order given, without repeats.
func normalizedHosts(hosts []string) []string {
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if h = hostname(h); !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// IgnoredSettings reports whether this launch found a running server whose settings differ from the flags it
// was given; the running server's settings are the ones in force.
func (i *Instance) IgnoredSettings() bool { return i.ignored }

// browserBase is where the browser launcher may send the person: through the HTTPS proxy when there is one,
// else the server itself if it is on loopback. A plain-http address on the network is only ever printed.
func browserBase(cfg Config, base string) string {
	if cfg.HTTPSProxy && len(cfg.AllowHosts) > 0 {
		host := hostname(cfg.AllowHosts[0])
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		return "https://" + host
	}
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	if addr, err := netip.ParseAddr(u.Hostname()); err == nil && addr.Unmap().IsLoopback() {
		return base
	}
	return ""
}

func answeringInstance(ctx context.Context, baseURL string) string {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/api/v1/instance", nil)
	if err != nil {
		return ""
	}
	client := &http.Client{
		Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		Timeout:       2 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	var answer struct {
		Instance string `json:"instance"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 1024)).Decode(&answer) != nil {
		return ""
	}
	return answer.Instance
}

func (i *Instance) start(ctx context.Context, cfg Config) error {
	i.secret = make([]byte, 32)
	if _, err := rand.Read(i.secret); err != nil {
		return err
	}
	var err error
	if i.server, err = NewServer(cfg, i.secret); err != nil {
		return err
	}
	i.server.home = i.home
	address := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var lc net.ListenConfig
	if i.listener, err = lc.Listen(ctx, "tcp", address); err != nil {
		return unavailable("cannot listen on " + address + "; is the port in use?")
	}
	i.baseURL = "http://" + i.listener.Addr().String()
	port := i.listener.Addr().(*net.TCPAddr).Port
	info, _ := json.Marshal(instanceInfo{PID: os.Getpid(), URL: i.baseURL, Instance: i.server.instanceID, Secret: hex.EncodeToString(i.secret),
		Host: hostname(cfg.Host), Port: port, AllowHosts: normalizedHosts(cfg.AllowHosts), HTTPSProxy: cfg.HTTPSProxy,
		OnlyHost: cfg.OnlyHost})
	if err := writePrivateFile(filepath.Join(i.home, infoFile), info); err != nil {
		return unavailable("cannot record the running UI in the data dir")
	}
	return nil
}

// writePrivateFile replaces name with a 0600 file holding data, so a reader never sees half of it.
func writePrivateFile(name string, data []byte) error {
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := name + "." + hex.EncodeToString(suffix) + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, name)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

func unavailable(message string) *service.Error {
	return &service.Error{Code: "ui-unavailable", Exit: service.ExitInternal, Message: message}
}

// BaseURL is where the server listens, such as http://127.0.0.1:41234.
func (i *Instance) BaseURL() string { return i.baseURL }

// Owned reports whether this process runs the server, rather than having found one already running.
func (i *Instance) Owned() bool { return i.owned }

// NewLogin mints a single-use link and writes the page that leads to it.
// Page is empty when there is nowhere the browser launcher may safely be sent.
func (i *Instance) NewLogin() (Login, error) {
	now := i.now()
	sweepLoginPages(i.home, i.secret, now)
	code, err := MintCode(i.secret, now, i.codeTTL)
	if err != nil {
		return Login{}, err
	}
	login := Login{URL: i.baseURL + "/login?code=" + code}
	open := browserBase(i.cfg, i.baseURL)
	if open == "" {
		return login, nil
	}
	pageCode, err := MintCode(i.secret, now, i.codeTTL)
	if err != nil {
		return Login{}, err
	}
	parsed, _ := parseCode(pageCode)
	if login.Page, err = writeLoginPage(i.home, i.secret, parsed, open+"/login?code="+pageCode); err != nil {
		return Login{}, unavailable("cannot write the login page in the data dir")
	}
	i.pagesMu.Lock()
	i.pages = append(i.pages, login.Page)
	i.pagesMu.Unlock()
	return login, nil
}

// Serve answers requests until ctx ends, then stops the server, waits for every event stream and call to end and
// releases the lock. For a server another process runs it returns nil at once.
func (i *Instance) Serve(ctx context.Context) error {
	if !i.owned {
		return nil
	}
	defer i.Close()
	requests, endRequests := context.WithCancel(ctx)
	defer endRequests()
	srv := &http.Server{
		Handler:           i.server,
		ReadHeaderTimeout: i.headerTimeout,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return requests },
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(i.listener) }()
	var err error
	select {
	case err = <-served:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownGrace)
	defer cancel()
	endRequests()
	i.server.stopCalls()
	if srv.Shutdown(shutdown) != nil {
		_ = srv.Close()
	}
	waitFor(&i.server.streamsDone, streamsGrace)
	waitFor(&i.server.calls, callsGrace)
	i.server.Close()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// waitFor waits for group, but no longer than limit.
func waitFor(group *sync.WaitGroup, limit time.Duration) {
	done := make(chan struct{})
	go func() {
		group.Wait()
		close(done)
	}()
	grace := time.NewTimer(limit)
	defer grace.Stop()
	select {
	case <-done:
	case <-grace.C:
	}
}

// Close stops listening and releases the lock without serving; Serve calls it when it ends.
func (i *Instance) Close() {
	i.closeMu.Do(func() {
		if !i.owned {
			return // its pages are the running server's to remove, once used or expired
		}
		i.pagesMu.Lock()
		for _, page := range i.pages {
			_ = os.Remove(page)
		}
		i.pagesMu.Unlock()
		if i.listener != nil {
			_ = i.listener.Close()
		}
		_ = os.Remove(filepath.Join(i.home, infoFile))
		sweepLoginPages(i.home, i.secret, time.Time{})
		unlock(i.lock)
	})
}
