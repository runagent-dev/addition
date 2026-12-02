package uiserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	lockFile = "ui.lock"
	infoFile = "ui.json"
)

// errLocked is returned by tryLock when another process holds the lock.
var errLocked = errors.New("locked")

// instanceInfo is what a running server leaves in the data dir for the next `addition ui` to find it.
type instanceInfo struct {
	PID    int    `json:"pid"`
	URL    string `json:"url"`
	Secret string `json:"secret"`
}

// Instance is a running UI server: this process's own, or the one another launch already started.
type Instance struct {
	baseURL string
	secret  []byte
	now     func() time.Time
	codeTTL time.Duration

	owned    bool
	home     string
	lock     *os.File
	listener net.Listener
	handler  http.Handler
	closeMu  sync.Once
}

// Launch starts the UI server for cfg, unless one already runs for this data dir; then it returns that one,
// which Serve leaves alone. The lock that decides this is held until the server stops.
func Launch(ctx context.Context, cfg Config) (*Instance, error) {
	cfg = cfg.withDefaults()
	home, err := vault.ResolveHome(cfg.Service.Env)
	if err != nil {
		return nil, unavailable("the data dir cannot be located: " + err.Error())
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, unavailable("cannot create the data dir")
	}
	inst := &Instance{now: cfg.Service.Env.Now, codeTTL: cfg.CodeTTL, home: home}
	inst.lock, err = tryLock(filepath.Join(home, lockFile))
	if errors.Is(err, errLocked) {
		return inst, inst.findRunning()
	}
	if err != nil {
		return nil, unavailable("cannot take the UI lock in the data dir")
	}
	inst.owned = true
	if err := inst.start(ctx, cfg); err != nil {
		inst.Close()
		return nil, err
	}
	return inst, nil
}

func (i *Instance) findRunning() error {
	data, err := os.ReadFile(filepath.Join(i.home, infoFile))
	var info instanceInfo
	if err == nil {
		err = json.Unmarshal(data, &info)
	}
	if err == nil {
		i.secret, err = hex.DecodeString(info.Secret)
	}
	if err != nil || info.URL == "" {
		return unavailable("another addition ui is starting or stopping; try again in a moment")
	}
	i.baseURL = info.URL
	return nil
}

func (i *Instance) start(ctx context.Context, cfg Config) error {
	i.secret = make([]byte, 32)
	if _, err := rand.Read(i.secret); err != nil {
		return err
	}
	server, err := NewServer(cfg, i.secret)
	if err != nil {
		return err
	}
	i.handler = server
	var lc net.ListenConfig
	i.listener, err = lc.Listen(ctx, "tcp", net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)))
	if err != nil {
		return unavailable("cannot listen on " + net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port)) + "; is the port in use?")
	}
	i.baseURL = "http://" + i.listener.Addr().String()
	info, _ := json.Marshal(instanceInfo{PID: os.Getpid(), URL: i.baseURL, Secret: hex.EncodeToString(i.secret)})
	if err := writePrivateFile(filepath.Join(i.home, infoFile), info); err != nil {
		return unavailable("cannot record the running UI in the data dir")
	}
	return nil
}

// writePrivateFile replaces name with a 0600 file holding data, so a reader never sees half of it.
func writePrivateFile(name string, data []byte) error {
	tmp := name + ".tmp"
	_ = os.Remove(tmp)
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

// LoginURL is a fresh single-use link that opens a session.
func (i *Instance) LoginURL() (string, error) {
	code, err := MintCode(i.secret, i.now(), i.codeTTL)
	if err != nil {
		return "", err
	}
	return i.baseURL + "/login?code=" + code, nil
}

// Serve answers requests until ctx ends, then stops the server and releases the lock. For a server another
// process runs it returns nil at once.
func (i *Instance) Serve(ctx context.Context) error {
	if !i.owned {
		return nil
	}
	defer i.Close()
	srv := &http.Server{
		Handler:           i.handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(i.listener) }()
	select {
	case err := <-served:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdown)
	return nil
}

// Close stops listening and releases the lock without serving; Serve calls it when it ends.
func (i *Instance) Close() {
	i.closeMu.Do(func() {
		if !i.owned {
			return
		}
		if i.listener != nil {
			_ = i.listener.Close()
		}
		_ = os.Remove(filepath.Join(i.home, infoFile))
		unlock(i.lock)
	})
}
