package syncengine

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
	"github.com/runagent-dev/addition/internal/vault"
)

// rotation is the shipped providers' policy: Google's and GitHub's refresh tokens do not rotate.
func rotation(provider string) bool {
	switch provider {
	case "gmail", "google-drive", "google-calendar", "github", "clickup":
		return false
	}
	return true
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// adversary is a mailbox in the middle: it can hide blobs, fail after storing, reverse listings, and its
// backing folder can be written directly to forge or replay blobs.
type adversary struct {
	mailbox.Mailbox
	mu       sync.Mutex
	hidden   map[string]bool
	hideAll  bool
	lostAcks int
	reverse  bool
	failPuts bool
	// failGets makes every Get fail as an unreachable mailbox would.
	failGets bool
	// onPut runs before each Put; an error fails it.
	onPut func(blob []byte) error
	// failGet fails the Get of these names; gets counts every Get.
	failGet map[string]bool
	gets    int
	// onGet runs before each Get with its count so far; an error fails it.
	onGet func(n int) error
	// requests counts every List, Get and Put.
	requests int
}

func (a *adversary) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	a.mu.Lock()
	a.requests++
	a.mu.Unlock()
	names, next, err := a.Mailbox.List(ctx, group, cursor)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.hideAll {
		return nil, "", err
	}
	names = slices.DeleteFunc(names, func(n string) bool { return a.hidden[n] })
	if a.reverse {
		slices.Reverse(names)
	}
	return names, next, err
}

func (a *adversary) Get(ctx context.Context, group, name string) ([]byte, error) {
	a.mu.Lock()
	hidden := a.hidden[name] || a.hideAll
	failing := a.failGets || a.failGet[name]
	a.gets++
	a.requests++
	n, onGet := a.gets, a.onGet
	a.mu.Unlock()
	if onGet != nil {
		if err := onGet(n); err != nil {
			return nil, err
		}
	}
	if failing {
		return nil, errors.New("the mailbox stopped answering")
	}
	if hidden {
		return nil, mailbox.ErrNotFound
	}
	return a.Mailbox.Get(ctx, group, name)
}

func (a *adversary) Put(ctx context.Context, group string, blob []byte) (string, error) {
	a.mu.Lock()
	fail, onPut := a.failPuts, a.onPut
	a.requests++
	a.mu.Unlock()
	if fail {
		return "", errors.New("the mailbox refused the write")
	}
	if onPut != nil {
		if err := onPut(blob); err != nil {
			return "", err
		}
	}
	name, err := a.Mailbox.Put(ctx, group, blob)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err == nil && a.lostAcks > 0 {
		a.lostAcks--
		return "", errors.New("connection reset before the acknowledgement")
	}
	return name, err
}

// UseCredentials hands the engine's credentials to a network mailbox underneath.
func (a *adversary) UseCredentials(src mailbox.CredentialSource) {
	if inner, ok := a.Mailbox.(mailbox.Authenticated); ok {
		inner.UseCredentials(src)
	}
}

func (a *adversary) RegisterInvite(ctx context.Context, group, tokenHash string, expires time.Time) error {
	if inner, ok := a.Mailbox.(mailbox.InviteRegistrar); ok {
		return inner.RegisterInvite(ctx, group, tokenHash, expires)
	}
	return nil
}

func (a *adversary) DeleteGroup(ctx context.Context, group string) error {
	if inner, ok := a.Mailbox.(mailbox.Deleter); ok {
		return inner.DeleteGroup(ctx, group)
	}
	return nil
}

func (a *adversary) hide(names ...string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, n := range names {
		a.hidden[n] = true
	}
}

func (a *adversary) reveal() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.hidden, a.hideAll = map[string]bool{}, false
}

var keyringMock sync.Once

// world is one shared mailbox and a clock. The mailbox is a folder, or `mailbox serve` storing its blobs in
// that folder, reached over HTTP.
type world struct {
	t      *testing.T
	folder string
	clock  *clock
	nodes  []*node
	serve  *mailboxNet
}

func newWorld(t *testing.T) *world {
	t.Helper()
	keyringMock.Do(keyring.MockInit)
	return &world{t: t, folder: t.TempDir(), clock: &clock{t: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)}}
}

const (
	backendFolder = "folder"
	backendServe  = "serve"
)

// newWorldOn is a world on the given backend.
func newWorldOn(t *testing.T, backend string) *world {
	t.Helper()
	w := newWorld(t)
	if backend == backendServe {
		w.serve = startMailboxNet(t, w.folder, w.clock.Now)
	}
	return w
}

// forEachBackend runs a scenario once over a folder and once over `mailbox serve`.
func forEachBackend(t *testing.T, scenario func(t *testing.T, w *world)) {
	for _, backend := range []string{backendFolder, backendServe} {
		t.Run(backend, func(t *testing.T) {
			t.Parallel()
			scenario(t, newWorldOn(t, backend))
		})
	}
}

// location is where devices reach the world's mailbox.
func (w *world) location() string {
	if w.serve != nil {
		return w.serve.url()
	}
	return w.folder
}

// newBox is one device's own connection to the world's mailbox.
func (w *world) newBox() mailbox.Mailbox {
	w.t.Helper()
	if w.serve != nil {
		return w.serve.client(w.t)
	}
	folder, err := mailbox.OpenFolder(w.folder)
	if err != nil {
		w.t.Fatal(err)
	}
	return folder
}

// node is one device: its own vault, and its own view of the shared mailbox.
type node struct {
	w     *world
	name  string
	home  string
	store *vault.Store
	box   *adversary
	eng   *Engine
}

func (w *world) node(name string) *node {
	w.t.Helper()
	dir := w.t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		w.t.Fatal(err)
	}
	home := filepath.Join(dir, "home")
	env := vault.Env{LookupEnv: func(k string) (string, bool) {
		if k == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}, GOOS: "linux", Now: w.clock.Now}
	ctx := context.Background()
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		w.t.Fatal(err)
	}
	store, err := vault.Open(ctx, env)
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(func() { _ = store.Close() })
	box := &adversary{Mailbox: w.newBox(), hidden: map[string]bool{}}
	n := &node{w: w, name: name, home: home, store: store, box: box,
		eng: New(Options{Store: store, Mailbox: box, Rotates: rotation, Now: w.clock.Now, Random: rand.Reader})}
	w.nodes = append(w.nodes, n)
	return n
}

func (n *node) id() string {
	n.w.t.Helper()
	d, err := n.store.Device(context.Background())
	if err != nil {
		n.w.t.Fatal(err)
	}
	return d.ID
}

func (n *node) must(err error) {
	n.w.t.Helper()
	if err != nil {
		n.w.t.Fatalf("%s: %v", n.name, err)
	}
}

func (n *node) sync() Report {
	n.w.t.Helper()
	r, err := n.eng.Sync(context.Background())
	n.must(err)
	return r
}

func (n *node) status() Status {
	n.w.t.Helper()
	st, err := n.eng.Status(context.Background())
	n.must(err)
	return st
}

// init makes n the first device of a new group and returns the recovery key.
func (n *node) init() syncrypto.RecoveryKey {
	n.w.t.Helper()
	rk, err := syncrypto.NewRecoveryKey(rand.Reader)
	n.must(err)
	_, err = n.eng.Init(context.Background(), n.w.location(), rk, func(string) error { return nil })
	n.must(err)
	return rk
}

// pair runs the whole invite, join, approve dance between a primary and a new device.
func (w *world) pair(primary, joiner *node) {
	w.t.Helper()
	ctx := context.Background()
	inv, err := primary.eng.Invite(ctx)
	primary.must(err)
	joiner.must(joiner.eng.RequestJoin(ctx, inv.Code, w.location()))
	enrolled, err := primary.eng.Enroll(ctx, joiner.id())
	primary.must(err)
	mine, ok, err := joiner.eng.MyPairing(ctx)
	joiner.must(err)
	if !ok || strings.Join(mine.Words, " ") != strings.Join(enrolled.Words, " ") || len(mine.Words) != 6 {
		w.t.Fatalf("words differ: %v vs %v", mine.Words, enrolled.Words)
	}
	joiner.must(joiner.eng.Accept(ctx, mine.Enroll))
	primary.must(primary.eng.Confirm(ctx, joiner.id(), enrolled.Enroll))
	joiner.sync()
	primary.sync()
}

// connect stores an account as a connect on this device would.
func (n *node) connect(provider, alias string, cred vault.Credential) vault.Account {
	n.w.t.Helper()
	ctx := context.Background()
	acct, err := n.store.CreateAccount(ctx, vault.Account{Provider: provider, Alias: alias, Identity: alias + "@" + n.name + ".example", Subject: "sub-" + alias})
	n.must(err)
	n.must(n.store.PutCredential(ctx, acct.ID, cred))
	return acct
}

// state is the synced content of n's vault, for comparing devices.
func (n *node) state() string {
	n.w.t.Helper()
	snap, err := n.store.Snapshot(context.Background())
	n.must(err)
	var lines []string
	for _, c := range snap.Clients {
		lines = append(lines, fmt.Sprintf("client %s %s %s", c.Provider, c.RecordID, c.ClientID))
	}
	for _, a := range snap.Accounts {
		c := snap.Credentials[a.ID]
		lines = append(lines, fmt.Sprintf("account %s:%s %s %s %s cred=%s/%v", a.Provider, a.Alias, a.RecordID, a.Identity, a.Status, c.Kind, c.RefreshToken != "" || c.RefreshHome != ""))
	}
	for p, alias := range snap.Defaults {
		lines = append(lines, "default "+p+" "+alias)
	}
	conflicts, err := n.store.Conflicts(context.Background())
	n.must(err)
	for _, c := range conflicts {
		lines = append(lines, "conflict "+c.Kind+" "+c.Provider+" "+c.Alias+" "+c.RecordID)
	}
	sort.Strings(lines)
	return strings.Join(lines, "\n")
}

func (n *node) account(provider, alias string) (vault.Account, vault.Credential, bool) {
	n.w.t.Helper()
	acct, cred, found, err := n.store.AccountWithCredential(context.Background(), provider, alias)
	if errors.Is(err, vault.ErrNotFound) {
		return vault.Account{}, vault.Credential{}, false
	}
	n.must(err)
	return acct, cred, found
}

// blobs is every file the mailbox holds, by name.
func (w *world) blobs() map[string][]byte {
	w.t.Helper()
	out := map[string][]byte{}
	_ = filepath.WalkDir(w.folder, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !mailbox.ValidName(d.Name()) {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(w.folder, path)
		out[rel] = data
		return nil
	})
	return out
}

func (w *world) group(n *node) string {
	cfg, _, err := LoadConfig(context.Background(), n.store)
	n.must(err)
	return cfg.Group
}

// opBlobs is every op in the mailbox written by device.
func (w *world) opBlobs(device string) []OpBlob {
	var out []OpBlob
	for _, data := range w.blobs() {
		var b OpBlob
		if blobKind(data) == blobOp && decodeStrict(data, &b) == nil && b.Header.Header.Device == device {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Header.Header.Seq < out[j].Header.Header.Seq })
	return out
}

// put writes blob straight into the folder, as anyone who can write it could.
func (w *world) put(group string, blob []byte) string {
	w.t.Helper()
	folder, _ := mailbox.OpenFolder(w.folder)
	name, err := folder.Put(context.Background(), group, blob)
	if err != nil {
		w.t.Fatal(err)
	}
	return name
}

// keysOf opens n's group keys from its stored chain.
func (n *node) keys() (membership.Resolution, map[int64]syncrypto.GroupKey, identity) {
	n.w.t.Helper()
	ctx := context.Background()
	cfg, err := n.eng.config(ctx)
	n.must(err)
	res, err := n.eng.resolution(ctx, cfg)
	n.must(err)
	id, err := n.eng.identity(ctx)
	n.must(err)
	return res, n.eng.groupKeys(res, id), id
}

// forgeOp seals and signs an op as n's device, at any seq and under any membership it names, the way a
// misbehaving device could; it bypasses every check Push makes.
func (n *node) forgeOp(seq int64, prev string, st membership.State, gk syncrypto.GroupKey, body vault.OpBody) []byte {
	n.w.t.Helper()
	_, _, id := n.keys()
	header := CoreHeader{V: 1, Group: st.Group, Device: id.device.ID, Seq: seq, Prev: prev, Epoch: st.Epoch, MSeq: st.Seq, MHash: st.Head}
	data, _ := jsonMarshal(body)
	blob, err := sealOp(rand.Reader, header, nil, data, gk, id.keys.Ed25519)
	n.must(err)
	return encode(blob)
}

// accept accepts, on a joining device, the enrollment the chain holds for it.
func (n *node) accept() error {
	p, _, err := n.eng.MyPairing(context.Background())
	if err != nil {
		return err
	}
	return n.eng.Accept(context.Background(), p.Enroll)
}

// confirm confirms, on the primary, the enrollment the chain holds for device.
func (n *node) confirm(device string) error {
	p, err := n.eng.PendingPairing(context.Background(), device)
	if err != nil {
		return err
	}
	return n.eng.Confirm(context.Background(), device, p.Enroll)
}

// twin opens a second handle on n's vault, as another addition process on the same machine, with its own
// view of the mailbox.
func (n *node) twin() *node {
	n.w.t.Helper()
	env := vault.Env{LookupEnv: func(k string) (string, bool) {
		if k == "ADDITION_HOME" {
			return n.home, true
		}
		return "", false
	}, GOOS: "linux", Now: n.w.clock.Now}
	store, err := vault.Open(context.Background(), env)
	if err != nil {
		n.w.t.Fatal(err)
	}
	n.w.t.Cleanup(func() { _ = store.Close() })
	box := &adversary{Mailbox: n.w.newBox(), hidden: map[string]bool{}}
	return &node{w: n.w, name: n.name + "'", home: n.home, store: store, box: box,
		eng: New(Options{Store: store, Mailbox: box, Rotates: rotation, Now: n.w.clock.Now, Random: rand.Reader})}
}

// changeNamed is the mailbox name of the first membership change of kind.
func (w *world) changeNamed(kind membership.Kind) string {
	for name, data := range w.blobs() {
		if c, err := parseChangeBlob(data); err == nil && c.Kind == kind {
			return name[len(name)-64:]
		}
	}
	w.t.Fatalf("no %s change in the mailbox", kind)
	return ""
}
