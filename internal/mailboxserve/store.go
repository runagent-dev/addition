package mailboxserve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

// On disk a group is the folder mailbox's layout, <dir>/<group>/<blob>, plus files a folder mailbox skips:
// the order blobs arrived in with what each is, the membership the server accepted, and the live invites.
const (
	indexFile   = ".index"
	chainFile   = ".chain"
	invitesFile = ".invites"
	lockFile    = ".lock"
)

// Every blob a mailbox serve stores is one of the sync protocol's.
const (
	kindChange = "change"
	kindOp     = "op"
	kindJoin   = "join"
	kindAccept = "accept"
)

type invite struct {
	Hash    string    `json:"hash"`
	Expires time.Time `json:"expires"`
	// Join and Accept are the blobs the invite already posted, one of each.
	Join   string `json:"join,omitempty"`
	Accept string `json:"accept,omitempty"`
}

// group is what the server keeps of one group. Its membership (every valid change, the head it accepted,
// the invites) is loaded first and alone, so a request is judged without reading any blob; the rest (every
// blob's name, kind, identity and size) only once a request was let in.
type group struct {
	id      string
	changes []membership.Change
	head    string
	res     *membership.Resolution
	invites []invite
	// memberMod is the directory's time when the membership was last checked against the blobs on disk.
	memberMod time.Time
	// resolves counts whole-chain resolutions, for tests.
	resolves *atomic.Int64

	loaded bool
	names  []string
	// changeNames are the membership changes among names, in order: what a read-only signer lists.
	changeNames []string
	kinds       map[string]string
	// identities maps what a blob is (a change's hash, an op's header hash) to the one name it is stored under.
	identities map[string]string
	// bySigner counts what each read-only signer stored, for its quota.
	bySigner map[string]int
	bytes    int64
	// changeBytes is the part of bytes that membership changes take, which has its own cap.
	changeBytes int64
	modTime     time.Time
}

func blobKind(data []byte) string {
	var probe struct {
		T string `json:"t"`
	}
	if json.Unmarshal(data, &probe) != nil {
		return ""
	}
	switch probe.T {
	case kindChange, kindOp, kindJoin, kindAccept:
		return probe.T
	}
	return ""
}

type changeBlob struct {
	T      string          `json:"t"`
	Change json.RawMessage `json:"change"`
}

type acceptBlob struct {
	T      string            `json:"t"`
	Accept membership.Accept `json:"accept"`
}

func parseChange(data []byte) (membership.Change, bool) {
	var b changeBlob
	if json.Unmarshal(data, &b) != nil {
		return membership.Change{}, false
	}
	c, err := membership.Parse(b.Change)
	return c, err == nil
}

func parseAccept(data []byte) (membership.Accept, bool) {
	var b acceptBlob
	if json.Unmarshal(data, &b) != nil {
		return membership.Accept{}, false
	}
	return b.Accept, true
}

// resolution is the group's chain resolved from the head the server accepted, with the rollback and fork
// rules every device applies: it never moves back, and past a fork it takes nothing more.
func (g *group) resolution() (membership.Resolution, bool) {
	if g.res == nil {
		if g.resolves != nil {
			g.resolves.Add(1)
		}
		res, err := membership.Resolve(g.id, g.changes, g.head)
		if errors.Is(err, membership.ErrUnknownHead) {
			res, err = membership.Resolve(g.id, g.changes, "")
		}
		if err != nil {
			return membership.Resolution{}, false
		}
		g.res = &res
	}
	return *g.res, true
}

func (g *group) has(name string) bool { _, ok := g.kinds[name]; return ok }

func newGroup(id string) *group {
	return &group{id: id, kinds: map[string]string{}, identities: map[string]string{}, bySigner: map[string]int{}}
}

// identityOf is what a stored blob is, read without checking it: the server checked it when it took it.
func identityOf(data []byte) string {
	switch blobKind(data) {
	case kindChange:
		if c, ok := parseChange(data); ok {
			return "change " + c.Hash()
		}
	case kindOp:
		var b opBlob
		if json.Unmarshal(data, &b) == nil {
			return "op " + syncrypto.Hash(headerDomain, b.Header.Header.marshal())
		}
	case kindJoin:
		var b joinBlob
		if json.Unmarshal(data, &b) == nil {
			return "join " + b.Request.Device + " " + b.Request.Invite
		}
	case kindAccept:
		if a, ok := parseAccept(data); ok {
			return "accept " + a.Hash()
		}
	}
	return ""
}

// identityKey is how the index writes an identity: its hash, so a line has no spaces in it.
func identityKey(identity string) string {
	if identity == "" {
		return "-"
	}
	sum := sha256.Sum256([]byte(identity))
	return hex.EncodeToString(sum[:])
}

// add records a stored blob in the loaded part; size and identity key come from the index or the blob.
func (g *group) add(name, kind, signer string, size int64, idKey string) {
	g.names = append(g.names, name)
	g.kinds[name] = kind
	g.bytes += size
	if kind == kindChange {
		g.changeNames = append(g.changeNames, name)
		g.changeBytes += size
	}
	if idKey != "" && idKey != "-" {
		if _, seen := g.identities[idKey]; !seen {
			g.identities[idKey] = name
		}
	}
	if signer != "" && signer != "-" {
		g.bySigner[signer]++
	}
}

// addChange takes a change into the membership, unless it is there already.
func (g *group) addChange(c membership.Change) bool {
	h := c.Hash()
	if slices.ContainsFunc(g.changes, func(x membership.Change) bool { return x.Hash() == h }) {
		return false
	}
	g.changes = append(g.changes, c)
	if g.res != nil {
		if next, ok := g.res.Extend(c); ok {
			g.res = &next // the line grew by one: no need to resolve it all again
			return true
		}
	}
	g.res = nil
	return true
}

// disk is the server's storage: a folder mailbox for the blobs, os.Root for the rest.
type disk struct {
	dir    string
	folder *mailbox.Folder
	// fail is for tests: it can fail a write at a named step ("blob", "index", "invites", "parent-sync").
	fail func(step string) error
	// reads counts blobs read from disk, and resolves whole-chain resolutions, for tests.
	reads    atomic.Int64
	resolves atomic.Int64
	lock     *os.File
}

func (d *disk) failAt(step string) error {
	if d.fail == nil {
		return nil
	}
	return d.fail(step)
}

// ErrDirInUse is a storage directory another `mailbox serve` holds.
var ErrDirInUse = errors.New("another mailbox serve uses this directory")

func openDisk(dir string) (*disk, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	folder, err := mailbox.OpenFolder(dir)
	if err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path.Join(folder.Root(), lockFile), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockExclusive(lock); err != nil {
		_ = lock.Close()
		return nil, ErrDirInUse
	}
	return &disk{dir: folder.Root(), folder: folder, lock: lock}, nil
}

func (d *disk) close() error {
	if d.lock == nil {
		return nil
	}
	_ = unlockFile(d.lock)
	err := d.lock.Close()
	d.lock = nil
	return err
}

func (d *disk) readBlob(ctx context.Context, id, name string) ([]byte, error) {
	d.reads.Add(1)
	return d.folder.Get(ctx, id, name)
}

func (d *disk) exists(id string) bool {
	info, err := os.Stat(path.Join(d.dir, id))
	return err == nil && info.IsDir()
}

func (d *disk) groupIDs() ([]string, error) {
	entries, err := os.ReadDir(d.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() && mailbox.ValidName(e.Name()) {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

type chainRecord struct {
	Head    string            `json:"head"`
	Changes []json.RawMessage `json:"changes"`
}

// loadMembership reads a group's membership and invites: two small files and no blob. A group stored
// without a chain record gets one built from its blobs, once.
func (d *disk) loadMembership(ctx context.Context, id string) (*group, error) {
	g := d.newGroup(id)
	raw, err := os.ReadFile(path.Join(d.dir, id, chainFile))
	switch {
	case err == nil:
		var rec chainRecord
		if json.Unmarshal(raw, &rec) != nil {
			return nil, errors.New("a group's chain record is malformed")
		}
		for _, c := range rec.Changes {
			if ch, err := membership.Parse(c); err == nil {
				g.addChange(ch)
			}
		}
		g.head = rec.Head
	case errors.Is(err, fs.ErrNotExist):
		if err := d.loadData(ctx, g); err != nil {
			return nil, err
		}
	default:
		return nil, err
	}
	if raw, err := os.ReadFile(path.Join(d.dir, id, invitesFile)); err == nil {
		_ = json.Unmarshal(raw, &g.invites)
	}
	return g, nil
}

// loadData reads the index (no blob, unless a line lacks what it records), then indexes any blob on disk the
// index lacks; a change the chain record lacks joins the membership.
func (d *disk) loadData(ctx context.Context, g *group) error {
	if g.loaded {
		return d.reconcile(ctx, g)
	}
	raw, err := os.ReadFile(path.Join(d.dir, g.id, indexFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || !mailbox.ValidName(fields[0]) || g.has(fields[0]) {
			continue
		}
		name, kind, signer := fields[0], fields[1], "-"
		if len(fields) > 2 {
			signer = fields[2]
		}
		if len(fields) >= 5 && kind != kindChange {
			size, err := strconv.ParseInt(fields[3], 10, 64)
			if _, statErr := os.Stat(path.Join(d.dir, g.id, name)); errors.Is(statErr, fs.ErrNotExist) {
				continue // indexed, then the blob never landed: nothing to count
			}
			if err == nil {
				g.add(name, kind, signer, size, fields[4])
				continue
			}
		}
		data, err := d.readBlob(ctx, g.id, name)
		if err != nil || blobKind(data) == "" {
			continue
		}
		d.take(g, name, signer, data)
	}
	g.loaded = true
	return d.reconcile(ctx, g)
}

func (d *disk) newGroup(id string) *group {
	g := newGroup(id)
	g.resolves = &d.resolves
	return g
}

// refreshMembership takes into the membership any change on disk the chain record lacks: one a crash left
// between storing it and recording it, or one put there by hand. It reads the index and the directory only
// when the directory changed, and a blob only when neither the chain nor the index accounts for it.
func (d *disk) refreshMembership(ctx context.Context, g *group) error {
	info, err := os.Stat(path.Join(d.dir, g.id))
	if err != nil || info.ModTime().Equal(g.memberMod) {
		return nil
	}
	known := map[string]bool{}
	for _, c := range g.changes {
		known[identityKey("change "+c.Hash())] = true
	}
	raw, err := os.ReadFile(path.Join(d.dir, g.id, indexFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	indexed := map[string]bool{}
	var unknown []string
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || !mailbox.ValidName(fields[0]) {
			continue
		}
		indexed[fields[0]] = true
		if fields[1] == kindChange && (len(fields) < 5 || !known[fields[4]]) {
			unknown = append(unknown, fields[0])
		}
	}
	names, _, err := d.folder.List(ctx, g.id, "")
	if err != nil {
		return err
	}
	for _, n := range names {
		if !indexed[n] {
			unknown = append(unknown, n)
		}
	}
	added := false
	for _, n := range unknown {
		data, err := d.readBlob(ctx, g.id, n)
		if err != nil || blobKind(data) != kindChange {
			continue
		}
		if c, ok := parseChange(data); ok && g.addChange(c) {
			added = true
		}
	}
	if added {
		if err := d.saveChain(g); err != nil {
			return err
		}
	}
	if info, err := os.Stat(path.Join(d.dir, g.id)); err == nil {
		g.memberMod = info.ModTime()
	}
	return nil
}

// take records a blob read from disk in both parts of the group.
func (d *disk) take(g *group, name, signer string, data []byte) {
	kind := blobKind(data)
	g.add(name, kind, signer, int64(len(data)), identityKey(identityOf(data)))
	if kind == kindChange {
		if c, ok := parseChange(data); ok && g.addChange(c) {
			_ = d.saveChain(g)
		}
	}
}

// reconcile indexes blobs on disk the index lacks; it reads the directory only when it changed.
func (d *disk) reconcile(ctx context.Context, g *group) error {
	info, err := os.Stat(path.Join(d.dir, g.id))
	if err != nil || info.ModTime().Equal(g.modTime) {
		return nil
	}
	g.modTime = info.ModTime()
	names, _, err := d.folder.List(ctx, g.id, "")
	if err != nil {
		return err
	}
	var signers map[string]string
	for _, n := range names {
		if g.has(n) {
			continue
		}
		if signers == nil {
			if signers, err = d.indexedSigners(g.id); err != nil {
				return err
			}
		}
		data, err := d.readBlob(ctx, g.id, n)
		if err != nil || blobKind(data) == "" {
			continue
		}
		signer, indexed := signers[n]
		if !indexed {
			signer = "-"
			if err := d.appendIndex(g.id, n, blobKind(data), signer, int64(len(data)), identityKey(identityOf(data))); err != nil {
				return err
			}
		}
		d.take(g, n, signer, data)
	}
	return nil
}

// indexedSigners is who the index says stored each blob.
func (d *disk) indexedSigners(id string) (map[string]string, error) {
	raw, err := os.ReadFile(path.Join(d.dir, id, indexFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		if fields := strings.Fields(sc.Text()); len(fields) >= 3 {
			out[fields[0]] = fields[2]
		}
	}
	return out, nil
}

// store writes a blob durably (the folder mailbox's rules), then records its place in the order, who stored
// it ("-" for a member with full access), its size and identity; a change also updates the chain record.
// The index line, with the signer, goes first: a blob never lands without it, however the request ends, so a
// reader's quota is never bypassed; a line whose blob never landed is skipped when the index is read.
func (d *disk) store(ctx context.Context, g *group, kind, signer, identity string, data []byte) (string, error) {
	ctx = context.WithoutCancel(ctx) // once started, the write finishes: a cancelled request leaves no half
	name := mailbox.Name(data)
	if err := d.failAt("index"); err != nil {
		return "", err
	}
	if err := d.appendIndex(g.id, name, kind, signer, int64(len(data)), identityKey(identity)); err != nil {
		return "", err
	}
	if err := d.failAt("blob"); err != nil {
		return "", err
	}
	if _, err := d.folder.Put(ctx, g.id, data); err != nil {
		return "", err
	}
	g.add(name, kind, signer, int64(len(data)), identityKey(identity))
	if kind == kindChange {
		if c, ok := parseChange(data); ok && g.addChange(c) {
			if err := d.saveChain(g); err != nil {
				return "", err
			}
		}
	}
	if info, err := os.Stat(path.Join(d.dir, g.id)); err == nil {
		g.modTime, g.memberMod = info.ModTime(), info.ModTime()
	}
	return name, nil
}

// saveChain records the group's valid changes and the head the server now follows.
func (d *disk) saveChain(g *group) error {
	res, ok := g.resolution()
	if !ok {
		return errors.New("the group's chain does not resolve")
	}
	g.head = res.Head().Head
	rec := chainRecord{Head: g.head}
	for _, c := range res.Valid() {
		rec.Changes = append(rec.Changes, c.Marshal())
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	return d.replace(path.Join(g.id, chainFile), data)
}

func (d *disk) appendIndex(id, name, kind, signer string, size int64, idKey string) error {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(path.Join(id, indexFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	line := strings.Join([]string{name, kind, signer, strconv.FormatInt(size, 10), idKey}, " ") + "\n"
	if _, err := f.WriteString(line); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return syncDir(root, id)
}

// create makes a group in one step: its first blob, index and chain record are written in a temporary
// directory that is synced and renamed into place, so a crash leaves either nothing or the whole group.
// committed reports whether the rename happened: from then on the group exists, whatever failed after.
func (d *disk) create(id string, c membership.Change, data []byte) (g *group, committed bool, err error) {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	tmp := ".tmp-group-" + hex.EncodeToString(suffix)
	if err := root.Mkdir(tmp, 0o700); err != nil {
		return nil, false, err
	}
	name := mailbox.Name(data)
	identity := identityKey("change " + c.Hash())
	chain, _ := json.Marshal(chainRecord{Head: c.Hash(), Changes: []json.RawMessage{c.Marshal()}})
	err = func() error {
		if err := d.failAt("blob"); err != nil {
			return err
		}
		if err := writeFileSynced(root, path.Join(tmp, name), data); err != nil {
			return err
		}
		if err := d.failAt("index"); err != nil {
			return err
		}
		line := strings.Join([]string{name, kindChange, "-", strconv.Itoa(len(data)), identity}, " ") + "\n"
		if err := writeFileSynced(root, path.Join(tmp, indexFile), []byte(line)); err != nil {
			return err
		}
		if err := writeFileSynced(root, path.Join(tmp, chainFile), chain); err != nil {
			return err
		}
		if err := syncDir(root, tmp); err != nil {
			return err
		}
		return root.Rename(tmp, id)
	}()
	if err != nil {
		_ = root.RemoveAll(tmp)
		return nil, false, err
	}
	g = d.newGroup(id)
	g.addChange(c)
	g.head = c.Hash()
	g.loaded = true
	g.add(name, kindChange, "-", int64(len(data)), identity)
	if info, err := root.Stat(id); err == nil {
		g.modTime = info.ModTime()
	}
	if err := d.failAt("parent-sync"); err != nil {
		return g, true, err
	}
	return g, true, syncDir(root, ".")
}

func writeFileSynced(root *os.Root, name string, data []byte) error {
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// replace writes a file under the storage dir in place of the old one: a temporary file, synced, renamed,
// its directory synced.
func (d *disk) replace(name string, data []byte) error {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	tmp := path.Join(path.Dir(name), ".tmp-"+hex.EncodeToString(suffix))
	if err := writeFileSynced(root, tmp, data); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, name); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return syncDir(root, path.Dir(name))
}

// saveInvites persists invites as the group's; the caller makes them live only once this succeeded.
func (d *disk) saveInvites(id string, invites []invite) error {
	if err := d.failAt("invites"); err != nil {
		return err
	}
	data, err := json.Marshal(invites)
	if err != nil {
		return err
	}
	return d.replace(path.Join(id, invitesFile), data)
}

const replayFile = ".replay"

// replayFloor is the replay ceiling the last run persisted, zero when none.
func (d *disk) replayFloor() (time.Time, error) {
	raw, err := os.ReadFile(path.Join(d.dir, replayFile))
	if errors.Is(err, fs.ErrNotExist) {
		return time.Time{}, nil
	}
	if err != nil {
		return time.Time{}, err
	}
	ms, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return time.Time{}, errors.New("the replay record is malformed")
	}
	return time.UnixMilli(ms), nil
}

func (d *disk) saveReplayCeiling(at time.Time) error {
	return d.replace(replayFile, []byte(strconv.FormatInt(at.UnixMilli(), 10)))
}

func (d *disk) remove(ctx context.Context, id string) error { return d.folder.DeleteGroup(ctx, id) }

func syncDir(root *os.Root, dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := root.Open(dir)
	if err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// liveInvites are the group's invites that have not expired.
func (g *group) liveInvites(now time.Time) []invite {
	return slices.DeleteFunc(slices.Clone(g.invites), func(i invite) bool { return !now.Before(i.Expires) })
}
