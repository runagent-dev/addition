package mailboxserve

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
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
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
	"github.com/runagent-dev/addition/internal/syncrypto"
)

// On disk a group is the folder mailbox's layout, <dir>/<group>/<blob>, plus two files a folder mailbox
// skips: the order blobs arrived in and the group's live invites.
const (
	indexFile   = ".index"
	invitesFile = ".invites"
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

// group is what the server keeps of one group: its blobs in arrival order, their kinds, its membership
// chain and its invites.
type group struct {
	id    string
	names []string
	kinds map[string]string
	// identities maps what a blob is (a change's hash, an op's header hash) to the one name it is stored under.
	identities map[string]string
	// bySigner counts what each read-only signer stored, for its quota.
	bySigner map[string]int
	bytes    int64
	changes  []membership.Change
	res      *membership.Resolution
	invites  []invite
	modTime  time.Time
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

// resolution is the group's chain resolved, cached until a change arrives.
func (g *group) resolution() (membership.Resolution, bool) {
	if g.res == nil {
		res, err := membership.Resolve(g.id, g.changes, "")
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

func (g *group) add(name, kind, signer string, data []byte) {
	g.names = append(g.names, name)
	g.kinds[name] = kind
	g.bytes += int64(len(data))
	if id := identityOf(data); id != "" {
		if _, seen := g.identities[id]; !seen {
			g.identities[id] = name
		}
	}
	if signer != "" && signer != "-" {
		g.bySigner[signer]++
	}
	if kind == kindChange {
		if c, ok := parseChange(data); ok {
			g.changes = append(g.changes, c)
			g.res = nil
		}
	}
}

// disk is the server's storage: a folder mailbox for the blobs, os.Root for the rest.
type disk struct {
	dir    string
	folder *mailbox.Folder
	// fail is for tests: it can fail a write at a named step ("blob", "index", "invites").
	fail func(step string) error
}

func (d *disk) failAt(step string) error {
	if d.fail == nil {
		return nil
	}
	return d.fail(step)
}

func openDisk(dir string) (*disk, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	folder, err := mailbox.OpenFolder(dir)
	if err != nil {
		return nil, err
	}
	return &disk{dir: folder.Root(), folder: folder}, nil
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

// load reads a group: its index, then any blob on disk the index lacks (a crash between storing a blob
// and indexing it, or a blob put there by hand), checked against its name.
func (d *disk) load(ctx context.Context, id string) (*group, error) {
	g := newGroup(id)
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if raw, err := root.ReadFile(path.Join(id, indexFile)); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(raw))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) < 2 || !mailbox.ValidName(fields[0]) || g.has(fields[0]) {
				continue
			}
			signer := ""
			if len(fields) > 2 {
				signer = fields[2]
			}
			data, err := d.folder.Get(ctx, id, fields[0])
			if err != nil {
				continue
			}
			if kind := blobKind(data); kind != "" {
				g.add(fields[0], kind, signer, data)
			}
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	if err := d.reconcile(ctx, g); err != nil {
		return nil, err
	}
	if raw, err := root.ReadFile(path.Join(id, invitesFile)); err == nil {
		_ = json.Unmarshal(raw, &g.invites)
	}
	return g, nil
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
	var missing []string
	for _, n := range names {
		if !g.has(n) {
			missing = append(missing, n)
		}
	}
	for _, n := range missing {
		data, err := d.folder.Get(ctx, g.id, n)
		if err != nil {
			continue
		}
		kind := blobKind(data)
		if kind == "" {
			continue
		}
		if err := d.appendIndex(g.id, n, kind, "-"); err != nil {
			return err
		}
		g.add(n, kind, "-", data)
	}
	return nil
}

// store writes a blob durably (the folder mailbox's rules), then records its place in the order and who
// stored it ("-" for a member with full access).
func (d *disk) store(ctx context.Context, g *group, kind, signer string, data []byte) (string, error) {
	if err := d.failAt("blob"); err != nil {
		return "", err
	}
	name, err := d.folder.Put(ctx, g.id, data)
	if err != nil {
		return "", err
	}
	if err := d.failAt("index"); err != nil {
		return "", err
	}
	if err := d.appendIndex(g.id, name, kind, signer); err != nil {
		return "", err
	}
	g.add(name, kind, signer, data)
	if info, err := os.Stat(path.Join(d.dir, g.id)); err == nil {
		g.modTime = info.ModTime()
	}
	return name, nil
}

func (d *disk) appendIndex(id, name, kind, signer string) error {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := root.OpenFile(path.Join(id, indexFile), os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(name + " " + kind + " " + signer + "\n"); err != nil {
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

// create makes a group in one step: its first blob and index are written in a temporary directory that is
// synced and renamed into place, so a crash leaves either nothing or the whole group.
func (d *disk) create(id string, data []byte) (*group, error) {
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	tmp := ".tmp-group-" + hex.EncodeToString(suffix)
	if err := root.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	name := mailbox.Name(data)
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
		if err := writeFileSynced(root, path.Join(tmp, indexFile), []byte(name+" "+kindChange+" -\n")); err != nil {
			return err
		}
		if err := syncDir(root, tmp); err != nil {
			return err
		}
		if err := root.Rename(tmp, id); err != nil {
			return err
		}
		return syncDir(root, ".")
	}()
	if err != nil {
		_ = root.RemoveAll(tmp)
		return nil, err
	}
	g := newGroup(id)
	g.add(name, kindChange, "-", data)
	if info, err := root.Stat(id); err == nil {
		g.modTime = info.ModTime()
	}
	return g, nil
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

// saveInvites replaces the group's invites file: a temporary file, synced, renamed, its directory synced.
func (d *disk) saveInvites(g *group) error {
	if err := d.failAt("invites"); err != nil {
		return err
	}
	data, err := json.Marshal(g.invites)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	tmp := path.Join(g.id, ".tmp-"+hex.EncodeToString(suffix))
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = root.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, path.Join(g.id, invitesFile)); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return syncDir(root, g.id)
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
	root, err := os.OpenRoot(d.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	suffix := make([]byte, 8)
	_, _ = rand.Read(suffix)
	tmp := ".tmp-replay-" + hex.EncodeToString(suffix)
	if err := writeFileSynced(root, tmp, []byte(strconv.FormatInt(at.UnixMilli(), 10))); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	if err := root.Rename(tmp, replayFile); err != nil {
		_ = root.Remove(tmp)
		return err
	}
	return syncDir(root, ".")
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

// liveInvites drops expired invites.
func (g *group) liveInvites(now time.Time) bool {
	before := len(g.invites)
	g.invites = slices.DeleteFunc(g.invites, func(i invite) bool { return !now.Before(i.Expires) })
	return len(g.invites) != before
}
