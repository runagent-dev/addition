// Package mailboxserve is `addition mailbox serve`: a small HTTP store for sync groups' blobs that can read
// none of them. A setup code printed on its terminal lets one device create a group; after that the group's
// own membership chain says who may do what, and every request is signed (docs/sync-plan.md §5.6, §5.10).
package mailboxserve

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/membership"
)

const (
	// SetupLifetime is how long a setup code works, once.
	SetupLifetime = time.Hour
	// ReplayMargin is how far past the newest accepted date a restarted server refuses requests.
	ReplayMargin = 5 * time.Second
	// ReplayWindow is how far a request's date may be from the server's clock.
	ReplayWindow = 5 * time.Minute
	// MaxInviteLifetime caps how long an invite token the primary registers lives.
	MaxInviteLifetime = time.Hour
	listPage          = 5000
	maxNonces         = 1 << 20
	authFailureCost   = 5
)

// Limits bound what one server takes; a zero field takes its default.
type Limits struct {
	// PerSecond and Burst are each client address's token bucket.
	PerSecond float64
	Burst     int
	// GroupBytes caps one group's blobs; Groups caps how many groups the server holds.
	GroupBytes int64
	Groups     int
	// Invites caps one group's live invites.
	Invites int
	// ReaderBlobs caps what one read-only signer (a removed or pending device, an invite) may store in a group.
	ReaderBlobs int
	// ChangeBytes caps a group's membership changes apart from GroupBytes, so ops filling a group never block a
	// removal, a takeover or a move.
	ChangeBytes int64
	// TakeoverReserve is the part of ChangeBytes only takeovers may use.
	TakeoverReserve int64
	// Clients caps how many client addresses the rate limiter remembers; the idlest are forgotten first.
	Clients int
	// PerIPConcurrent caps one client address's requests in flight; InFlightBytes the bodies all of them hold.
	PerIPConcurrent int
	InFlightBytes   int64
}

func (l Limits) withDefaults() Limits {
	if l.PerSecond == 0 {
		l.PerSecond = 20
	}
	if l.Burst == 0 {
		l.Burst = 600
	}
	if l.GroupBytes == 0 {
		l.GroupBytes = 256 << 20
	}
	if l.Groups == 0 {
		l.Groups = 64
	}
	if l.Invites == 0 {
		l.Invites = 32
	}
	if l.ChangeBytes == 0 {
		l.ChangeBytes = 16 << 20
	}
	if l.TakeoverReserve == 0 {
		l.TakeoverReserve = min(1<<20, l.ChangeBytes/4)
	}
	if l.Clients == 0 {
		l.Clients = 10000
	}
	if l.ReaderBlobs == 0 {
		l.ReaderBlobs = 16
	}
	if l.PerIPConcurrent == 0 {
		l.PerIPConcurrent = 8
	}
	if l.InFlightBytes == 0 {
		l.InFlightBytes = 32 << 20
	}
	return l
}

type Config struct {
	// Dir holds every group; it is created if missing.
	Dir string
	Now func() time.Time
	// Log gets one line per request: method, route, status and who signed, never a body or a header.
	Log    io.Writer
	Limits Limits
	// AllowHosts are the names, besides loopback and the listen address, clients may use to reach it.
	AllowHosts []string
	// ClientIPHeader names a header a reverse proxy in front sets to the client's address (its last value is
	// taken); empty, the default, uses the connection's address and trusts no header.
	ClientIPHeader string
}

type setupCode struct {
	hash    [32]byte
	expires time.Time
	used    bool
}

type bucket struct {
	tokens float64
	last   time.Time
}

// Server is the handler. One lock serialises requests: a personal mailbox sees a handful of devices.
type Server struct {
	cfg    Config
	limits Limits
	disk   *disk
	hosts  map[string]bool

	mu      sync.Mutex
	groups  map[string]*group
	setup   *setupCode
	nonces  map[string]time.Time
	buckets map[string]*bucket
	// floor is the newest date a run before this one may have accepted: nothing at or before it is taken.
	floor time.Time
	// ceiling is what this run has persisted: always past every date it accepted.
	ceiling time.Time

	flightMu sync.Mutex
	inFlight int64
	perIP    map[string]int
	// listed counts the names list requests went through, for tests.
	listed int

	logMu       sync.Mutex
	lastRefusal time.Time
	suppressed  int
}

func New(cfg Config) (*Server, error) {
	if cfg.Dir == "" {
		return nil, errors.New("mailbox serve needs a directory to keep its blobs in")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	d, err := openDisk(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("mailbox serve cannot use its directory: %w", err)
	}
	s := &Server{cfg: cfg, limits: cfg.Limits.withDefaults(), disk: d, groups: map[string]*group{},
		nonces: map[string]time.Time{}, buckets: map[string]*bucket{}, perIP: map[string]int{},
		hosts: map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}}
	if s.floor, err = d.replayFloor(); err != nil {
		return nil, fmt.Errorf("mailbox serve cannot read its replay record: %w", err)
	}
	s.ceiling = s.floor
	for _, h := range cfg.AllowHosts {
		s.hosts[strings.ToLower(strings.TrimSuffix(h, "."))] = true
	}
	return s, nil
}

// Close releases the storage directory.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.disk.close()
}

func (s *Server) allowHost(h string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hosts[strings.ToLower(h)] = true
}

var setupText = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewSetupCode makes a fresh one-time code that lets one device create one group, replacing any other.
func (s *Server) NewSetupCode() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	text := setupText.EncodeToString(raw)
	var b strings.Builder
	for i := 0; i < len(text); i += 4 {
		if i > 0 {
			b.WriteByte('-')
		}
		b.WriteString(text[i:min(i+4, len(text))])
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setup = &setupCode{hash: sha256.Sum256(raw), expires: s.cfg.Now().Add(SetupLifetime)}
	return b.String(), nil
}

func (s *Server) setupMatches(typed string) bool {
	if s.setup == nil || s.setup.used || !s.cfg.Now().Before(s.setup.expires) {
		return false
	}
	clean := strings.ToUpper(strings.NewReplacer("-", "", " ", "").Replace(typed))
	raw, err := setupText.DecodeString(clean)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(raw)
	return subtle.ConstantTimeCompare(sum[:], s.setup.hash[:]) == 1
}

type apiError struct {
	status int
	code   string
}

func (e apiError) Error() string { return e.code }

var (
	errUnauthorized = apiError{http.StatusUnauthorized, "unauthenticated"}
	errForbidden    = apiError{http.StatusForbidden, "denied"}
	errNotFound     = apiError{http.StatusNotFound, "not-found"}
	errBadRequest   = apiError{http.StatusBadRequest, "bad-request"}
	errTooLarge     = apiError{http.StatusRequestEntityTooLarge, "too-large"}
	errFull         = apiError{http.StatusInsufficientStorage, "full"}
	errBusy         = apiError{http.StatusTooManyRequests, "busy"}
	errMethod       = apiError{http.StatusMethodNotAllowed, "method-not-allowed"}
	errStorage      = apiError{http.StatusInternalServerError, "storage"}
)

var routePattern = regexp.MustCompile(`^/v1/groups/([0-9a-f]{64})(/blobs(/([0-9a-f]{64}))?|/invites)?$`)

// call is one request as the server judged it.
type call struct {
	method, path, query string
	group, name, route  string
	body                []byte
	// bodyHash is what the signatures cover: the declared hash until the body is read, then checked against it.
	bodyHash string
	date     int64
	nonce    string
	signer   string
	// release gives back the request's place in flight.
	release func()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c := call{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, signer: "-"}
	status, out, err := s.handle(r, &c)
	if c.release != nil {
		defer c.release() // the place is held until the answer is written, however slowly the client reads
	}
	if err != nil {
		var ae apiError
		if !errors.As(err, &ae) {
			ae = errStorage
		}
		status = ae.status
		out, _ = json.Marshal(map[string]any{"error": map[string]string{"code": ae.code, "message": http.StatusText(ae.status)}})
	}
	s.logf(c, status)
	if out != nil {
		w.Header().Set("Content-Type", "application/json")
		if c.route == "blob" && r.Method == http.MethodGet && err == nil {
			w.Header().Set("Content-Type", "application/octet-stream")
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "1") // the bucket refills by the second
	}
	if c.body == nil && r.ContentLength != 0 {
		w.Header().Set("Connection", "close") // refused before its body was read: never drain it
	}
	w.WriteHeader(status)
	_, _ = w.Write(out)
}

// loggedMethods are the methods a log line names; any other is OTHER, so no client string reaches the log.
var loggedMethods = map[string]bool{http.MethodGet: true, http.MethodPut: true, http.MethodPost: true, http.MethodDelete: true, http.MethodHead: true}

// refusalQuiet is how long after one logged refusal others are only counted, then reported with the next.
const refusalQuiet = time.Second

func (s *Server) logf(c call, status int) {
	method := c.method
	if !loggedMethods[method] {
		method = "OTHER"
	}
	route := "/v1/groups/" + short(c.group)
	switch c.route {
	case "list":
		route += "/blobs"
	case "blob":
		route += "/blobs/" + short(c.name)
	case "invites":
		route += "/invites"
	case "":
		route = "-"
	}
	now := s.cfg.Now()
	s.logMu.Lock()
	defer s.logMu.Unlock()
	suffix := ""
	if status >= 400 {
		if now.Sub(s.lastRefusal) < refusalQuiet {
			s.suppressed++
			return
		}
		s.lastRefusal = now
		if s.suppressed > 0 {
			suffix = fmt.Sprintf(" (+%d refusals not logged)", s.suppressed)
			s.suppressed = 0
		}
	}
	_, _ = fmt.Fprintf(s.cfg.Log, "%s %s %s %d %s%s\n", now.UTC().Format(time.RFC3339), method, route, status, c.signer, suffix)
}

func short(id string) string { return id[:min(8, len(id))] }

func (s *Server) handle(r *http.Request, c *call) (int, []byte, error) {
	if !s.hostAllowed(r.Host) {
		return http.StatusMisdirectedRequest, nil, nil
	}
	m := routePattern.FindStringSubmatch(r.URL.Path)
	if m == nil {
		return 0, nil, errNotFound
	}
	c.group, c.name = m[1], m[4]
	switch {
	case m[2] == "":
		c.route = "group"
	case m[2] == "/invites":
		c.route = "invites"
	case c.name != "":
		c.route = "blob"
	default:
		c.route = "list"
	}
	addr := s.clientAddr(r)
	s.mu.Lock()
	allowed := s.take(addr, 1)
	var err error
	if allowed {
		err = s.preauth(r, c) // before any body is read or a place held for one
		if errors.Is(err, errUnauthorized) {
			s.take(addr, authFailureCost)
		}
	}
	s.mu.Unlock()
	if !allowed {
		return 0, nil, errBusy
	}
	if err != nil {
		return 0, nil, err
	}
	limit := int64(4 << 10)
	if r.Method == http.MethodPut {
		limit = mailbox.MaxBlob
	}
	if r.ContentLength > limit {
		return 0, nil, errTooLarge
	}
	reserve := limit
	if r.ContentLength >= 0 {
		reserve = r.ContentLength
	}
	reserve = max(reserve, answerReserve(c, r.Method)) // the answer is held too until it is written
	release, ok := s.admit(addr, reserve)
	if !ok {
		return 0, nil, errBusy
	}
	c.release = release
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return 0, nil, errBadRequest
	}
	if int64(len(body)) > limit {
		return 0, nil, errTooLarge
	}
	if c.bodyHash != "" && mailbox.BodyHash(body) != c.bodyHash {
		return 0, nil, errUnauthorized // not the body that was signed
	}
	c.body, c.bodyHash = body, mailbox.BodyHash(body)
	s.mu.Lock()
	defer s.mu.Unlock()
	status, out, err := s.serve(r, c)
	if errors.Is(err, errUnauthorized) {
		s.take(addr, authFailureCost)
	}
	return status, out, err
}

// preauth judges a request on its headers alone, with the declared body hash its signatures cover: the
// group's membership is in memory or two small files away, so a stranger costs no blob read and no body.
func (s *Server) preauth(r *http.Request, c *call) error {
	device, recovery, inviteHex, setup := r.Header.Get(mailbox.HeaderDevice), r.Header.Get(mailbox.HeaderRecovery),
		r.Header.Get(mailbox.HeaderInvite), r.Header.Get(mailbox.HeaderSetup)
	if device == "" && recovery == "" && inviteHex == "" && setup == "" {
		return errUnauthorized
	}
	c.bodyHash = r.Header.Get(mailbox.HeaderBodyHash)
	if c.bodyHash != "" && !hashPattern.MatchString(c.bodyHash) {
		return errUnauthorized
	}
	if err := s.freshness(r, c); err != nil {
		return err
	}
	g, err := s.membershipOf(r.Context(), c.group)
	if err != nil {
		return err
	}
	if g == nil {
		if c.route == "blob" && c.method == http.MethodPut {
			if !s.setupMatches(setup) {
				return errUnauthorized
			}
			return nil
		}
		return errNotFound
	}
	if err := s.disk.refreshMembership(r.Context(), g); err != nil {
		return err
	}
	res, ok := g.resolution()
	if !ok {
		return errStorage
	}
	if a := s.authorize(g, res, c, device, recovery, inviteHex); !a.any() {
		return errUnauthorized
	}
	c.signer = "-"
	return nil
}

// answerReserve is the most memory a route's answer holds.
func answerReserve(c *call, method string) int64 {
	switch {
	case c.route == "blob" && method == http.MethodGet:
		return mailbox.MaxBlob
	case c.route == "list":
		return listPage * 80
	}
	return 4 << 10
}

// admit holds a place for one request's body: one of its address's concurrent slots and reserve bytes of
// what all bodies in flight may hold. It reports false when either is spent.
func (s *Server) admit(addr string, reserve int64) (func(), bool) {
	s.flightMu.Lock()
	defer s.flightMu.Unlock()
	if s.perIP[addr] >= s.limits.PerIPConcurrent || s.inFlight+reserve > s.limits.InFlightBytes {
		return nil, false
	}
	s.perIP[addr]++
	s.inFlight += reserve
	return func() {
		s.flightMu.Lock()
		defer s.flightMu.Unlock()
		s.inFlight -= reserve
		if s.perIP[addr]--; s.perIP[addr] <= 0 {
			delete(s.perIP, addr)
		}
	}, true
}

func (s *Server) hostAllowed(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(host, "[]"), "."))
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.hosts[host]
}

// clientAddr is who a request counts against: the connection's address, or, only when configured, the last
// address the reverse proxy in front put in its header.
func (s *Server) clientAddr(r *http.Request) string {
	if s.cfg.ClientIPHeader != "" {
		if values := r.Header.Values(s.cfg.ClientIPHeader); len(values) > 0 {
			parts := strings.Split(values[len(values)-1], ",")
			if ip := net.ParseIP(strings.TrimSpace(parts[len(parts)-1])); ip != nil {
				return addressGroup(ip.String())
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return addressGroup(host)
}

// addressGroup is what one client counts as: its IPv4 address, or its IPv6 /64, which one host can fill alone.
func addressGroup(host string) string {
	ip := net.ParseIP(host)
	if ip == nil || ip.To4() != nil {
		return host
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// take spends n tokens of addr's bucket; it reports false when the bucket is empty. The buckets are capped
// at Limits.Clients: past it, full ones are forgotten, then the idlest.
func (s *Server) take(addr string, n float64) bool {
	now := s.cfg.Now()
	b, ok := s.buckets[addr]
	if !ok && len(s.buckets) >= s.limits.Clients {
		s.forgetBuckets(now)
	}
	if !ok {
		b = &bucket{tokens: float64(s.limits.Burst), last: now}
		s.buckets[addr] = b
	}
	if elapsed := now.Sub(b.last).Seconds(); elapsed > 0 {
		b.tokens = min(float64(s.limits.Burst), b.tokens+elapsed*s.limits.PerSecond)
	}
	b.last = now
	if b.tokens < n {
		b.tokens = max(0, b.tokens-n)
		return false
	}
	b.tokens -= n
	return true
}

func (s *Server) forgetBuckets(now time.Time) {
	for addr, b := range s.buckets {
		if b.tokens+now.Sub(b.last).Seconds()*s.limits.PerSecond >= float64(s.limits.Burst) {
			delete(s.buckets, addr) // full again: forgetting it changes nothing
		}
	}
	for len(s.buckets) >= s.limits.Clients {
		idlest, at := "", now
		for addr, b := range s.buckets {
			if b.last.Before(at) || idlest == "" {
				idlest, at = addr, b.last
			}
		}
		delete(s.buckets, idlest)
	}
}

var noncePattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// freshness checks the request's date and nonce: inside the window, past the floor a previous run left (so a
// restart that forgot the nonces it saw cannot take one again), and a nonce not seen.
func (s *Server) freshness(r *http.Request, c *call) error {
	date, err := strconv.ParseInt(r.Header.Get(mailbox.HeaderDate), 10, 64)
	if err != nil {
		return errUnauthorized
	}
	c.date, c.nonce = date, r.Header.Get(mailbox.HeaderNonce)
	at := time.UnixMilli(date)
	now := s.cfg.Now()
	if !at.After(s.floor) || at.Before(now.Add(-ReplayWindow)) || at.After(now.Add(ReplayWindow)) || !noncePattern.MatchString(c.nonce) {
		return errUnauthorized
	}
	if _, seen := s.nonces[c.nonce]; seen {
		return errUnauthorized
	}
	return nil
}

// remember keeps the nonce for the window and, before the request is served, persists a ceiling past its
// date, so a restart that forgot the nonces refuses every date this run may have taken.
func (s *Server) remember(c *call) error {
	at := time.UnixMilli(c.date)
	if !at.Before(s.ceiling) {
		ceiling := at.Add(ReplayMargin)
		if err := s.disk.saveReplayCeiling(ceiling); err != nil {
			return err
		}
		s.ceiling = ceiling
	}
	now := s.cfg.Now()
	if len(s.nonces) >= maxNonces/2 {
		for n, at := range s.nonces {
			if now.Sub(at) > 2*ReplayWindow {
				delete(s.nonces, n)
			}
		}
	}
	if len(s.nonces) >= maxNonces {
		return errBusy
	}
	s.nonces[c.nonce] = now
	return nil
}

func (s *Server) signed(c *call, signer string) mailbox.Request {
	return mailbox.Request{V: 1, Method: c.method, Path: c.path, Query: c.query, Date: c.date, Nonce: c.nonce,
		Body: c.bodyHash, Signer: signer}
}

// access is what a request's credentials allow in one group.
type access struct {
	full   bool
	reader bool
	device string
	// pending is set when the signing device is a pending member, who may post its own acceptance.
	pending  *membership.Member
	invite   *invite
	primary  bool
	recovery bool
}

func (a access) any() bool { return a.full || a.reader }

// membershipOf is a group's membership, cached: nil for a group the server does not hold.
func (s *Server) membershipOf(ctx context.Context, id string) (*group, error) {
	if g, ok := s.groups[id]; ok {
		return g, nil
	}
	if !s.disk.exists(id) {
		return nil, nil
	}
	g, err := s.disk.loadMembership(ctx, id)
	if err != nil {
		return nil, err
	}
	s.groups[id] = g
	return g, nil
}

func (s *Server) serve(r *http.Request, c *call) (int, []byte, error) {
	device, recovery, inviteHex, setup := r.Header.Get(mailbox.HeaderDevice), r.Header.Get(mailbox.HeaderRecovery),
		r.Header.Get(mailbox.HeaderInvite), r.Header.Get(mailbox.HeaderSetup)
	if device == "" && recovery == "" && inviteHex == "" && setup == "" {
		return 0, nil, errUnauthorized
	}
	if err := s.freshness(r, c); err != nil {
		return 0, nil, err
	}
	ctx := r.Context()
	g, err := s.membershipOf(ctx, c.group)
	if err != nil {
		return 0, nil, err
	}
	if g == nil {
		if c.route == "blob" && c.method == http.MethodPut {
			return s.create(ctx, c, setup) // only a setup code creates a group
		}
		return 0, nil, errNotFound
	}
	res, ok := g.resolution()
	if !ok {
		return 0, nil, errStorage
	}
	a := s.authorize(g, res, c, device, recovery, inviteHex)
	if !a.any() {
		return 0, nil, errUnauthorized
	}
	if err := s.remember(c); err != nil {
		return 0, nil, err
	}
	if c.route != "invites" {
		if err := s.disk.loadData(ctx, g); err != nil {
			return 0, nil, err
		}
	}
	switch c.route {
	case "list":
		if c.method != http.MethodGet {
			return 0, nil, errMethod
		}
		return s.list(g, a, c)
	case "blob":
		switch c.method {
		case http.MethodGet:
			return s.get(ctx, g, a, c)
		case http.MethodPut:
			return s.put(ctx, g, res, a, c)
		}
		return 0, nil, errMethod
	case "invites":
		if c.method != http.MethodPost {
			return 0, nil, errMethod
		}
		return s.registerInvite(g, a, c)
	default:
		if c.method != http.MethodDelete {
			return 0, nil, errMethod
		}
		if !a.primary && !a.recovery {
			return 0, nil, errForbidden
		}
		if err := s.disk.remove(ctx, g.id); err != nil {
			return 0, nil, err
		}
		delete(s.groups, g.id)
		return http.StatusNoContent, nil, nil
	}
}

// authorize checks each credential the request carries against the group's winning line.
func (s *Server) authorize(g *group, res membership.Resolution, c *call, device, recovery, inviteHex string) access {
	head := res.Head()
	var a access
	var signers []string
	if device != "" {
		id, sigText, _ := strings.Cut(device, " ")
		sig, err := base64.StdEncoding.DecodeString(sigText)
		if key, known := lineKey(res, id); err == nil && known && mailbox.VerifyRequest(key, s.signed(c, id), sig) {
			a.device = id
			signers = append(signers, "device "+short(id))
			m, member := head.Member(id)
			switch {
			case member && m.Status == membership.Confirmed:
				a.full = true
				a.primary = head.Primary == id
			case member:
				a.reader, a.pending = true, &m
			default:
				a.reader = true // listed once, removed since: it may read the chain to learn so
			}
		}
	}
	if recovery != "" {
		sig, err := base64.StdEncoding.DecodeString(recovery)
		if err == nil && mailbox.VerifyRequest(ed25519.PublicKey(head.Recovery.Signing), s.signed(c, mailbox.SignerRecovery), sig) {
			a.full, a.recovery = true, true
			signers = append(signers, "recovery")
		}
	}
	if inviteHex != "" {
		token, err := hex.DecodeString(inviteHex)
		if err == nil {
			hash := mailbox.TokenHash(token)
			now := s.cfg.Now()
			for i := range g.invites {
				inv := &g.invites[i]
				if subtle.ConstantTimeCompare([]byte(inv.Hash), []byte(hash)) == 1 && now.Before(inv.Expires) {
					a.reader, a.invite = true, inv
					signers = append(signers, "invite")
				}
			}
		}
	}
	if len(signers) > 0 {
		c.signer = strings.Join(signers, ",")
	}
	return a
}

// quotaKey names a read-only signer for its quota; "-" is a member with full access, which has none.
func (a access) quotaKey() string {
	switch {
	case a.full:
		return "-"
	case a.device != "":
		return "device:" + a.device
	case a.invite != nil:
		return "invite:" + a.invite.Hash
	}
	return "-"
}

func (s *Server) create(ctx context.Context, c *call, setup string) (int, []byte, error) {
	if !s.setupMatches(setup) {
		return 0, nil, errUnauthorized
	}
	if err := s.remember(c); err != nil {
		return 0, nil, err
	}
	c.signer = "setup"
	if mailbox.Name(c.body) != c.name {
		return 0, nil, errBadRequest
	}
	info, err := inspect(c.group, nil, c.body)
	if err != nil || info.kind != kindChange || info.change.Hash() != c.group {
		return 0, nil, errBadRequest
	}
	if _, err := membership.Resolve(c.group, []membership.Change{info.change}, ""); err != nil {
		return 0, nil, errBadRequest
	}
	ids, err := s.disk.groupIDs()
	if err != nil {
		return 0, nil, err
	}
	if len(ids) >= s.limits.Groups {
		return 0, nil, errFull
	}
	g, committed, err := s.disk.create(c.group, info.change, c.body)
	if committed { // renamed into place, the group exists whatever failed after: the code is spent with it
		s.setup.used = true
		s.groups[g.id] = g
	}
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, nil, nil
}

// list shows a member everything and a read-only signer the membership changes alone, each with a cursor
// that counts only what it shows.
func (s *Server) list(g *group, a access, c *call) (int, []byte, error) {
	view := g.names
	if !a.full {
		view = g.changeNames
	}
	after := 0
	if c.query != "" {
		q, err := parseQuery(c.query)
		if err != nil {
			return 0, nil, errBadRequest
		}
		if after, err = strconv.Atoi(q); err != nil || after < 0 || after > len(view) {
			return 0, nil, errBadRequest
		}
	}
	end := min(len(view), after+listPage)
	s.listed += end - after
	names := append([]string{}, view[after:end]...)
	out, _ := json.Marshal(map[string]any{"names": names, "next": strconv.Itoa(end), "more": end < len(view)})
	return http.StatusOK, out, nil
}

func parseQuery(q string) (string, error) {
	k, v, found := strings.Cut(q, "=")
	if !found || k != "after" || strings.Contains(v, "&") {
		return "", errBadRequest
	}
	return v, nil
}

func (s *Server) get(ctx context.Context, g *group, a access, c *call) (int, []byte, error) {
	kind, ok := g.kinds[c.name]
	if !ok {
		return 0, nil, errNotFound
	}
	if !a.full && kind != kindChange {
		return 0, nil, errNotFound // hidden looks absent: a reader learns nothing of what it may not read
	}
	data, err := s.disk.folder.Get(ctx, g.id, c.name)
	if err != nil {
		return 0, nil, errNotFound
	}
	return http.StatusOK, data, nil
}

func (s *Server) put(ctx context.Context, g *group, res membership.Resolution, a access, c *call) (int, []byte, error) {
	if mailbox.Name(c.body) != c.name {
		return 0, nil, errBadRequest
	}
	if g.has(c.name) {
		return http.StatusOK, nil, nil // the same bytes again: a retry after a lost answer
	}
	signer := a.quotaKey() // the cheap refusals first
	if signer != "-" && g.bySigner[signer] >= s.limits.ReaderBlobs {
		return 0, nil, errFull
	}
	if blobKind(c.body) == kindChange {
		// Takeovers alone may use the last TakeoverReserve bytes, so no flood of changes can block a recovery.
		if g.changeBytes+int64(len(c.body)) > s.limits.ChangeBytes-s.limits.TakeoverReserve && !isTakeover(c.body) ||
			g.changeBytes+int64(len(c.body)) > s.limits.ChangeBytes {
			return 0, nil, errFull
		}
	} else if g.bytes-g.changeBytes+int64(len(c.body)) > s.limits.GroupBytes {
		return 0, nil, errFull
	}
	info, err := inspect(g.id, &res, c.body)
	if err != nil {
		return 0, nil, errBadRequest
	}
	if _, stored := g.identities[identityKey(info.identity)]; stored {
		return http.StatusOK, nil, nil // the same change or op in other wrapping: one copy is kept
	}
	spendsInvite := false
	switch info.kind {
	case kindChange:
		if res.Accepts(info.change) != nil { // judged on its parent's state alone, as the chain judges it
			return 0, nil, errBadRequest
		}
		// A read-only signer (a removed former primary among them) adds nothing the line does not take next: a
		// change on the head, or a takeover, which the recovery key alone signs.
		if !a.full && info.change.Kind != membership.Takeover && info.change.Parent != res.Head().Head {
			return 0, nil, errForbidden
		}
	case kindOp:
		if !a.full {
			return 0, nil, errForbidden
		}
		if st, onLine := res.At(info.op.MHash); onLine && st.Moved != nil {
			return 0, nil, errForbidden // the group moved: it takes no more writes
		}
	case kindJoin:
		if !a.full {
			if a.invite == nil || a.invite.Join != "" && a.invite.Join != c.name {
				return 0, nil, errForbidden
			}
			spendsInvite = true
		}
	case kindAccept:
		switch {
		case a.full:
		case a.invite != nil:
			if a.invite.Accept != "" && a.invite.Accept != c.name {
				return 0, nil, errForbidden
			}
			spendsInvite = true
		case a.pending == nil || info.accept.Device != a.pending.ID:
			return 0, nil, errForbidden
		}
	}
	if spendsInvite { // spent durably first: a crash after it leaves a retry of these same bytes possible, nothing else
		spent := slices.Clone(g.invites)
		i := slices.IndexFunc(spent, func(inv invite) bool { return inv.Hash == a.invite.Hash })
		if info.kind == kindJoin {
			spent[i].Join = c.name
		} else {
			spent[i].Accept = c.name
		}
		if err := s.disk.saveInvites(g.id, spent); err != nil {
			return 0, nil, err
		}
		g.invites = spent
	}
	if _, err := s.disk.store(ctx, g, info.kind, signer, info.identity, c.body); err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, nil, nil
}

type inviteRequest struct {
	TokenHash string    `json:"token_hash"`
	ExpiresAt time.Time `json:"expires_at"`
}

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Server) registerInvite(g *group, a access, c *call) (int, []byte, error) {
	if !a.primary {
		return 0, nil, errForbidden
	}
	var req inviteRequest
	if err := json.Unmarshal(c.body, &req); err != nil || !hashPattern.MatchString(req.TokenHash) {
		return 0, nil, errBadRequest
	}
	now := s.cfg.Now()
	if !req.ExpiresAt.After(now) || req.ExpiresAt.After(now.Add(MaxInviteLifetime)) {
		return 0, nil, errBadRequest
	}
	live := g.liveInvites(now)
	if slices.ContainsFunc(live, func(i invite) bool { return i.Hash == req.TokenHash }) {
		return http.StatusOK, nil, nil
	}
	if len(live) >= s.limits.Invites {
		return 0, nil, errFull
	}
	live = append(live, invite{Hash: req.TokenHash, Expires: req.ExpiresAt.UTC()})
	if err := s.disk.saveInvites(g.id, live); err != nil { // live only once it is on disk
		return 0, nil, err
	}
	g.invites = live
	return http.StatusCreated, nil, nil
}

// isTakeover reports whether a change blob holds a takeover; the full check comes after.
func isTakeover(data []byte) bool {
	c, ok := parseChange(data)
	return ok && c.Kind == membership.Takeover
}
