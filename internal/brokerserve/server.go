// Package brokerserve is the broker's device listener: three routes for paired clients and nothing else. It
// judges a request on its headers before reading its body, bounds what any client may hold or ask, and logs no
// operation, account or body (docs/sync-plan.md §6.1). The browser UI is never served here.
package brokerserve

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/netserve"
	"github.com/runagent-dev/addition/internal/service"
)

const (
	// operationTimeout bounds one operation, its retries included; writeTimeout how long its answer may take to leave.
	operationTimeout = brokerchan.OperationTimeout
	writeTimeout     = brokerchan.TransferTimeout
	// ListenWriteTimeout is the listener's own bound on a whole request.
	ListenWriteTimeout = operationTimeout + 2*writeTimeout
	authFailureCost    = 5
	maxRateKeys        = 10000
	refusalQuiet       = time.Second
	// stopGrace is how long Close waits for operations: a started token refresh must finish and commit.
	stopGrace = 45 * time.Second
)

// Limits bound what the listener takes; a zero field takes its default.
type Limits struct {
	// PerSecond and Burst are each address's token bucket, ClientPerSecond and ClientBurst each client's.
	PerSecond       float64
	Burst           int
	ClientPerSecond float64
	ClientBurst     int
	// Pairing and PairingPerAddress cap unproven pairing requests, which take none of the operations' places.
	Pairing           int
	PairingPerAddress int
	// Checking and CheckingPerAddress cap the requests whose headers are being checked against the vault.
	Checking           int
	CheckingPerAddress int
	// InFlight and PerClient cap operations in progress; InFlightBytes the bodies they hold; SealedRequest one body.
	InFlight      int
	PerClient     int
	InFlightBytes int64
	SealedRequest int64
}

func orDefault[T comparable](value, fallback T) T {
	var zero T
	if value == zero {
		return fallback
	}
	return value
}

func (l Limits) withDefaults() Limits {
	return Limits{
		PerSecond: orDefault(l.PerSecond, 20), Burst: orDefault(l.Burst, 120),
		ClientPerSecond: orDefault(l.ClientPerSecond, 10), ClientBurst: orDefault(l.ClientBurst, 60),
		InFlight: orDefault(l.InFlight, 8), PerClient: orDefault(l.PerClient, 4),
		Pairing: orDefault(l.Pairing, 4), PairingPerAddress: orDefault(l.PairingPerAddress, 2),
		Checking: orDefault(l.Checking, 16), CheckingPerAddress: orDefault(l.CheckingPerAddress, 8),
		InFlightBytes: orDefault(l.InFlightBytes, 64<<20), SealedRequest: orDefault(l.SealedRequest, brokerchan.MaxSealedRequest),
	}
}

type Config struct {
	Broker *service.Broker
	Now    func() time.Time
	// Log gets one line per request: route, status and a shortened client id, never a body, header or operation.
	Log io.Writer
	// AllowHosts are the names, besides loopback, clients may use in Host.
	AllowHosts []string
	// ClientIPHeader names a header a reverse proxy in front sets to the client's address; empty trusts none.
	ClientIPHeader string
	Limits         Limits
}

// Server is the device listener's handler.
type Server struct {
	cfg     Config
	limits  Limits
	hosts   map[string]bool
	address *netserve.Rate
	clients *netserve.Rate

	mu         sync.Mutex
	operations places
	pairing    places
	checking   places
	bytes      int64
	stopped    bool
	running    sync.WaitGroup
	// stopping ends when the server stops, and ends the operations in flight with it.
	stopping context.Context
	stop     context.CancelFunc

	logMu       sync.Mutex
	lastRefusal time.Time
	suppressed  int
}

func New(cfg Config) *Server {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Log == nil {
		cfg.Log = io.Discard
	}
	limits := cfg.Limits.withDefaults()
	s := &Server{
		cfg: cfg, limits: limits,
		operations: newPlaces(limits.InFlight, limits.PerClient), pairing: newPlaces(limits.Pairing, limits.PairingPerAddress),
		checking: newPlaces(limits.Checking, limits.CheckingPerAddress),
		address:  netserve.NewRate(limits.PerSecond, limits.Burst, maxRateKeys),
		clients:  netserve.NewRate(limits.ClientPerSecond, limits.ClientBurst, maxRateKeys),
		hosts:    map[string]bool{"localhost": true, "127.0.0.1": true}, // never [::1], the web UI's name
	}
	for _, h := range cfg.AllowHosts {
		s.hosts[netserve.HostName(h)] = true
	}
	s.stopping, s.stop = context.WithCancel(context.Background())
	return s
}

// Stop ends the operations in flight and starts no more.
func (s *Server) Stop() {
	s.mu.Lock()
	s.stopped = true
	s.mu.Unlock()
	s.stop()
}

// Close stops and waits for the operations in flight to settle.
func (s *Server) Close() {
	s.Stop()
	settled := make(chan struct{})
	go func() {
		s.running.Wait()
		close(settled)
	}()
	grace := time.NewTimer(stopGrace)
	defer grace.Stop()
	select {
	case <-settled:
	case <-grace.C:
	}
}

// begin counts an operation in, unless the server is stopping.
func (s *Server) begin() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.stopped {
		s.running.Add(1)
	}
	return !s.stopped
}

type refusal struct {
	status int
	code   string
}

var (
	denied       = &refusal{http.StatusUnauthorized, "unauthorized"}
	inviteUsed   = &refusal{http.StatusConflict, "invite-used"}
	tooLarge     = &refusal{http.StatusRequestEntityTooLarge, "too-large"}
	busy         = &refusal{http.StatusTooManyRequests, "busy"}
	notFound     = &refusal{http.StatusNotFound, "not-found"}
	wrongMethod  = &refusal{http.StatusMethodNotAllowed, "method-not-allowed"}
	wrongHost    = &refusal{http.StatusMisdirectedRequest, "host-not-allowed"}
	brokerFailed = &refusal{http.StatusInternalServerError, "broker"}
)

// exchange is one request as the listener judged it.
type exchange struct {
	route  string
	client string
	// answer and signature are a success's; read is set once the whole body was taken in.
	answer    []byte
	signature []byte
	kind      string
	read      bool
	release   func()
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	x := &exchange{route: "-", client: "-"}
	refused := s.handle(r, x)
	if x.release != nil {
		defer x.release() // the place is held until the answer is written
	}
	status := http.StatusOK
	if refused != nil {
		status = refused.status
		x.kind, x.signature = "application/json", nil
		x.answer, _ = json.Marshal(map[string]any{"error": map[string]string{"code": refused.code}})
	}
	s.logf(r.Method, x, status)
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(writeTimeout))
	h := w.Header()
	h.Set("Content-Type", x.kind)
	h.Set("Content-Length", strconv.Itoa(len(x.answer)))
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	if x.signature != nil {
		h.Set(brokerchan.HeaderSignature, base64.StdEncoding.EncodeToString(x.signature))
	}
	if !x.read && r.ContentLength != 0 {
		// Refused before its body was read: close, and let net/http drain none of it.
		h.Set("Connection", "close")
		_ = http.NewResponseController(w).SetReadDeadline(time.Now())
	}
	w.WriteHeader(status)
	_, _ = w.Write(x.answer)
}

func (s *Server) handle(r *http.Request, x *exchange) *refusal {
	if !s.hosts[netserve.HostName(r.Host)] {
		return wrongHost
	}
	method := http.MethodPost
	switch r.URL.Path {
	case brokerchan.IdentityPath:
		x.route, method = "identity", http.MethodGet
	case brokerchan.PairPath:
		x.route = "pair"
	case brokerchan.RPCPath:
		x.route = "rpc"
	default:
		return notFound
	}
	if r.Method != method {
		return wrongMethod
	}
	addr := netserve.ClientAddr(r, s.cfg.ClientIPHeader)
	if !s.address.Take(addr, 1, s.cfg.Now()) {
		return busy
	}
	var refused *refusal
	switch x.route {
	case "identity":
		x.kind = "application/json"
		x.answer, _ = json.Marshal(s.cfg.Broker.Identity())
	case "pair":
		refused = s.pair(r, x, addr)
	default:
		refused = s.rpc(r, x, addr)
	}
	if refused == denied {
		s.address.Charge(addr, authFailureCost, s.cfg.Now())
	}
	return refused
}

// places caps requests in progress, in all and from one holder.
type places struct {
	total, each, taken int
	held               map[string]int
}

func newPlaces(total, each int) places {
	return places{total: total, each: each, held: map[string]int{}}
}

// admit holds one of holder's places in p and reserve bytes of what all bodies may hold.
func (s *Server) admit(p *places, holder string, reserve int64) (func(), bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.taken >= p.total || p.held[holder] >= p.each || s.bytes+reserve > s.limits.InFlightBytes {
		return nil, false
	}
	p.taken, s.bytes = p.taken+1, s.bytes+reserve
	p.held[holder]++
	return func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		p.taken, s.bytes = p.taken-1, s.bytes-reserve
		if p.held[holder]--; p.held[holder] <= 0 {
			delete(p.held, holder)
		}
	}, true
}

func readBody(r *http.Request, x *exchange, limit int64) ([]byte, *refusal) {
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	switch {
	case err != nil:
		return nil, denied
	case int64(len(body)) > limit:
		return nil, tooLarge
	}
	x.read = true
	return body, nil
}

func (s *Server) pair(r *http.Request, x *exchange, addr string) *refusal {
	if r.ContentLength > brokerchan.MaxPairRequest {
		return tooLarge
	}
	release, ok := s.admit(&s.pairing, addr, 0)
	if !ok {
		return busy
	}
	x.release = release
	body, refused := readBody(r, x, brokerchan.MaxPairRequest)
	if refused != nil {
		return refused
	}
	reply, signature, err := s.cfg.Broker.Pair(r.Context(), body)
	switch {
	case errors.Is(err, service.ErrBrokerDenied):
		return denied
	case errors.Is(err, service.ErrBrokerInviteUsed):
		return inviteUsed
	case err != nil:
		return brokerFailed
	}
	x.kind, x.answer, x.signature = "application/json", reply, signature
	return nil
}

var (
	clientIDPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)
	noncePattern    = regexp.MustCompile(`^[0-9a-f]{32}$`)
	hashPattern     = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

func requestHeader(r *http.Request) (brokerchan.Header, []byte, bool) {
	header := brokerchan.Header{Client: r.Header.Get(brokerchan.HeaderClient), Nonce: r.Header.Get(mailbox.HeaderNonce),
		Body: r.Header.Get(mailbox.HeaderBodyHash)}
	date, dateErr := strconv.ParseInt(r.Header.Get(mailbox.HeaderDate), 10, 64)
	signature, sigErr := base64.StdEncoding.DecodeString(r.Header.Get(brokerchan.HeaderSignature))
	header.Date = date
	ok := dateErr == nil && sigErr == nil && clientIDPattern.MatchString(header.Client) &&
		noncePattern.MatchString(header.Nonce) && hashPattern.MatchString(header.Body) && hex.DecodedLen(len(header.Body)) == 32
	return header, signature, ok
}

// authorize checks the headers in a place of its own, held only for that: nothing about the sender is proven yet.
func (s *Server) authorize(r *http.Request, addr string, header brokerchan.Header, signature []byte) (*service.BrokerAccess, *refusal) {
	release, ok := s.admit(&s.checking, addr, 0)
	if !ok {
		return nil, busy
	}
	defer release()
	access, err := s.cfg.Broker.Authorize(r.Context(), header, signature)
	return access, refusalFor(err)
}

func (s *Server) rpc(r *http.Request, x *exchange, addr string) *refusal {
	if r.ContentLength > s.limits.SealedRequest {
		return tooLarge
	}
	header, signature, ok := requestHeader(r)
	if !ok {
		return denied
	}
	access, refused := s.authorize(r, addr, header, signature)
	if refused != nil {
		return refused
	}
	x.client = header.Client[:8]
	if !s.clients.Take(header.Client, 1, s.cfg.Now()) {
		return busy
	}
	reserve := s.limits.SealedRequest
	if r.ContentLength >= 0 {
		reserve = r.ContentLength
	}
	release, admitted := s.admit(&s.operations, header.Client, reserve)
	if !admitted {
		return busy
	}
	x.release = release
	body, refused := readBody(r, x, s.limits.SealedRequest)
	if refused != nil {
		return refused
	}
	if !s.begin() {
		return busy
	}
	defer s.running.Done()
	ctx, cancel := context.WithTimeout(r.Context(), operationTimeout)
	defer cancel()
	defer context.AfterFunc(s.stopping, cancel)()
	sealed, sealedSig, err := s.cfg.Broker.Execute(ctx, access, body)
	if refused := refusalFor(err); refused != nil {
		return refused
	}
	x.kind, x.answer, x.signature = "application/octet-stream", sealed, sealedSig
	return nil
}

func refusalFor(err error) *refusal {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, service.ErrBrokerDenied):
		return denied
	}
	return brokerFailed
}

var loggedMethods = map[string]bool{http.MethodGet: true, http.MethodPost: true, http.MethodPut: true, http.MethodDelete: true, http.MethodHead: true}

// logf writes one line a request, refusals coalesced to one a second. Nothing in it is text the client chose.
func (s *Server) logf(method string, x *exchange, status int) {
	if !loggedMethods[method] {
		method = "OTHER"
	}
	now := s.cfg.Now()
	s.logMu.Lock()
	defer s.logMu.Unlock()
	suffix := ""
	if status >= 400 {
		if !s.lastRefusal.IsZero() && now.Sub(s.lastRefusal).Abs() < refusalQuiet {
			s.suppressed++
			return
		}
		s.lastRefusal = now
		if s.suppressed > 0 {
			suffix = fmt.Sprintf(" (+%d refusals not logged)", s.suppressed)
			s.suppressed = 0
		}
	}
	_, _ = fmt.Fprintf(s.cfg.Log, "%s %s %s %d %s%s\n", now.UTC().Format(time.RFC3339), method, x.route, status, x.client, suffix)
}
