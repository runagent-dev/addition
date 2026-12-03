package brokerserve_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/brokerserve"
	"github.com/runagent-dev/addition/internal/mailbox"
	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
	// stall, when set, holds up the next time the broker itself asks the time.
	stall atomic.Pointer[func()]
}

func (c *clock) brokerNow() time.Time {
	if stall := c.stall.Swap(nil); stall != nil {
		(*stall)()
	}
	return c.Now()
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *clock) Set(t time.Time) { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }

func (c *clock) Advance(d time.Duration) { c.Set(c.Now().Add(d)) }

type person struct{}

func (person) Interactive() bool           { return true }
func (person) ReadSecret() (string, error) { return "yes", nil }

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// rig is a broker vault with gmail:work and clickup:private, and an httptest device listener over it.
type rig struct {
	t      *testing.T
	home   string
	clock  *clock
	svc    *service.Service
	tty    *safeBuffer
	log    *safeBuffer
	limits brokerserve.Limits
	broker *service.Broker
	server *httptest.Server
}

const (
	privateAlias    = "private"
	privateIdentity = "hidden@example.test"
)

func newRig(t *testing.T, limits ...brokerserve.Limits) *rig {
	t.Helper()
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)}
	env := vault.OSEnv()
	env.Now = c.brokerNow
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return filepath.Join(dir, "addition"), true
		}
		return "", false
	}
	ctx := context.Background()
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range []vault.Account{
		{Provider: "gmail", Alias: "work", Identity: "me@work.example", Subject: "1"},
		{Provider: "clickup", Alias: privateAlias, Identity: privateIdentity, Subject: "2"},
	} {
		if _, err := st.CreateAccount(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	_ = st.Close()

	r := &rig{t: t, home: filepath.Join(dir, "addition"), clock: c, tty: &safeBuffer{}, log: &safeBuffer{}}
	if len(limits) > 0 {
		r.limits = limits[0]
	}
	r.svc = service.New(service.Deps{
		CatalogFS: shared.FS, GuideFS: shared.Guide, Env: env, HTTPClient: &http.Client{Timeout: time.Second},
		Prompter: person{}, Terminal: func() (io.Writer, func(), error) { return r.tty, func() {}, nil }, Version: "test",
	})
	if err := r.svc.PrepareBroker(ctx, "http://127.0.0.1:8788"); err != nil {
		t.Fatal(err)
	}
	r.start()
	return r
}

// start serves the vault afresh, as a restarted `addition serve` does.
func (r *rig) start() {
	r.t.Helper()
	if r.server != nil {
		r.server.Close()
		r.broker.Close()
	}
	broker, err := r.svc.OpenBroker(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	handler := brokerserve.New(brokerserve.Config{Broker: broker, Now: r.clock.Now, Log: r.log, Limits: r.limits})
	r.broker, r.server = broker, httptest.NewServer(handler)
	r.t.Cleanup(r.server.Close)
	r.t.Cleanup(broker.Close)
}

var identityValue = regexp.MustCompile(`addn-remote1\.[A-Za-z0-9_-]+`)

// client is an unattended identity granted gmail:work.
func (r *rig) client(o ...func(*service.BrokerInviteOptions)) brokerchan.Remote {
	r.t.Helper()
	options := service.BrokerInviteOptions{Allow: []string{"gmail:work"}, Unattended: true, Reusable: true, Expires: time.Hour}
	for _, fn := range o {
		fn(&options)
	}
	if _, err := r.svc.BrokerInvite(context.Background(), options); err != nil {
		r.t.Fatal(err)
	}
	values := identityValue.FindAllString(r.tty.String(), -1)
	remote, err := brokerchan.ParseRemoteValue(values[len(values)-1])
	if err != nil {
		r.t.Fatal(err)
	}
	return remote
}

func (r *rig) seal(remote brokerchan.Remote, op string) *brokerchan.Sealed {
	r.t.Helper()
	sealed, err := brokerchan.SealRequest(nil, remote.Broker, remote.Key, r.clock.Now(), brokerchan.Request{Op: op})
	if err != nil {
		r.t.Fatal(err)
	}
	return sealed
}

func headers(s *brokerchan.Sealed) http.Header {
	h := http.Header{}
	h.Set(brokerchan.HeaderClient, s.Header.Client)
	h.Set(mailbox.HeaderDate, strconv.FormatInt(s.Header.Date, 10))
	h.Set(mailbox.HeaderNonce, s.Header.Nonce)
	h.Set(mailbox.HeaderBodyHash, s.Header.Body)
	h.Set(brokerchan.HeaderSignature, base64.StdEncoding.EncodeToString(s.Signature))
	return h
}

type answer struct {
	status int
	body   []byte
	header http.Header
}

func (r *rig) do(method, path string, header http.Header, body []byte, host ...string) answer {
	r.t.Helper()
	req, err := http.NewRequest(method, r.server.URL+path, bytes.NewReader(body))
	if err != nil {
		r.t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if len(host) > 0 {
		req.Host = host[0]
	}
	resp, err := r.server.Client().Do(req)
	if err != nil {
		r.t.Fatal(err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		r.t.Fatal(err)
	}
	return answer{resp.StatusCode, data, resp.Header}
}

func (r *rig) post(s *brokerchan.Sealed) answer {
	r.t.Helper()
	return r.do(http.MethodPost, brokerchan.RPCPath, headers(s), s.Body)
}

func (r *rig) wantStatus(a answer, status int) {
	r.t.Helper()
	if a.status != status {
		r.t.Errorf("status = %d, want %d: %s", a.status, status, a.body)
	}
}

func (r *rig) open(remote brokerchan.Remote, s *brokerchan.Sealed, a answer) brokerchan.Response {
	r.t.Helper()
	if a.status != http.StatusOK {
		r.t.Fatalf("status = %d: %s", a.status, a.body)
	}
	sig, err := base64.StdEncoding.DecodeString(a.header.Get(brokerchan.HeaderSignature))
	if err != nil {
		r.t.Fatal(err)
	}
	response, err := s.OpenResponse(remote.Broker, a.body, sig)
	if err != nil {
		r.t.Fatal(err)
	}
	return response
}

func TestAGrantedClientSeesOnlyItsAccounts(t *testing.T) {
	r := newRig(t)
	remote := r.client()

	sealed := r.seal(remote, "accounts.list")
	a := r.post(sealed)
	response := r.open(remote, sealed, a)

	if response.Error != nil || !strings.Contains(string(response.Stdout), `"alias":"work"`) {
		t.Fatalf("response = %s %+v", response.Stdout, response.Error)
	}
	for _, hidden := range []string{privateAlias, privateIdentity, "clickup"} {
		if strings.Contains(string(response.Stdout), hidden) {
			t.Errorf("an account outside the grant is listed: %s", response.Stdout)
		}
	}
	for _, plain := range []string{"work", "gmail", "accounts.list"} {
		if bytes.Contains(a.body, []byte(plain)) || bytes.Contains(sealed.Body, []byte(plain)) {
			t.Errorf("%q travels in the clear", plain)
		}
	}
	for _, secret := range []string{"work", "gmail", "clickup", privateAlias, "accounts.list"} {
		if strings.Contains(r.log.String(), secret) {
			t.Errorf("the log names %q: %s", secret, r.log.String())
		}
	}
	if !strings.Contains(r.log.String(), remote.ClientID()[:8]) {
		t.Errorf("the log does not name the client: %s", r.log.String())
	}
}

func TestUnsignedAndForgedRequestsAreRefused(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	other, err := brokerchan.NewKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*brokerchan.Sealed, http.Header) []byte{
		"no headers": func(s *brokerchan.Sealed, h http.Header) []byte { clear(h); return s.Body },
		"unknown client": func(s *brokerchan.Sealed, h http.Header) []byte {
			h.Set(brokerchan.HeaderClient, strings.Repeat("a", 32))
			return s.Body
		},
		"another key's signature": func(s *brokerchan.Sealed, h http.Header) []byte {
			h.Set(brokerchan.HeaderSignature, base64.StdEncoding.EncodeToString(ed25519.Sign(other.Signing, []byte("x"))))
			return s.Body
		},
		"changed body": func(s *brokerchan.Sealed, h http.Header) []byte {
			body := bytes.Clone(s.Body)
			body[len(body)-1] ^= 1
			return body
		},
		"another body": func(s *brokerchan.Sealed, _ http.Header) []byte { return r.seal(remote, "logout").Body },
		"changed date": func(s *brokerchan.Sealed, h http.Header) []byte {
			h.Set(mailbox.HeaderDate, strconv.FormatInt(s.Header.Date+1, 10))
			return s.Body
		},
	}
	for name, forge := range cases {
		t.Run(name, func(t *testing.T) {
			s := r.seal(remote, "accounts.list")
			h := headers(s)
			body := forge(s, h)
			if a := r.do(http.MethodPost, brokerchan.RPCPath, h, body); a.status != http.StatusUnauthorized {
				t.Errorf("status = %d: %s", a.status, a.body)
			}
		})
	}
}

func TestARequestAddressedToAnotherBrokerIsRefused(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	elsewhere, err := brokerchan.NewKeys(nil)
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := brokerchan.SealRequest(nil, elsewhere.Identity(), remote.Key, r.clock.Now(), brokerchan.Request{Op: "accounts.list"})
	if err != nil {
		t.Fatal(err)
	}

	r.wantStatus(r.post(sealed), http.StatusUnauthorized)
}

func TestAReplayIsRefusedEvenAfterARestart(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	sealed := r.seal(remote, "accounts.list")
	r.wantStatus(r.post(sealed), http.StatusOK)

	r.wantStatus(r.post(sealed), http.StatusUnauthorized)
	r.start()
	r.wantStatus(r.post(sealed), http.StatusUnauthorized)
}

func TestADateOutsideTheWindowIsRefused(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	for _, offset := range []time.Duration{-brokerchan.Window - time.Second, brokerchan.Window + time.Second} {
		sealed := r.seal(remote, "accounts.list")
		r.clock.Advance(-offset)
		r.wantStatus(r.post(sealed), http.StatusUnauthorized)
		r.clock.Advance(offset)
	}
}

func TestAClockSetBackDoesNotReopenAPrunedNonce(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	start := r.clock.Now()
	first := r.seal(remote, "accounts.list")
	r.wantStatus(r.post(first), http.StatusOK)

	r.clock.Advance(10 * time.Minute)
	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)
	r.clock.Set(start)

	r.wantStatus(r.post(first), http.StatusUnauthorized)
}

func TestTheDeviceListenerServesNothingElse(t *testing.T) {
	r := newRig(t)
	for _, path := range []string{"/", "/login", "/api/v1/accounts", "/api/v1/log", "/api/v1/instance", "/broker/v1/", "/v1/groups/x"} {
		if a := r.do(http.MethodGet, path, nil, nil); a.status != http.StatusNotFound {
			t.Errorf("GET %s = %d", path, a.status)
		}
	}
	if a := r.do(http.MethodGet, brokerchan.RPCPath, nil, nil); a.status != http.StatusMethodNotAllowed {
		t.Errorf("GET rpc = %d", a.status)
	}
	r.wantStatus(r.do(http.MethodGet, brokerchan.IdentityPath, nil, nil, "evil.example"), http.StatusMisdirectedRequest)

	a := r.do(http.MethodGet, brokerchan.IdentityPath, nil, nil)
	var identity brokerchan.Identity
	if a.status != http.StatusOK || json.Unmarshal(a.body, &identity) != nil || identity.Validate() != nil {
		t.Fatalf("identity: %d %s", a.status, a.body)
	}
	if a.header.Get("Access-Control-Allow-Origin") != "" || a.header.Get("Set-Cookie") != "" {
		t.Errorf("headers = %v", a.header)
	}
}

func TestBodiesAreBounded(t *testing.T) {
	r := newRig(t, brokerserve.Limits{SealedRequest: 2048})
	remote := r.client()
	sealed := r.seal(remote, "accounts.list")
	big := bytes.Repeat([]byte("x"), 4096)

	r.wantStatus(r.do(http.MethodPost, brokerchan.RPCPath, headers(sealed), big), http.StatusRequestEntityTooLarge)
	r.wantStatus(r.do(http.MethodPost, brokerchan.PairPath, nil, bytes.Repeat([]byte("x"), brokerchan.MaxPairRequest+1)),
		http.StatusRequestEntityTooLarge)
}

func TestAnAddressIsRateLimited(t *testing.T) {
	r := newRig(t, brokerserve.Limits{Burst: 7, PerSecond: 0.001})
	r.wantStatus(r.do(http.MethodPost, brokerchan.RPCPath, nil, nil), http.StatusUnauthorized)

	var last int
	for range 8 {
		last = r.do(http.MethodPost, brokerchan.RPCPath, nil, nil).status
	}
	if last != http.StatusTooManyRequests {
		t.Errorf("status = %d, want 429", last)
	}
}

func TestAClientIsRateLimited(t *testing.T) {
	r := newRig(t, brokerserve.Limits{ClientBurst: 2, ClientPerSecond: 0.001})
	remote := r.client()
	for range 2 {
		r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)
	}
	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusTooManyRequests)
}

func TestASpentIdentityIsToldNothing(t *testing.T) {
	for _, spender := range []string{"accounts.list", "status"} {
		t.Run(spender, func(t *testing.T) {
			r := newRig(t)
			remote := r.client(func(o *service.BrokerInviteOptions) { o.Reusable = false })

			r.wantStatus(r.post(r.seal(remote, spender)), http.StatusOK)

			r.wantStatus(r.post(r.seal(remote, "status")), http.StatusUnauthorized)
			r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusUnauthorized)
		})
	}
}

func TestARefusedBodyIsNeverDrained(t *testing.T) {
	r := newRig(t)
	address := strings.TrimPrefix(r.server.URL, "http://")
	conn, err := net.Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	request := "POST " + brokerchan.RPCPath + " HTTP/1.1\r\nHost: " + address + "\r\nContent-Length: 1000\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		t.Fatal(err)
	}
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}

	answer, err := io.ReadAll(conn)

	if err != nil || !strings.HasPrefix(string(answer), "HTTP/1.1 401") {
		t.Errorf("the connection was held open for the unsent body: %q %v", answer, err)
	}
}

func TestASingleUseIdentityWorksOnce(t *testing.T) {
	r := newRig(t)
	remote := r.client(func(o *service.BrokerInviteOptions) { o.Reusable = false })

	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)
	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusUnauthorized)

	sealed := r.seal(remote, "logout")
	if response := r.open(remote, sealed, r.post(sealed)); response.Error != nil {
		t.Errorf("logout of a used identity: %+v", response.Error)
	}
}

func TestOnlyTheListedOperationsExist(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	for _, op := range []string{"log", "log.show", "accounts.remove", "accounts.default", "connect", "client.add", "settings", "vault.export", "sync", "token", ""} {
		sealed := r.seal(remote, op)
		response := r.open(remote, sealed, r.post(sealed))
		if response.Error == nil || response.Error.Code != "not-allowed" || len(response.Stdout) != 0 {
			t.Errorf("%q = %s %+v", op, response.Stdout, response.Error)
		}
	}
}

func TestARemovedClientIsRefused(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)

	if _, err := r.svc.BrokerRemoveClient(context.Background(), remote.ClientID()); err != nil {
		t.Fatal(err)
	}

	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusUnauthorized)
}

func TestAStorageFailureIsNotARefusal(t *testing.T) {
	r := newRig(t)
	remote := r.client()
	db, err := sql.Open("sqlite", filepath.Join(r.home, "addition.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec(`DROP TABLE broker_nonces`); err != nil {
		t.Fatal(err)
	}

	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusInternalServerError)
}

// held sends a request's headers and waits for the listener to ask for the body, which it never sends.
func (r *rig) held(s *brokerchan.Sealed) net.Conn {
	r.t.Helper()
	address := strings.TrimPrefix(r.server.URL, "http://")
	conn, err := net.Dial("tcp", address)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = conn.Close() })
	request := "POST " + brokerchan.RPCPath + " HTTP/1.1\r\nHost: " + address + "\r\nExpect: 100-continue\r\n" +
		"Content-Length: " + strconv.Itoa(len(s.Body)) + "\r\n"
	for name, values := range headers(s) {
		request += name + ": " + values[0] + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		r.t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil || !strings.Contains(line, "100 Continue") {
		r.t.Fatalf("the request was not taken in: %q %v", line, err)
	}
	return conn
}

func TestRequestsInFlightAreBounded(t *testing.T) {
	for name, limits := range map[string]brokerserve.Limits{
		"per client": {PerClient: 1},
		"in all":     {InFlight: 1},
		"by bytes":   {InFlightBytes: 300},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, limits)
			remote := r.client()
			first := r.seal(remote, "accounts.list")
			if name == "by bytes" && (len(first.Body) > 300 || 2*len(first.Body) <= 300) {
				t.Fatalf("the test's byte limit does not fit a %d-byte body", len(first.Body))
			}
			r.held(first)

			r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusTooManyRequests)
		})
	}
}

// heldPairing sends a pairing request's headers and never its body, as a slow stranger would; it reports
// whether the listener asked for the body.
func (r *rig) heldPairing() bool {
	r.t.Helper()
	address := strings.TrimPrefix(r.server.URL, "http://")
	conn, err := net.Dial("tcp", address)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = conn.Close() })
	request := "POST " + brokerchan.PairPath + " HTTP/1.1\r\nHost: " + address + "\r\nExpect: 100-continue\r\nContent-Length: 100\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		r.t.Fatal(err)
	}
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Contains(line, "100 Continue")
}

func TestSlowPairingRequestsDoNotBlockPairedClients(t *testing.T) {
	r := newRig(t, brokerserve.Limits{InFlight: 2})
	remote := r.client()
	for range 2 {
		if !r.heldPairing() {
			t.Fatal("a pairing request was not taken in")
		}
	}

	r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)

	if r.heldPairing() {
		t.Error("one address took a third pairing place")
	}
}

func TestHeaderChecksHavePlacesOfTheirOwn(t *testing.T) {
	for name, limits := range map[string]brokerserve.Limits{"per address": {CheckingPerAddress: 1}, "in all": {Checking: 1}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, limits)
			remote := r.client()
			first, second := r.seal(remote, "accounts.list"), r.seal(remote, "accounts.list")
			checking, release := make(chan struct{}), make(chan struct{})
			stall := func() { close(checking); <-release }
			r.clock.stall.Store(&stall)
			held := make(chan int, 1)
			go func() { held <- r.post(first).status }()
			<-checking

			r.wantStatus(r.post(second), http.StatusTooManyRequests)

			close(release)
			if status := <-held; status != http.StatusOK {
				t.Errorf("the held request = %d", status)
			}
			r.wantStatus(r.post(r.seal(remote, "accounts.list")), http.StatusOK)
		})
	}
}
