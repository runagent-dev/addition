package uiserver

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"sync"
	"time"
)

const (
	// codeSkew is how far beyond its lifetime a code's expiry may lie; spentKept is how long after its expiry a
	// spent code is remembered, so a replay after the clock goes back still fails.
	codeSkew  = 30 * time.Second
	spentKept = time.Hour
	nonceSize = 16
	macSize   = 16
	codeSize  = nonceSize + 8 + macSize
)

var errBadCode = errors.New("the login link is invalid, expired or already used")

// MintCode makes a single-use login code that the server holding secret accepts until now+ttl. Whoever holds the
// launch's secret can mint one, which is how a second `addition ui` hands out a link to the running server.
func MintCode(secret []byte, now time.Time, ttl time.Duration) (string, error) {
	payload := make([]byte, nonceSize+8, codeSize)
	if _, err := rand.Read(payload[:nonceSize]); err != nil {
		return "", err
	}
	binary.BigEndian.PutUint64(payload[nonceSize:], uint64(now.Add(ttl).Unix()))
	return base64.RawURLEncoding.EncodeToString(append(payload, codeMAC(secret, payload)...)), nil
}

func codeMAC(secret, payload []byte) []byte {
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte("addition-ui-login\x00"))
	mac.Write(payload)
	return mac.Sum(nil)[:macSize]
}

// sessions holds the codes already used and the live sessions, by cookie value, with when each was last used.
type sessions struct {
	secret []byte
	idle   time.Duration
	ttl    time.Duration
	now    func() time.Time

	mu       sync.Mutex
	used     map[string]time.Time
	lastSeen map[string]time.Time
}

func newSessions(secret []byte, idle, ttl time.Duration, now func() time.Time) *sessions {
	return &sessions{secret: secret, idle: idle, ttl: ttl, now: now, used: map[string]time.Time{}, lastSeen: map[string]time.Time{}}
}

// loginCode is a decoded code; its MAC is not checked yet.
type loginCode struct {
	nonce, payload, mac []byte
	expires             time.Time
}

func parseCode(code string) (loginCode, bool) {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || len(raw) != codeSize {
		return loginCode{}, false
	}
	payload := raw[:nonceSize+8]
	return loginCode{
		nonce: payload[:nonceSize], payload: payload, mac: raw[nonceSize+8:],
		expires: time.Unix(int64(binary.BigEndian.Uint64(payload[nonceSize:])), 0),
	}, true
}

// redeem spends code and opens a session for it, returning the session's cookie value and the code's nonce.
func (s *sessions) redeem(code string) (string, []byte, error) {
	c, ok := parseCode(code)
	if !ok || !hmac.Equal(c.mac, codeMAC(s.secret, c.payload)) {
		return "", nil, errBadCode
	}
	id, err := randomToken()
	if err != nil {
		return "", nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.sweep(now)
	if !now.Before(c.expires) || c.expires.Sub(now) > s.ttl+codeSkew {
		return "", nil, errBadCode
	}
	nonce := string(c.nonce)
	if _, spent := s.used[nonce]; spent {
		return "", nil, errBadCode
	}
	s.used[nonce] = c.expires.Add(spentKept)
	s.lastSeen[id] = now
	return id, c.nonce, nil
}

type sessionState int

const (
	sessionMissing sessionState = iota
	sessionExpired
	sessionLive
)

// touch reports the session's state and, when it is live, counts now as activity.
func (s *sessions) touch(id string) sessionState { return s.state(id, true) }

// check reports the session's state without counting as activity.
func (s *sessions) check(id string) sessionState { return s.state(id, false) }

// state ends a session idle for longer than the timeout.
func (s *sessions) state(id string, active bool) sessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	seen, ok := s.lastSeen[id]
	s.sweep(now)
	if !ok {
		return sessionMissing
	}
	if now.Sub(seen) > s.idle {
		return sessionExpired
	}
	if active {
		s.lastSeen[id] = now
	}
	return sessionLive
}

// sweep drops idle sessions and the spent codes remembered long enough; the caller holds mu.
func (s *sessions) sweep(now time.Time) {
	for id, seen := range s.lastSeen {
		if now.Sub(seen) > s.idle {
			delete(s.lastSeen, id)
		}
	}
	for nonce, until := range s.used {
		if !now.Before(until) {
			delete(s.used, nonce)
		}
	}
}

func (s *sessions) end(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.lastSeen, id)
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
