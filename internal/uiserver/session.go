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

	mu       sync.Mutex
	used     map[string]time.Time
	lastSeen map[string]time.Time
}

func newSessions(secret []byte, idle, ttl time.Duration) *sessions {
	return &sessions{secret: secret, idle: idle, ttl: ttl, used: map[string]time.Time{}, lastSeen: map[string]time.Time{}}
}

// redeem spends code and opens a session for it, returning the session's cookie value.
func (s *sessions) redeem(code string, now time.Time) (string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(code)
	if err != nil || len(raw) != codeSize {
		return "", errBadCode
	}
	payload, mac := raw[:nonceSize+8], raw[nonceSize+8:]
	if !hmac.Equal(mac, codeMAC(s.secret, payload)) {
		return "", errBadCode
	}
	expires := time.Unix(int64(binary.BigEndian.Uint64(payload[nonceSize:])), 0)
	if !now.Before(expires) || expires.Sub(now) > s.ttl {
		return "", errBadCode
	}
	id, err := randomToken()
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for nonce, until := range s.used {
		if now.After(until) {
			delete(s.used, nonce)
		}
	}
	nonce := string(payload[:nonceSize])
	if _, spent := s.used[nonce]; spent {
		return "", errBadCode
	}
	s.used[nonce] = expires
	s.lastSeen[id] = now
	return id, nil
}

type sessionState int

const (
	sessionMissing sessionState = iota
	sessionExpired
	sessionLive
)

// touch reports the session's state and, when it is live, counts now as activity.
func (s *sessions) touch(id string, now time.Time) sessionState { return s.state(id, now, true) }

// check reports the session's state without counting as activity.
func (s *sessions) check(id string, now time.Time) sessionState { return s.state(id, now, false) }

// state ends a session idle for longer than the timeout.
func (s *sessions) state(id string, now time.Time, active bool) sessionState {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen, ok := s.lastSeen[id]
	if !ok {
		return sessionMissing
	}
	if now.Sub(seen) > s.idle {
		delete(s.lastSeen, id)
		return sessionExpired
	}
	if active {
		s.lastSeen[id] = now
	}
	return sessionLive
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
