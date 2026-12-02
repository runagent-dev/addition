package uiserver

import (
	"errors"
	"sync"
	"time"

	"github.com/runagent-dev/addition/internal/service"
)

// authorizations remembers which session started each OAuth authorization, so only that session completes
// it, and what came of it, so the page that started it learns the outcome. The vault holds the authorization
// itself; this holds nothing secret.
type authorizations struct {
	now func() time.Time
	mu  sync.Mutex
	all map[string]*authorization
}

type authorization struct {
	session string
	expires time.Time
	status  ConnectionStatus
}

// ConnectionStatus is what became of an authorization: pending, connected or failed.
type ConnectionStatus struct {
	Status  string                 `json:"status"`
	Account *service.ConnectResult `json:"account,omitempty"`
	Error   *statusError           `json:"error,omitempty"`
}

type statusError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func newAuthorizations(now func() time.Time) *authorizations {
	return &authorizations{now: now, all: map[string]*authorization{}}
}

func (a *authorizations) start(state, session string, expires time.Time) {
	if state == "" {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for s, auth := range a.all {
		if now.After(auth.expires) {
			delete(a.all, s)
		}
	}
	a.all[state] = &authorization{session: session, expires: expires, status: ConnectionStatus{Status: "pending"}}
}

func (a *authorizations) startedBy(state, session string) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	auth, ok := a.all[state]
	return ok && auth.session == session && !a.now().After(auth.expires)
}

// finish records a completion's outcome; a failure after a success does not hide the success.
func (a *authorizations) finish(state string, result *service.ConnectResult, err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	auth, ok := a.all[state]
	if !ok || auth.status.Status == "connected" {
		return
	}
	if err == nil {
		auth.status = ConnectionStatus{Status: "connected", Account: result}
		return
	}
	failed := statusError{Code: "internal", Message: "the UI server failed"}
	if typed, ok := errors.AsType[*service.Error](err); ok {
		failed = statusError{Code: typed.Code, Message: typed.Message}
	}
	auth.status = ConnectionStatus{Status: "failed", Error: &failed}
}

func (a *authorizations) status(state, session string) (ConnectionStatus, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	auth, ok := a.all[state]
	if !ok || auth.session != session {
		return ConnectionStatus{}, false
	}
	return auth.status, true
}
