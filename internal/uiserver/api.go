package uiserver

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/service"
)

const (
	// keepAliveEvery is how many quiet polls pass between SSE comments that keep proxies from closing the stream.
	keepAliveEvery = 15
	// streamWriteTimeout bounds each write to an event stream.
	streamWriteTimeout = 10 * time.Second
)

var errSessionEnded = errors.New("session ended")

// api routes /api/v1 for a live session. Every response is JSON in the CLI's shapes; none holds a token or
// client secret, because the service returns none.
func (s *Server) api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/api/v1/operations/") {
		// Nothing has been sent to a provider until the call handler says otherwise.
		w.Header().Set(notSentHeader, "1")
	}
	if r.URL.Path == "/api/v1/events" && (r.ContentLength > 0 || len(r.TransferEncoding) > 0) {
		writeAPIError(w, http.StatusBadRequest, "body-not-allowed", "the event stream takes no request body")
		return
	}
	if r.URL.Path != "/api/v1/events" && r.Header.Get("X-Addition-Request") != "1" {
		writeAPIError(w, http.StatusForbidden, "request-header-missing", "API requests come from the app, which sends X-Addition-Request: 1")
		return
	}
	id, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	methods, found := s.routes(r.URL.Path)
	if !found {
		writeAPIError(w, http.StatusNotFound, "not-found", "no such API route")
		return
	}
	handle, allowed := methods[r.Method]
	if !allowed {
		allow := slices.Sorted(maps.Keys(methods))
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeAPIError(w, http.StatusMethodNotAllowed, "method-not-allowed", "this route takes "+strings.Join(allow, " or "))
		return
	}
	handle(w, r, id)
}

// handler answers one API route for the session id.
type handler func(w http.ResponseWriter, r *http.Request, id string)

// routes are the handlers for path by method; found is false for a path that is no route.
func (s *Server) routes(path string) (methods map[string]handler, found bool) {
	switch path {
	case "/api/v1/doctor":
		return map[string]handler{http.MethodGet: s.doctor}, true
	case "/api/v1/accounts":
		return map[string]handler{http.MethodGet: s.listAccounts}, true
	case "/api/v1/events":
		return map[string]handler{http.MethodGet: s.events}, true
	case "/api/v1/session":
		return map[string]handler{http.MethodDelete: s.endSession}, true
	case "/api/v1/setup":
		return map[string]handler{http.MethodGet: s.setup}, true
	case "/api/v1/init":
		return map[string]handler{http.MethodPost: s.initVault}, true
	case "/api/v1/providers":
		return map[string]handler{http.MethodGet: s.listApps}, true
	case "/api/v1/clients":
		return map[string]handler{http.MethodGet: s.listClients, http.MethodPost: s.addClient}, true
	case "/api/v1/connections":
		return map[string]handler{http.MethodPost: s.connect}, true
	case "/api/v1/connections/complete":
		return map[string]handler{http.MethodPost: s.completeConnect}, true
	}
	if state, ok := strings.CutPrefix(path, "/api/v1/connections/"); ok && state != "" && !strings.Contains(state, "/") {
		return map[string]handler{http.MethodGet: s.connectionStatus(state)}, true
	}
	if path == "/api/v1/log" || strings.HasPrefix(path, "/api/v1/log/") {
		return s.logRoutes(path)
	}
	if path == "/api/v1/operations" || strings.HasPrefix(path, "/api/v1/operations/") {
		return s.operationRoutes(path)
	}
	if path == "/api/v1/guide" || strings.HasPrefix(path, "/api/v1/guide/") {
		return s.guideRoutes(path)
	}
	return s.accountRoutes(path)
}

func (s *Server) listAccounts(w http.ResponseWriter, r *http.Request, _ string) {
	accounts, err := s.svc.ListAccounts(r.Context())
	s.respondRedacted(w, r, accounts, err)
}

func (s *Server) endSession(w http.ResponseWriter, _ *http.Request, id string) {
	s.sessions.end(id)
	w.WriteHeader(http.StatusNoContent)
}

// authenticate finds the request's live session, or answers 401. Only what a person does in the app renews the
// session: the event stream and the refreshes it triggers (marked X-Addition-Background) do not.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (string, bool) {
	cookie, err := r.Cookie(s.cookieName)
	if err == nil {
		state := s.sessions.touch
		if r.Header.Get("X-Addition-Background") == "1" || r.URL.Path == "/api/v1/events" {
			state = s.sessions.check
		}
		switch state(cookie.Value) {
		case sessionLive:
			return cookie.Value, true
		case sessionExpired:
			writeAPIError(w, http.StatusUnauthorized, "session-expired", "the session ended after being idle; run addition ui for a new link")
			return "", false
		}
	}
	writeAPIError(w, http.StatusUnauthorized, "unauthenticated", "open the link that addition ui printed in your terminal")
	return "", false
}

// doctor answers with the report even when it finds problems; that is what the page shows.
func (s *Server) doctor(w http.ResponseWriter, r *http.Request, _ string) {
	report, err := s.svc.Doctor(r.Context(), service.DoctorOptions{})
	if report == nil {
		respond(w, nil, err)
		return
	}
	if _, err := s.svc.Redactor(r.Context()); err != nil {
		respond(w, ownChecksOnly(*report), nil)
		return
	}
	s.respondRedacted(w, r, report, nil)
}

// ownChecksOnly keeps the vault and master-key checks, whose text is addition's own, for when the credentials
// cannot be read to scrub the rest; that is exactly when the key diagnosis matters.
func ownChecksOnly(report service.DoctorReport) service.DoctorReport {
	var kept []service.DoctorCheck
	for _, c := range report.Checks {
		if c.ID == "vault" || c.ID == "master-key" {
			kept = append(kept, c)
		}
	}
	report.Checks = kept
	return report
}

// respondRedacted answers with v after every string in it has passed the credential scrubber, so text a
// provider once echoed into a stored field cannot carry a token out. The values in also, which the vault may
// not hold (a token the provider refused), are scrubbed too, and so is an error's message.
func (s *Server) respondRedacted(w http.ResponseWriter, r *http.Request, v any, err error, also ...string) {
	s.respondScrubbed(w, r, v, err, nil, also)
}

// respondScrubbed is respondRedacted that lets after reshape the scrubbed JSON tree, with the same redact, before it is sent.
func (s *Server) respondScrubbed(w http.ResponseWriter, r *http.Request, v any, err error, after func(tree any, redact func(string) string), also []string) {
	if err != nil {
		respond(w, nil, s.scrubError(r, err, also))
		return
	}
	stored, err := s.svc.Redactor(r.Context())
	if err != nil {
		writeAPIError(w, http.StatusServiceUnavailable, "redaction-unavailable",
			"the vault's credentials could not be read to check this answer, so it is withheld; run addition doctor in your terminal")
		return
	}
	data, err := json.Marshal(v)
	var tree any
	if err == nil {
		err = json.Unmarshal(data, &tree)
	}
	if err != nil {
		respond(w, nil, err)
		return
	}
	redact := func(text string) string { return service.ScrubSecrets(stored(text), also...) }
	tree = redactStrings(tree, redact)
	if after != nil {
		after(tree, redact)
	}
	respond(w, tree, nil)
}

const withheldMessage = "the message is withheld: the vault's credentials could not be read to check it; run addition doctor in your terminal"

// scrubError is err with every credential the vault holds, and also, replaced in its message. A message that
// cannot be checked is withheld.
func (s *Server) scrubError(r *http.Request, err error, also []string) error {
	typed, ok := errors.AsType[*service.Error](err)
	if !ok {
		return err
	}
	scrubbed := *typed
	if stored, err := s.svc.Redactor(r.Context()); err == nil {
		scrubbed.Message = stored(service.ScrubSecrets(scrubbed.Message, also...))
	} else {
		scrubbed.Message = withheldMessage
	}
	return &scrubbed
}

func redactStrings(v any, redact func(string) string) any {
	switch t := v.(type) {
	case string:
		return redact(t)
	case []any:
		for i := range t {
			t[i] = redactStrings(t[i], redact)
		}
	case map[string]any:
		scrubbed := make(map[string]any, len(t))
		for k, e := range t {
			scrubbed[redact(k)] = redactStrings(e, redact)
		}
		return scrubbed
	}
	return v
}

// events streams server-sent events: ready once the vault is watched, change after any process commits to it,
// call-log after a commit that logged a call, and session-ended when the session idles out.
func (s *Server) events(w http.ResponseWriter, r *http.Request, id string) {
	stream := http.NewResponseController(w)
	_ = stream.SetReadDeadline(time.Time{})
	s.streams.Add(1)
	s.streamsDone.Add(1)
	defer func() {
		s.streams.Add(-1)
		s.streamsDone.Done()
	}()
	w.Header().Set("Content-Type", "text/event-stream")
	w.WriteHeader(http.StatusOK)
	polls := 0
	var lastRow int64
	_ = s.svc.WatchVault(r.Context(), func(changed bool) error {
		polls++
		// A client that stops reading ends its stream, and the vault watcher with it, at this deadline.
		_ = stream.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		var err error
		switch {
		case s.sessions.check(id) != sessionLive:
			_, _ = fmt.Fprint(w, "event: session-ended\ndata: {}\n\n")
			_ = stream.Flush()
			return errSessionEnded
		case polls == 1:
			lastRow, _ = s.lastCallLogRow(r.Context())
			_, err = fmt.Fprint(w, "event: ready\ndata: {}\n\n")
		case changed:
			_, err = fmt.Fprint(w, "event: change\ndata: {\"topic\":\"vault\"}\n\n")
			// A row that cannot be read may be a new call; the page reloading once too often is harmless.
			row, rowErr := s.lastCallLogRow(r.Context())
			if err == nil && (rowErr != nil || row != lastRow) {
				if rowErr == nil {
					lastRow = row
				}
				_, err = fmt.Fprint(w, "event: call-log\ndata: {\"topic\":\"call-log\"}\n\n")
			}
		case polls%keepAliveEvery == 0:
			_, err = fmt.Fprint(w, ": keep-alive\n\n")
		}
		if err != nil {
			return err
		}
		return stream.Flush()
	})
}

func respond(w http.ResponseWriter, v any, err error) {
	if err != nil {
		var typed *service.Error
		if !errors.As(err, &typed) {
			typed = &service.Error{Code: "internal", Message: "the UI server failed", Exit: service.ExitInternal}
		}
		writeAPIError(w, httpStatus(typed), typed.Code, typed.Message)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// httpStatus maps a service failure's exit code to the HTTP status the API answers with.
func httpStatus(e *service.Error) int {
	switch e.Exit {
	case service.ExitUsage:
		return http.StatusBadRequest
	case service.ExitNeedsConnect:
		return http.StatusConflict
	case service.ExitUpstreamClient, service.ExitUpstreamServer:
		return http.StatusBadGateway
	case service.ExitPolicyDenied:
		return http.StatusForbidden
	}
	return http.StatusInternalServerError
}

// writeAPIError writes the CLI's error envelope; these codes are the HTTP API's, not exit codes an agent sees.
func writeAPIError(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]map[string]string{"error": {"code": code, "message": message}})
}
