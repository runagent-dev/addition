package uiserver

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/runagent-dev/addition/internal/service"
)

const (
	// maxLogPage is the most calls one page of the log lists.
	maxLogPage = 200
	// maxShownBody is the most of one logged body the API returns; the page says when it shows less.
	maxShownBody = 256 << 10
)

// logRoutes are the call-log routes: the list, verify, and one call by id.
func (s *Server) logRoutes(path string) (map[string]handler, bool) {
	if path == "/api/v1/log" {
		return map[string]handler{http.MethodGet: s.listCalls}, true
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/log/")
	switch {
	case !ok || rest == "" || strings.Contains(rest, "/"):
		return nil, false
	case rest == "verify":
		return map[string]handler{http.MethodGet: s.verifyLog}, true
	}
	return map[string]handler{http.MethodGet: s.showCall(rest)}, true
}

// logPage is a page of calls and the cursor of the next, null after the last.
type logPage struct {
	Calls []service.CallSummary `json:"calls"`
	Next  *string               `json:"next"`
}

func (s *Server) listCalls(w http.ResponseWriter, r *http.Request, _ string) {
	filter, err := logFilter(r.URL.Query())
	if err != nil {
		respond(w, nil, err)
		return
	}
	page, err := s.svc.CallLogPage(r.Context(), filter)
	answer := logPage{Calls: page.Calls}
	if answer.Calls == nil {
		answer.Calls = []service.CallSummary{}
	}
	if page.Next > 0 {
		next := strconv.FormatInt(page.Next, 10)
		answer.Next = &next
	}
	s.respondRedacted(w, r, answer, err)
}

// logFilter reads the list's query: the filters of `addition log`, limit and cursor; anything else is refused.
func logFilter(q url.Values) (service.LogFilter, error) {
	var f service.LogFilter
	for key, values := range q {
		if len(values) != 1 {
			return f, badQuery(key + " is given more than once")
		}
		value := values[0]
		var err error
		switch key {
		case "app":
			f.App = value
		case "account":
			f.Account = value
		case "status":
			f.Status = value
		case "agent":
			f.Agent = value
		case "since":
			f.Since, err = service.ParseLogTime("since", value)
		case "until":
			f.Until, err = service.ParseLogTime("until", value)
		case "limit":
			f.Limit, err = strconv.Atoi(value)
			if err != nil || f.Limit < 1 || f.Limit > maxLogPage {
				err = badQuery("limit takes 1 to " + strconv.Itoa(maxLogPage))
			}
		case "cursor":
			f.Before, err = strconv.ParseInt(value, 10, 64)
			if err != nil || f.Before < 1 {
				err = badQuery("cursor takes the next value of a previous page")
			}
		default:
			err = badQuery("the log takes app, account, status, agent, since, until, limit and cursor; not " + key)
		}
		if err != nil {
			return f, err
		}
	}
	return f, nil
}

func badQuery(message string) error {
	return &service.Error{Code: "usage", Exit: service.ExitUsage, Message: message}
}

// showCall answers one call with every event's details, each body capped at maxShownBody once scrubbed.
func (s *Server) showCall(callID string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		call, err := s.svc.ShowCall(r.Context(), callID)
		if typed, ok := errors.AsType[*service.Error](err); ok && typed.Code == "unknown-call" {
			writeAPIError(w, http.StatusNotFound, typed.Code, typed.Message)
			return
		}
		s.respondScrubbed(w, r, call, err, capBodies, nil)
	}
}

// capBodies cuts each event's request and response text to maxShownBody, on a character boundary, marking the
// body truncated and how much of it is shown.
func capBodies(tree any) {
	call, _ := tree.(map[string]any)
	events, _ := call["events"].([]any)
	for _, e := range events {
		event, _ := e.(map[string]any)
		details, _ := event["details"].(map[string]any)
		for _, key := range []string{"request_body", "response_body"} {
			body, _ := details[key].(map[string]any)
			text, _ := body["text"].(string)
			if len(text) <= maxShownBody {
				continue
			}
			cut := maxShownBody
			for cut > 0 && !utf8.RuneStart(text[cut]) {
				cut--
			}
			body["text"], body["truncated"], body["shown_bytes"] = text[:cut], true, cut
		}
	}
}

// logVerification is the chain check as the page shows it: a tampered log is an answer, not a failure.
type logVerification struct {
	OK      bool   `json:"ok"`
	Rows    int    `json:"rows"`
	Problem string `json:"problem,omitempty"`
}

func (s *Server) verifyLog(w http.ResponseWriter, r *http.Request, _ string) {
	result, err := s.svc.VerifyCallLog(r.Context())
	if typed, ok := errors.AsType[*service.Error](err); ok && typed.Code == "log-tampered" {
		s.respondRedacted(w, r, logVerification{Problem: typed.Message}, nil)
		return
	}
	s.respondRedacted(w, r, logVerification{OK: result.OK, Rows: result.Rows}, err)
}
