package uiserver

import (
	"encoding/json"
	"errors"
	"io"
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
	filter, err := logFilter(r.URL.RawQuery)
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

// Answers to a bad query never repeat what it held: a name or value could carry a token into the page.
var (
	errMalformedQuery = badQuery("the query is not well formed")
	errRepeatedParam  = badQuery("each parameter may be given once")
	errUnknownParam   = badQuery("the log takes app, account, status, agent, since, until, limit and cursor only")
	errBadStatus      = badQuery("status takes an HTTP status (404), a class (4xx) or finished, failed, refused, incomplete")
	errBadTime        = badQuery("since and until take an RFC 3339 time (2026-11-20T09:00:00Z) or a date (2026-11-20)")
	errBadLimit       = badQuery("limit takes a whole number from 1 to " + strconv.Itoa(maxLogPage))
	errBadCursor      = badQuery("cursor takes the next value of a previous page")
)

// logFilter reads the list's query strictly: the filters of `addition log`, limit and cursor, each at most once.
func logFilter(rawQuery string) (service.LogFilter, error) {
	var f service.LogFilter
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return f, errMalformedQuery
	}
	for key, values := range q {
		if len(values) != 1 {
			return f, errRepeatedParam
		}
		value := values[0]
		switch key {
		case "app":
			f.App = value
		case "account":
			f.Account = value
		case "status":
			if !service.ValidLogStatus(value) {
				return f, errBadStatus
			}
			f.Status = value
		case "agent":
			f.Agent = value
		case "since", "until":
			t, err := service.ParseLogTime(key, value)
			if err != nil {
				return f, errBadTime
			}
			if key == "since" {
				f.Since = t
			} else {
				f.Until = t
			}
		case "limit":
			if f.Limit, err = canonicalInt(value); err != nil || f.Limit < 1 || f.Limit > maxLogPage {
				return f, errBadLimit
			}
		case "cursor":
			cursor, err := canonicalInt(value)
			if err != nil || cursor < 1 {
				return f, errBadCursor
			}
			f.Before = int64(cursor)
		default:
			return f, errUnknownParam
		}
	}
	return f, nil
}

// canonicalInt reads a decimal written the one way the server writes it: no sign, no leading zero.
func canonicalInt(value string) (int, error) {
	n, err := strconv.Atoi(value)
	if err == nil && strconv.Itoa(n) != value {
		err = strconv.ErrSyntax
	}
	return n, err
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

// capBodies rewrites each event's JSON body text with every key and string scrubbed once decoded, so no escaped
// spelling of a token survives the page's pretty-printing, then cuts each text to maxShownBody on a character
// boundary, marking it truncated and how much of it is shown.
func capBodies(tree any, redact func(string) string) {
	call, _ := tree.(map[string]any)
	events, _ := call["events"].([]any)
	for _, e := range events {
		event, _ := e.(map[string]any)
		details, _ := event["details"].(map[string]any)
		for _, key := range []string{"request_body", "response_body"} {
			body, _ := details[key].(map[string]any)
			text, ok := body["text"].(string)
			if !ok {
				continue
			}
			text = scrubJSON(text, redact)
			body["text"] = text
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

// scrubJSON decodes text when it is one JSON value, scrubs it, and encodes it again; other text is returned as is.
func scrubJSON(text string, redact func(string) string) string {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	var value any
	if dec.Decode(&value) != nil || dec.Decode(new(any)) != io.EOF {
		return text
	}
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if enc.Encode(redactStrings(value, redact)) != nil {
		return text
	}
	return redact(strings.TrimSuffix(b.String(), "\n"))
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
