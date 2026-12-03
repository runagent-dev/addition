package uiserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/service"
)

// uiCallTimeout bounds one "Try it" call, retries and reading the response included.
const uiCallTimeout = 2 * time.Minute

// notSentHeader marks an answer to a call that certainly reached no provider, so repeating it is safe.
const notSentHeader = "Addition-Not-Sent"

// uiCaller is what the call log records for a call made from the page.
func uiCaller() service.Caller {
	return service.Caller{ClaimedAgent: "addition-ui", ParentProcess: "addition ui", ParentPID: os.Getpid()}
}

// operationRoutes are the search at /api/v1/operations, and one operation's description, preview and call.
func (s *Server) operationRoutes(path string) (map[string]handler, bool) {
	if path == "/api/v1/operations" {
		return map[string]handler{http.MethodGet: s.searchOperations}, true
	}
	rest, ok := strings.CutPrefix(path, "/api/v1/operations/")
	id, action, nested := strings.Cut(rest, "/")
	switch {
	case !ok || id == "":
		return nil, false
	case !nested:
		return map[string]handler{http.MethodGet: s.describeOperation(id)}, true
	case action == "preview":
		return map[string]handler{http.MethodPost: s.previewOperation(id)}, true
	case action == "call":
		return map[string]handler{http.MethodPost: s.callOperation(id)}, true
	}
	return nil, false
}

var errBadSearch = badQuery("the search takes q, app (one with operations) and effect (read, write or destructive), each once")

func (s *Server) searchOperations(w http.ResponseWriter, r *http.Request, _ string) {
	options, err := searchQuery(r.URL.RawQuery)
	var found service.SearchOutput
	if err == nil {
		found, err = s.svc.Search(options)
		if typed, ok := errors.AsType[*service.Error](err); ok && typed.Code == "usage" {
			err = errBadSearch
		}
	}
	s.respondRedacted(w, r, found, err)
}

func searchQuery(rawQuery string) (service.SearchOptions, error) {
	o := service.SearchOptions{Limit: service.MaxSearchLimit}
	q, err := url.ParseQuery(rawQuery)
	if err != nil {
		return o, errBadSearch
	}
	for key, values := range q {
		if len(values) != 1 {
			return o, errBadSearch
		}
		switch key {
		case "q":
			o.Query = values[0]
		case "app":
			o.App = values[0]
		case "effect":
			o.Effect = values[0]
		default:
			return o, errBadSearch
		}
	}
	return o, nil
}

// respondOperation is respondRedacted with an unknown operation as a 404 that does not repeat the id.
func (s *Server) respondOperation(w http.ResponseWriter, r *http.Request, v any, err error) {
	if typed, ok := errors.AsType[*service.Error](err); ok && typed.Code == "unknown-operation" {
		writeAPIError(w, http.StatusNotFound, typed.Code, "no such operation")
		return
	}
	s.respondRedacted(w, r, v, err)
}

func (s *Server) describeOperation(id string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		described, err := s.svc.Describe(id)
		s.respondOperation(w, r, described, err)
	}
}

// operationForm is what the "Try it" form sends; the server alone turns it into a method, path and query.
type operationForm struct {
	Account string                `json:"account"`
	Params  map[string]formValues `json:"params"`
	Body    string                `json:"body"`
}

// formValues is one parameter's values. A null is refused, not read as an empty value and dropped.
type formValues []string

func (v *formValues) UnmarshalJSON(data []byte) error {
	var values []*string
	if err := json.Unmarshal(data, &values); err != nil {
		return err
	}
	if values == nil || slices.Contains(values, nil) {
		return errors.New("a parameter cannot be null")
	}
	*v = make(formValues, len(values))
	for i, value := range values {
		(*v)[i] = *value
	}
	return nil
}

func (s *Server) buildRequest(id string, form operationForm) (service.OperationRequest, error) {
	params := make(map[string][]string, len(form.Params))
	for name, values := range form.Params {
		params[name] = values
	}
	built, err := s.svc.OperationRequest(id, service.OperationInput{Params: params, Body: form.Body})
	if err == nil && form.Account == "" {
		err = &service.Error{Code: "account-required", Exit: service.ExitUsage, Message: "pick the account to call with"}
	}
	return built, err
}

type operationPreview struct {
	Op       string `json:"op"`
	App      string `json:"app"`
	Account  string `json:"account"`
	Identity string `json:"identity"`
	Effect   string `json:"effect"`
	Method   string `json:"method"`
	URL      string `json:"url"`
	Body     string `json:"body,omitempty"`
	// Connection and Digest are what a confirmed call sends back, so it is only the request that was previewed,
	// through the account that was shown.
	Connection string `json:"connection"`
	Digest     string `json:"digest"`
}

// previewDigest signs exactly what a call would send, and the connection it would use.
func (s *Server) previewDigest(built service.OperationRequest, target, connection string) string {
	data, _ := json.Marshal([]string{built.Op, built.Method, target, built.Body, connection})
	mac := hmac.New(sha256.New, s.digestKey)
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// previewOperation answers what a call would send and through which connection, without sending anything.
func (s *Server) previewOperation(id string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		var form operationForm
		if !decodeBody(w, r, &form) {
			return
		}
		built, err := s.buildRequest(id, form)
		var target string
		var connected service.Connected
		if err == nil {
			target, err = s.svc.TargetURL(built.App, built.Path, built.Query)
		}
		if err == nil {
			connected, err = s.svc.Connection(r.Context(), built.App, form.Account)
		}
		s.respondOperation(w, r, operationPreview{Op: built.Op, App: built.App, Account: form.Account, Identity: connected.Identity,
			Effect: built.Effect, Method: built.Method, URL: target, Body: built.Body, Connection: connected.ID,
			Digest: s.previewDigest(built, target, connected.ID)}, err)
	}
}

type sentCall struct {
	Method string `json:"method"`
	URL    string `json:"url"`
}

// callResult is a response that arrived; Error says why addition counts the call as failed all the same.
type callResult struct {
	Request sentCall           `json:"request"`
	Status  int                `json:"status"`
	Headers http.Header        `json:"headers,omitempty"`
	Body    *service.ReplyBody `json:"body,omitempty"`
	Error   *callError         `json:"error,omitempty"`
	Notices []string           `json:"notices,omitempty"`
}

type callError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

// callOperation runs an operation through the same service.Call as `addition call`. One that changes the account
// needs confirm, and the connection and digest of its preview.
func (s *Server) callOperation(id string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		var form struct {
			operationForm
			Confirm    bool   `json:"confirm"`
			Connection string `json:"connection"`
			Digest     string `json:"digest"`
		}
		if !decodeBody(w, r, &form) {
			return
		}
		built, err := s.buildRequest(id, form.operationForm)
		if err != nil {
			s.respondOperation(w, r, nil, err)
			return
		}
		if built.Changes() {
			if !form.Confirm || form.Connection == "" || form.Digest == "" {
				writeAPIError(w, http.StatusBadRequest, "confirmation-required", "this operation changes the account; confirm it first")
				return
			}
			target, err := s.svc.TargetURL(built.App, built.Path, built.Query)
			if err != nil {
				s.respondOperation(w, r, nil, err)
				return
			}
			if !hmac.Equal([]byte(form.Digest), []byte(s.previewDigest(built, target, form.Connection))) {
				writeAPIError(w, http.StatusBadRequest, "confirmation-mismatch",
					"this is not the request that was previewed; nothing was sent, so review it again")
				return
			}
		}
		w.Header().Del(notSentHeader)
		result, sent, err := s.send(r.Context(), form.Account, form.Connection, built)
		if !sent {
			w.Header().Set(notSentHeader, "1")
		}
		s.respondRedacted(w, r, result, err)
	}
}

// send makes the call; the error is for a call that got no response, and sent is false if it certainly never left.
func (s *Server) send(requestCtx context.Context, account, connection string, built service.OperationRequest) (result callResult, sent bool, err error) {
	ctx, done := s.callContext(requestCtx)
	defer done()
	reply := &service.Reply{Limit: maxShownBody}
	var notices bytes.Buffer
	options := service.CallOptions{App: built.App, Account: account, Method: built.Method, Path: built.Path,
		Query: built.Query, Notices: &notices, Reply: reply, Connection: connection}
	if built.Body != "" {
		options.Body = func(context.Context, int64) ([]byte, error) { return []byte(built.Body), nil }
	}
	_, err = s.svc.Call(ctx, options, io.Discard)
	if reply.Status == 0 {
		return callResult{}, reply.Sent, err
	}
	result = callResult{Request: sentCall{Method: built.Method, URL: reply.URL}, Status: reply.Status, Headers: reply.Headers,
		Body: reply.Body, Notices: noticeCodes(&notices)}
	if typed, ok := errors.AsType[*service.Error](err); ok {
		result.Error = &callError{Code: typed.Code, Message: typed.Message}
	}
	return result, true, nil
}

// callContext is a call's own life. It outlasts the browser's connection, since what was sent cannot be taken back
// and its outcome belongs in the log, and ends when the server stops or after uiCallTimeout.
func (s *Server) callContext(request context.Context) (context.Context, func()) {
	s.calls.Add(1)
	ctx, cancel := context.WithTimeout(context.WithoutCancel(request), uiCallTimeout)
	stop := context.AfterFunc(s.stopping, cancel)
	return ctx, func() {
		stop()
		cancel()
		s.calls.Done()
	}
}

func noticeCodes(notices io.Reader) []string {
	var codes []string
	lines := bufio.NewScanner(notices)
	for lines.Scan() {
		var notice struct {
			Notice string `json:"notice"`
		}
		if json.Unmarshal(lines.Bytes(), &notice) == nil && notice.Notice != "" {
			codes = append(codes, notice.Notice)
		}
	}
	return codes
}

// guideRoutes are the embedded guide's index at /api/v1/guide and one topic below it.
func (s *Server) guideRoutes(path string) (map[string]handler, bool) {
	if path == "/api/v1/guide" {
		return map[string]handler{http.MethodGet: s.guideIndex}, true
	}
	id, ok := strings.CutPrefix(path, "/api/v1/guide/")
	if !ok || id == "" || strings.Contains(id, "/") {
		return nil, false
	}
	return map[string]handler{http.MethodGet: s.guideTopic(id)}, true
}

// allGuideTopics is the CLI's whole-manual topic, which the page does not offer.
const allGuideTopics = "all"

func (s *Server) guideIndex(w http.ResponseWriter, r *http.Request, _ string) {
	index, err := s.svc.GuideIndex()
	entries, entriesErr := s.svc.GuideTopics()
	topics := entries[:0:0]
	for _, entry := range entries {
		if entry.ID != allGuideTopics {
			topics = append(topics, entry)
		}
	}
	s.respondRedacted(w, r, map[string]any{"index": index, "topics": topics}, errors.Join(err, entriesErr))
}

func (s *Server) guideTopic(id string) handler {
	return func(w http.ResponseWriter, r *http.Request, _ string) {
		body, err := s.svc.GuideTopic(id)
		typed, _ := errors.AsType[*service.Error](err)
		if id == allGuideTopics || typed != nil && typed.Code == "unknown-topic" {
			writeAPIError(w, http.StatusNotFound, "unknown-topic", "no such guide topic")
			return
		}
		s.respondRedacted(w, r, map[string]string{"id": id, "body": body}, err)
	}
}
