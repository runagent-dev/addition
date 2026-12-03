package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// MaxLoggedBody caps each request and response body the call log keeps.
const MaxLoggedBody = 1 << 20

const maxAgentName = 64

// The most the log keeps of where a call came from.
const (
	maxCwd    = 4096
	maxParent = 256
)

// redactLookahead is how far past the cap a body is still read, so a secret straddling the cap is seen whole.
const redactLookahead = 64 << 10

// redacted replaces a token wherever the call log would otherwise hold one.
const redacted = "[redacted]"

// Caller is who ran a command: the agent name it claims (ADDITION_AGENT) and what addition observed itself.
type Caller struct {
	ClaimedAgent  string
	Cwd           string
	ParentProcess string
	ParentPID     int
}

// LoggedClient is the broker client a forwarded call was made for.
type LoggedClient struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CallDetails is the sealed part of a call_log row.
type CallDetails struct {
	Path            string        `json:"path,omitempty"`
	Query           string        `json:"query,omitempty"`
	RequestHeaders  http.Header   `json:"request_headers,omitempty"`
	RequestBody     *RecordedBody `json:"request_body,omitempty"`
	ResponseHeaders http.Header   `json:"response_headers,omitempty"`
	ResponseBody    *RecordedBody `json:"response_body,omitempty"`
	Cwd             string        `json:"cwd,omitempty"`
	ParentProcess   string        `json:"parent_process,omitempty"`
	ParentPID       int           `json:"parent_pid,omitempty"`
	Reason          string        `json:"reason,omitempty"`
	Error           string        `json:"error,omitempty"`
	// Attempts are the statuses of every attempt the call made, in order; 0 is one that got no response.
	Attempts []int `json:"attempts,omitempty"`
	// Client is set for a call a broker made; Cwd and the parent are then what that client reported.
	Client *LoggedClient `json:"client,omitempty"`
}

// RecordedBody is a body as logged: its text up to MaxLoggedBody, or only its size and sha256 when it is
// binary or was written to an -o file.
type RecordedBody struct {
	Text      string `json:"text,omitempty"`
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
	Binary    bool   `json:"binary,omitempty"`
	ToFile    bool   `json:"to_file,omitempty"`
}

// callLog records one `addition call`: started before anything is sent, then one closing event.
type callLog struct {
	s        *Service
	store    *vault.Store
	notices  io.Writer
	row      vault.CallRecord
	provider *catalog.Provider
	caller   Caller
	req      callRequest
	startAt  time.Time
	// seen is every credential value met during the call, so a token replaced mid-call is still scrubbed;
	// unsure is set when the vault could not be asked for them, and bodies are then kept as digests only.
	seen   []string
	unsure bool
	// grant marks a target that is one of the provider's OAuth endpoints.
	grant bool
	// obtained reports the tokens this process got for the account, such as a renewal's, straight from the token manager.
	obtained func() []string
}

// newCallLog starts the record of a call; provider and acct may be unknown (nil, zero) for a refusal.
func (s *Service) newCallLog(ctx context.Context, a *accountSession, provider *catalog.Provider, acct vault.Account, req callRequest, notices io.Writer) *callLog {
	caller := Caller{}
	switch {
	case req.caller != nil:
		caller = *req.caller
	case s.d.Caller != nil:
		caller = s.d.Caller()
	}
	l := &callLog{s: s, store: a.store, notices: notices, caller: caller, req: req, provider: provider, row: vault.CallRecord{
		CallID: newCallID(), AccountID: acct.ID, Method: req.method,
	}}
	if provider != nil {
		l.row.Provider = provider.ID
	}
	l.gather(ctx)
	return l
}

func newCallID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// claimedAgent keeps an ADDITION_AGENT value printable, scrubbed and then short; it is only ever shown as claimed.
func claimedAgent(name string, secrets *secretMatcher) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(name))
	name = secrets.redact(name)
	if utf8.RuneCountInString(name) > maxAgentName {
		name = secrets.trim(string([]rune(name)[:maxAgentName]), true)
	}
	return name
}

func (l *callLog) aimAt(c *catalog.Catalog, target *url.URL) {
	l.row.Host = target.Host
	if l.provider == nil {
		return
	}
	l.row.OperationID = operationFor(c, l.provider.ID, l.row.Method, asRouted(target.EscapedPath()))
	l.grant = isGrantEndpoint(l.provider, target)
}

// isGrantEndpoint reports a target that is one of the provider's own OAuth endpoints, by host and path.
func isGrantEndpoint(p *catalog.Provider, target *url.URL) bool {
	if p.OAuth2 == nil {
		return false
	}
	for _, endpoint := range []string{p.OAuth2.TokenURL, p.OAuth2.RevokeURL, p.OAuth2.AuthorizeURL} {
		u, err := url.Parse(endpoint)
		if err == nil && endpoint != "" && strings.EqualFold(u.Host, target.Host) && strings.TrimSuffix(u.Path, "/") == strings.TrimSuffix(target.Path, "/") {
			return true
		}
	}
	return false
}

// secrets gathers the credentials and returns a matcher of every one seen during the call.
func (l *callLog) secrets(ctx context.Context, sent ...string) *secretMatcher {
	l.gather(ctx, sent...)
	return newSecretMatcher(l.seen)
}

// gather adds every credential the vault holds now, for any account, to every one seen before in this call.
func (l *callLog) gather(ctx context.Context, sent ...string) {
	l.seen = append(l.seen, sent...)
	if l.obtained != nil {
		l.seen = append(l.seen, l.obtained()...)
	}
	held, err := l.store.AllSecrets(ctx)
	l.unsure = l.unsure || err != nil
	l.seen = append(l.seen, held...)
}

// request is what the caller asked to send, before addition attaches a token.
func (l *callLog) request(target *url.URL, rawPath string, secrets *secretMatcher) CallDetails {
	d := CallDetails{Cwd: l.caller.Cwd, ParentProcess: l.caller.ParentProcess, ParentPID: l.caller.ParentPID}
	if !l.grant {
		d.RequestHeaders = scrubHeader(l.req.header, secrets)
	}
	if target != nil {
		d.Path = secrets.redact(target.EscapedPath())
		if !l.grant {
			d.Query = secrets.redact(target.RawQuery)
		}
	} else {
		d.Path = secrets.redact(withoutUserinfo(withoutQuery(rawPath)))
	}
	if !l.grant {
		d.RequestBody = recordBytes(l.req.body, requestContentType(l.req), secrets, !l.unsure)
	}
	l.row.RequestBytes = int64(len(l.req.body))
	l.row.RequestTruncated = d.RequestBody != nil && d.RequestBody.Truncated
	return d
}

// withoutQuery cuts a raw path at its query or fragment, which a refused call never keeps.
func withoutQuery(raw string) string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// requestContentType is the type the engine sends a body with: the caller's, else JSON.
func requestContentType(req callRequest) string {
	if t := req.header.Get("Content-Type"); t != "" {
		return t
	}
	return "application/json"
}

var userinfo = regexp.MustCompile(`//[^/?#]*@`)

func withoutUserinfo(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.User != nil {
		u.User = nil
		return u.String()
	}
	return userinfo.ReplaceAllString(raw, "//")
}

// refuse records a call addition would not send.
func (l *callLog) refuse(ctx context.Context, c *catalog.Catalog, target *url.URL, rawPath string, failure *Error) {
	if target == nil && l.provider != nil {
		if resolved, err := proxy.ResolveURL(l.provider.API, rawPath, nil); err == nil {
			target = resolved
		}
	}
	if target != nil {
		l.aimAt(c, target)
	} else if parsed, err := url.Parse(withoutUserinfo(rawPath)); err == nil {
		l.row.Host = parsed.Host
	}
	l.settle(ctx, vault.CallRefused, func(secrets *secretMatcher) CallDetails {
		d := l.request(target, rawPath, secrets)
		d.Query, d.RequestBody = "", nil
		l.row.RequestTruncated = false
		d.Reason, d.Error = failure.Code, failure.Message
		return d
	})
}

// start commits the started event; when it cannot, nothing may be sent.
func (l *callLog) start(ctx context.Context, target *url.URL, token string) error {
	if l.s.d.BeforeCallLog != nil {
		l.s.d.BeforeCallLog()
	}
	secrets := l.secrets(ctx, token)
	row, err := l.sealed(vault.CallStarted, l.request(target, "", secrets), secrets)
	if err != nil {
		return logUnavailable(err)
	}
	writeCtx, cancel := context.WithTimeout(ctx, l.s.d.AuditTimeout)
	defer cancel()
	l.startAt = l.s.now()
	if err := l.appendStarted(writeCtx, row); err != nil {
		switch {
		case errors.Is(err, errClientGone):
			return errClientGone
		case ctx.Err() != nil:
			return interrupted()
		}
		return logUnavailable(err)
	}
	return nil
}

// appendStarted writes the started row; for a broker client, only while its access holds under the same lock.
func (l *callLog) appendStarted(ctx context.Context, row vault.CallRecord) error {
	if l.req.grant == nil {
		_, err := l.store.AppendCall(ctx, row)
		return err
	}
	_, err := l.store.AppendCallIf(ctx, row, func(ctx context.Context, tx *vault.Tx) error { return l.req.grant.Live(ctx, tx) })
	return err
}

func logUnavailable(err error) *Error {
	if errors.Is(err, vault.ErrCallLogTampered) {
		return &Error{Code: "log-unavailable", Exit: ExitInternal,
			Message: "the call log was changed outside addition, so the call was not recorded or sent; ask the user to run `addition log verify`"}
	}
	return &Error{Code: "log-unavailable", Exit: ExitInternal,
		Message: "the call could not be recorded in the call log, so it was not sent; `addition doctor` checks the vault"}
}

// sealed is the row for event with d as its details, every value scrubbed of secrets. When the vault's
// credentials could not be read, nothing can be scrubbed for sure: the row keeps its plain columns only,
// without the claimed agent or a refused call's host, and is marked as withheld.
func (l *callLog) sealed(event string, d CallDetails, secrets *secretMatcher) (vault.CallRecord, error) {
	row := l.row
	row.Event = event
	var client *LoggedClient
	if l.req.grant != nil {
		client = &l.req.grant.Client
	}
	if l.unsure {
		row.DetailsWithheld = true
		if event == vault.CallRefused {
			row.Host = ""
		}
		if client == nil {
			return row, nil
		}
		details := CallDetails{Client: client} // addition's own id and name, so always safe to keep
		raw, err := json.Marshal(details)
		row.Details, row.Summary = raw, summarize(details)
		return row, err
	}
	d.Client = client
	row.Host, row.ClaimedAgent = secrets.redact(row.Host), claimedAgent(l.caller.ClaimedAgent, secrets)
	d.Path, d.Error = secrets.redact(d.Path), secrets.redact(d.Error)
	d.Cwd, d.ParentProcess = scrubShort(d.Cwd, maxCwd, secrets), scrubShort(d.ParentProcess, maxParent, secrets)
	details, err := json.Marshal(d)
	row.Details, row.Summary = details, summarize(d)
	return row, err
}

// fail records a call that got no usable response; status is the last one the API answered with, 0 if none.
func (l *callLog) fail(ctx context.Context, failure *Error, status int, attempts []int) {
	l.row.Status = status
	l.settle(ctx, vault.CallFailed, func(*secretMatcher) CallDetails {
		return CallDetails{Reason: failure.Code, Error: failure.Message, Attempts: attempts}
	})
}

// finish records the response: its status, headers and what addition read of its body, and why delivering
// it failed, if it did.
func (l *callLog) finish(ctx context.Context, resp *proxy.Response, body *bodyCapture, failure *Error) {
	l.seen = append(l.seen, resp.Tokens...)
	l.row.Status = resp.Status
	l.row.ResponseBytes = body.read
	l.settle(ctx, vault.CallFinished, func(secrets *secretMatcher) CallDetails {
		d := CallDetails{Attempts: resp.Attempts}
		if !l.grant {
			d.ResponseHeaders = scrubHeader(resp.Header, secrets)
			d.ResponseBody = body.recorded(resp.Header.Get("Content-Type"), secrets, !l.unsure)
		}
		l.row.ResponseTruncated = d.ResponseBody != nil && d.ResponseBody.Truncated
		if failure != nil {
			d.Reason, d.Error = failure.Code, failure.Message
		}
		return d
	})
}

// finishUnread records a response addition received but never read, such as a 401 whose token could not be
// renewed: its status, every attempt and why the call stopped, with no headers or body.
func (l *callLog) finishUnread(ctx context.Context, status int, attempts []int, failure *Error) {
	l.row.Status = status
	l.settle(ctx, vault.CallFinished, func(*secretMatcher) CallDetails {
		return CallDetails{Attempts: attempts, Reason: failure.Code, Error: failure.Message}
	})
}

// settle writes a closing event whatever ctx says, within AuditTimeout, then prunes past the retention.
// The credential scan runs under that same detached deadline, so a cancelled call keeps its details;
// build makes them from the secrets. The call has happened by now, so a failed write is a notice, not an error.
func (l *callLog) settle(ctx context.Context, event string, build func(secrets *secretMatcher) CallDetails) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.s.d.AuditTimeout)
	defer cancel()
	secrets := l.secrets(ctx)
	row, err := l.sealed(event, build(secrets), secrets)
	if !l.startAt.IsZero() {
		row.DurationMS = l.s.now().Sub(l.startAt).Milliseconds()
	}
	if event != vault.CallFinished {
		row.ResponseBytes, row.ResponseTruncated = 0, false
	}
	if event != vault.CallRefused {
		row.RequestBytes, row.RequestTruncated = 0, false
	}
	if err == nil {
		_, err = l.store.AppendCall(ctx, row)
	}
	if err == nil {
		_, err = l.store.PruneCalls(ctx)
	}
	switch {
	case err == nil || l.notices == nil:
	case errors.Is(err, vault.ErrCallLogTampered):
		_ = writeJSON(l.notices, map[string]string{"notice": "log-tampered"})
	default:
		_ = writeJSON(l.notices, map[string]string{"notice": "log-failed"})
	}
}

func scrubEach(values []string, secrets *secretMatcher) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = secrets.redact(v)
	}
	return out
}

// credentialHeaders carry credentials by definition; the log keeps their names only.
var credentialHeaders = map[string]bool{
	"Cookie": true, "Set-Cookie": true, "Proxy-Authenticate": true, "Www-Authenticate": true,
}

// omittedHeaders carry the token itself, so the log keeps not even their names.
var omittedHeaders = map[string]bool{"Authorization": true, "Proxy-Authorization": true}

func scrubHeader(h http.Header, secrets *secretMatcher) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for name, values := range h {
		if omittedHeaders[http.CanonicalHeaderKey(name)] {
			continue
		}
		key := secrets.redactName(name)
		for _, v := range values {
			if credentialHeaders[http.CanonicalHeaderKey(name)] {
				v = redacted
			}
			out[key] = append(out[key], secrets.redact(v))
		}
	}
	return out
}

// recordBytes logs a body held whole in memory.
func recordBytes(data []byte, contentType string, secrets *secretMatcher, textAllowed bool) *RecordedBody {
	if len(data) == 0 {
		return nil
	}
	sum := sha256.Sum256(data)
	return textOrDigest(data, int64(len(data)), true, hex.EncodeToString(sum[:]), secrets, textAllowed && isLoggableText(contentType, data))
}

// isLoggableText applies the rule call delivery uses, by content type or sniffed first bytes, and refuses a NUL.
func isLoggableText(contentType string, data []byte) bool {
	return isTextual(contentType, data[:min(len(data), sniffLength)]) && bytes.IndexByte(data, 0) < 0
}

// textOrDigest keeps data as scrubbed text up to MaxLoggedBody beside the body's size and digest, or only
// those when it is not text or text is not allowed. complete is false when data is less than the whole body.
func textOrDigest(data []byte, size int64, complete bool, digest string, secrets *secretMatcher, textAllowed bool) *RecordedBody {
	data, truncated := scrubCut(data, complete, MaxLoggedBody, secrets)
	if !utf8.Valid(data) {
		return &RecordedBody{Bytes: size, SHA256: digest, Binary: true, Truncated: truncated}
	}
	if !textAllowed {
		return &RecordedBody{Bytes: size, SHA256: digest, Truncated: truncated}
	}
	return &RecordedBody{Text: string(data), Bytes: size, SHA256: digest, Truncated: truncated}
}

// scrubCut is data with secrets replaced, then cut to limit bytes, and whether any of the body is missing.
func scrubCut(data []byte, complete bool, limit int, secrets *secretMatcher) ([]byte, bool) {
	if len(data) > limit+redactLookahead {
		data, complete = data[:limit+redactLookahead], false
	}
	data = []byte(secrets.redact(string(data)))
	truncated := !complete || len(data) > limit
	data = trimPartialRune(data[:min(len(data), limit)], truncated)
	if trimmed := secrets.trim(string(data), truncated); len(trimmed) < len(data) {
		data, truncated = []byte(trimmed), true
	}
	return data, truncated
}

// scrubShort is s scrubbed first and cut after, so a secret across the cut leaves no start of itself.
func scrubShort(s string, limit int, secrets *secretMatcher) string {
	kept, _ := scrubCut([]byte(s), true, limit, secrets)
	return string(kept)
}

// trimPartialRune drops a rune the cap cut in half, so a truncated text body stays valid UTF-8.
func trimPartialRune(data []byte, truncated bool) []byte {
	for cut := 0; truncated && cut < utf8.UTFMax && !utf8.Valid(data) && len(data) > 0; cut++ {
		data = data[:len(data)-1]
	}
	return data
}

// bodyCapture passes a response body through while hashing all of it and keeping its first bytes;
// for a body written to a file it keeps none.
type bodyCapture struct {
	src    io.ReadCloser
	keep   int
	kept   []byte
	read   int64
	eof    bool
	toFile bool
	digest hash.Hash
}

func captureBody(resp *proxy.Response, toFile bool) *bodyCapture {
	longest := 0
	for _, token := range resp.Tokens {
		longest = max(longest, len(token))
	}
	return &bodyCapture{src: resp.Body, keep: MaxLoggedBody + longest, toFile: toFile, digest: sha256.New()}
}

func (c *bodyCapture) Read(p []byte) (int, error) {
	n, err := c.src.Read(p)
	c.read += int64(n)
	c.digest.Write(p[:n])
	if room := c.keep - len(c.kept); !c.toFile && room > 0 {
		c.kept = append(c.kept, p[:min(n, room)]...)
	}
	if errors.Is(err, io.EOF) {
		c.eof = true
	}
	return n, err
}

func (c *bodyCapture) Close() error { return c.src.Close() }

func (c *bodyCapture) recorded(contentType string, secrets *secretMatcher, textAllowed bool) *RecordedBody {
	if c.read == 0 && c.eof {
		return nil
	}
	digest := hex.EncodeToString(c.digest.Sum(nil))
	if c.toFile {
		return &RecordedBody{Bytes: c.read, SHA256: digest, ToFile: true, Truncated: !c.eof}
	}
	if c.read == 0 {
		return nil
	}
	complete := c.eof && int64(len(c.kept)) == c.read
	return textOrDigest(c.kept, c.read, complete, digest, secrets, textAllowed && isLoggableText(contentType, c.kept))
}

var pathParam = regexp.MustCompile(`\{[^}]*\}`)

// operationFor names the imported operation a request maps to: the one whose path template and param patterns
// match with the most literal text. It is empty when no operation, or more than one equally, matches.
func operationFor(c *catalog.Catalog, provider, method, path string) string {
	set, ok, err := c.Operations(provider)
	if !ok || err != nil {
		return ""
	}
	best, bestScore, tied := "", -1, false
	for _, op := range set.Operations {
		if op.Method != method || !sharesEnds(op.Path, path) {
			continue
		}
		literal := len(pathParam.ReplaceAllString(op.Path, ""))
		if literal < bestScore {
			continue
		}
		if _, matches := valuesIn(op, path); !matches {
			continue
		}
		if literal == bestScore {
			tied = true
			continue
		}
		best, bestScore, tied = op.ID, literal, false
	}
	if tied {
		return ""
	}
	return best
}

// sharesEnds reports a path with the template's text before its first param and after its last, which spares
// compiling the templates that cannot match.
func sharesEnds(template, path string) bool {
	first, last := strings.IndexByte(template, '{'), strings.LastIndexByte(template, '}')
	if first < 0 {
		return template == path
	}
	return strings.HasPrefix(path, template[:first]) && strings.HasSuffix(path, template[last+1:])
}
