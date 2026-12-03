package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// MaxLoggedBody caps each request and response body the call log keeps.
const MaxLoggedBody = 1 << 20

const maxAgentName = 64

// redacted replaces a token wherever the call log would otherwise hold one.
const redacted = "[redacted]"

// Caller is who ran a command: the agent name it claims (ADDITION_AGENT) and what addition observed itself.
type Caller struct {
	ClaimedAgent  string
	Cwd           string
	ParentProcess string
	ParentPID     int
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
	if s.d.Caller != nil {
		caller = s.d.Caller()
	}
	l := &callLog{s: s, store: a.store, notices: notices, caller: caller, req: req, provider: provider, row: vault.CallRecord{
		CallID: newCallID(), AccountID: acct.ID, Method: req.method, ClaimedAgent: claimedAgent(caller.ClaimedAgent),
	}}
	if provider != nil {
		l.row.Provider = provider.ID
	}
	l.secrets(ctx)
	return l
}

func newCallID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// claimedAgent keeps an ADDITION_AGENT value printable and short; it is only ever shown as claimed.
func claimedAgent(name string) string {
	name = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, strings.TrimSpace(name))
	if utf8.RuneCountInString(name) > maxAgentName {
		name = string([]rune(name)[:maxAgentName])
	}
	return name
}

func (l *callLog) aimAt(c *catalog.Catalog, target *url.URL) {
	l.row.Host = target.Host
	if l.provider == nil {
		return
	}
	l.row.OperationID = operationFor(c, l.provider.ID, l.row.Method, target.Path)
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

// secrets adds every credential the vault holds now, for any account, to every one seen before in this call,
// and returns all of them in each form a URL, header or body may carry them.
func (l *callLog) secrets(ctx context.Context, sent ...string) []string {
	l.seen = append(l.seen, sent...)
	if l.obtained != nil {
		l.seen = append(l.seen, l.obtained()...)
	}
	held, err := l.store.AllSecrets(ctx)
	l.unsure = l.unsure || err != nil
	l.seen = append(l.seen, held...)
	return secretForms(l.seen)
}

var percentEscape = regexp.MustCompile(`%[0-9A-F]{2}`)

// jsonForms are the spellings a JSON string may give secret: escaped as encoders do (HTML characters, non-ASCII,
// `\/`), or every character as \uXXXX, in either hex case.
func jsonForms(secret string) []string {
	var forms []string
	for _, escapeHTML := range []bool{true, false} {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(escapeHTML)
		_ = enc.Encode(secret)
		encoded := strings.TrimSuffix(strings.TrimSpace(b.String()), `"`)[1:]
		forms = append(forms, encoded, asciiOnly(encoded, "%04x"), asciiOnly(encoded, "%04X"))
	}
	for _, hex := range []string{"%04x", "%04X"} {
		var all strings.Builder
		for _, unit := range utf16.Encode([]rune(secret)) {
			all.WriteString(`\u` + fmt.Sprintf(hex, unit))
		}
		forms = append(forms, all.String())
	}
	for _, form := range forms {
		if strings.Contains(form, "/") {
			forms = append(forms, strings.ReplaceAll(form, "/", `\/`))
		}
	}
	return forms
}

// asciiOnly escapes every non-ASCII character of an encoded JSON string as \uXXXX, as ensure_ascii encoders do.
func asciiOnly(encoded, hex string) string {
	var b strings.Builder
	for _, r := range encoded {
		if r < utf8.RuneSelf {
			b.WriteRune(r)
			continue
		}
		for _, unit := range utf16.Encode([]rune{r}) {
			b.WriteString(`\u` + fmt.Sprintf(hex, unit))
		}
	}
	return b.String()
}

// secretForms is each secret raw, query-escaped and path-escaped, with upper- and lower-case percent-encoding.
func secretForms(secrets []string) []string {
	var forms []string
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		for _, form := range append([]string{secret, url.QueryEscape(secret), url.PathEscape(secret)}, jsonForms(secret)...) {
			lower := percentEscape.ReplaceAllStringFunc(form, strings.ToLower)
			for _, f := range []string{form, lower} {
				if !slices.Contains(forms, f) {
					forms = append(forms, f)
				}
			}
		}
	}
	slices.SortFunc(forms, func(a, b string) int { return len(b) - len(a) })
	return forms
}

// request is what the caller asked to send, before addition attaches a token.
func (l *callLog) request(target *url.URL, rawPath string, secrets []string) CallDetails {
	d := CallDetails{Cwd: l.caller.Cwd, ParentProcess: l.caller.ParentProcess, ParentPID: l.caller.ParentPID}
	if !l.grant {
		d.RequestHeaders = scrubHeader(l.req.header, secrets)
	}
	if target != nil {
		d.Path = scrubEscapedPath(target.EscapedPath(), secrets)
		if !l.grant {
			d.Query = scrubQuery(target.RawQuery, secrets)
		}
	} else {
		d.Path = scrubEscapedPath(withoutUserinfo(withoutQuery(rawPath)), secrets)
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
	l.settle(ctx, vault.CallRefused, func(secrets []string) CallDetails {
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
	if _, err := l.store.AppendCall(writeCtx, row); err != nil {
		if ctx.Err() != nil {
			return interrupted()
		}
		return logUnavailable(err)
	}
	return nil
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
func (l *callLog) sealed(event string, d CallDetails, secrets []string) (vault.CallRecord, error) {
	row := l.row
	row.Event = event
	if l.unsure {
		row.DetailsWithheld, row.ClaimedAgent = true, ""
		if event == vault.CallRefused {
			row.Host = ""
		}
		return row, nil
	}
	row.Host, row.ClaimedAgent = scrub(row.Host, secrets), scrub(row.ClaimedAgent, secrets)
	d.Path, d.Cwd, d.ParentProcess, d.Error = scrub(d.Path, secrets), scrub(d.Cwd, secrets), scrub(d.ParentProcess, secrets), scrub(d.Error, secrets)
	details, err := json.Marshal(d)
	row.Details, row.Summary = details, summarize(d)
	return row, err
}

// fail records a call that got no usable response; status is the last one the API answered with, 0 if none.
func (l *callLog) fail(ctx context.Context, failure *Error, status int, attempts []int) {
	l.row.Status = status
	l.settle(ctx, vault.CallFailed, func([]string) CallDetails {
		return CallDetails{Reason: failure.Code, Error: failure.Message, Attempts: attempts}
	})
}

// finish records the response: its status, headers and what addition read of its body, and why delivering
// it failed, if it did.
func (l *callLog) finish(ctx context.Context, resp *proxy.Response, body *bodyCapture, failure *Error) {
	l.seen = append(l.seen, resp.Tokens...)
	l.row.Status = resp.Status
	l.row.ResponseBytes = body.read
	l.settle(ctx, vault.CallFinished, func(secrets []string) CallDetails {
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
	l.settle(ctx, vault.CallFinished, func([]string) CallDetails {
		return CallDetails{Attempts: attempts, Reason: failure.Code, Error: failure.Message}
	})
}

// settle writes a closing event whatever ctx says, within AuditTimeout, then prunes past the retention.
// The credential scan runs under that same detached deadline, so a cancelled call keeps its details;
// build makes them from the secrets. The call has happened by now, so a failed write is a notice, not an error.
func (l *callLog) settle(ctx context.Context, event string, build func(secrets []string) CallDetails) {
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

func scrub(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, redacted)
	}
	return s
}

// scrubEscapedPath scrubs a path as written and once percent-decoded, so a secret with only some of its
// characters encoded is caught; a path holding one is written again from its decoded, scrubbed form.
func scrubEscapedPath(path string, secrets []string) string {
	decoded, err := url.PathUnescape(path)
	if err != nil {
		return scrub(path, secrets)
	}
	if scrubbed := scrub(decoded, secrets); scrubbed != decoded {
		return keepRedactedMarker((&url.URL{Path: scrubbed}).EscapedPath())
	}
	return scrub(path, secrets)
}

// scrubQuery scrubs each name and value of a raw query as written and once decoded, keeping its order.
func scrubQuery(query string, secrets []string) string {
	if query == "" {
		return ""
	}
	parts := strings.Split(query, "&")
	for i, part := range parts {
		pieces := strings.SplitN(part, "=", 2)
		for j, piece := range pieces {
			decoded, err := url.QueryUnescape(piece)
			if scrubbed := scrub(decoded, secrets); err == nil && scrubbed != decoded {
				pieces[j] = keepRedactedMarker(url.QueryEscape(scrubbed))
			} else {
				pieces[j] = scrub(piece, secrets)
			}
		}
		parts[i] = strings.Join(pieces, "=")
	}
	return strings.Join(parts, "&")
}

// keepRedactedMarker undoes the percent-encoding of the redaction marker, so it reads the same everywhere.
func keepRedactedMarker(escaped string) string {
	return strings.ReplaceAll(escaped, url.QueryEscape(redacted), redacted)
}

// minSecretFragment is the shortest end of a text taken for the start of a secret cut off by the end.
const minSecretFragment = 6

// dropSecretTail removes from the end of text the longest fragment, of at least minSecretFragment bytes, that
// begins one of forms but is not the whole of it: what remains of a secret a cut or a short read split.
func dropSecretTail(text []byte, forms []string) []byte {
	longest := 0
	for _, form := range forms {
		for n := min(len(form)-1, len(text)); n >= minSecretFragment && n > longest; n-- {
			if bytes.HasSuffix(text, []byte(form[:n])) {
				longest = n
				break
			}
		}
	}
	return text[:len(text)-longest]
}

func scrubEach(values, secrets []string) []string {
	if values == nil {
		return nil
	}
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = scrub(v, secrets)
	}
	return out
}

// scrubName removes a secret from a header name, whatever case the name was given in.
func scrubName(name string, secrets []string) string {
	for _, secret := range secrets {
		name = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(secret)).ReplaceAllLiteralString(name, redacted)
	}
	return name
}

// credentialHeaders carry credentials by definition; the log keeps their names only.
var credentialHeaders = map[string]bool{
	"Cookie": true, "Set-Cookie": true, "Proxy-Authenticate": true, "Www-Authenticate": true,
}

// omittedHeaders carry the token itself, so the log keeps not even their names.
var omittedHeaders = map[string]bool{"Authorization": true, "Proxy-Authorization": true}

func scrubHeader(h http.Header, secrets []string) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for name, values := range h {
		if omittedHeaders[http.CanonicalHeaderKey(name)] {
			continue
		}
		key := scrubName(name, secrets)
		for _, v := range values {
			if credentialHeaders[http.CanonicalHeaderKey(name)] {
				v = redacted
			}
			out[key] = append(out[key], scrub(v, secrets))
		}
	}
	return out
}

// recordBytes logs a body held whole in memory.
func recordBytes(data []byte, contentType string, secrets []string, textAllowed bool) *RecordedBody {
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
func textOrDigest(data []byte, size int64, complete bool, digest string, secrets []string, textAllowed bool) *RecordedBody {
	for _, secret := range secrets {
		data = bytes.ReplaceAll(data, []byte(secret), []byte(redacted))
	}
	truncated := !complete || len(data) > MaxLoggedBody
	data = trimPartialRune(data[:min(len(data), MaxLoggedBody)], truncated)
	if trimmed := dropSecretTail(data, secrets); len(trimmed) < len(data) {
		data, truncated = trimmed, true
	}
	if !utf8.Valid(data) {
		return &RecordedBody{Bytes: size, SHA256: digest, Binary: true, Truncated: truncated}
	}
	if !textAllowed {
		return &RecordedBody{Bytes: size, SHA256: digest, Truncated: truncated}
	}
	return &RecordedBody{Text: string(data), Bytes: size, SHA256: digest, Truncated: truncated}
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

func (c *bodyCapture) recorded(contentType string, secrets []string, textAllowed bool) *RecordedBody {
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

// operationFor names the imported operation a request maps to: the one whose path template matches with
// the most literal text. It is empty when no operation, or more than one equally, matches.
func operationFor(c *catalog.Catalog, provider, method, path string) string {
	set, ok, err := c.Operations(provider)
	if !ok || err != nil {
		return ""
	}
	best, bestScore, tied := "", -1, false
	for _, op := range set.Operations {
		if op.Method != method {
			continue
		}
		literal := len(pathParam.ReplaceAllString(op.Path, ""))
		if literal < bestScore || !templateMatches(op.Path, path) {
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

func templateMatches(template, path string) bool {
	literals := pathParam.Split(template, -1)
	pattern := make([]string, len(literals))
	for i, lit := range literals {
		pattern[i] = regexp.QuoteMeta(lit)
	}
	re, err := regexp.Compile("^" + strings.Join(pattern, "[^?#]+") + "$")
	return err == nil && re.MatchString(path)
}
