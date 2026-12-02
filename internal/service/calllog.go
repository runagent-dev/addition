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
	"slices"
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
	// sent are the access tokens handed to the request; grant marks a target that is an OAuth endpoint.
	sent  []string
	grant bool
}

// newCallLog starts the record of a call; provider and acct may be unknown (nil, zero) for a refusal.
func (s *Service) newCallLog(a *accountSession, provider *catalog.Provider, acct vault.Account, req callRequest, notices io.Writer) *callLog {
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

// secrets are every credential the vault holds for the call's account, read now so a refreshed or
// rotated token is included, and the tokens the request carried.
func (l *callLog) secrets(ctx context.Context) []string {
	out := slices.Clone(l.sent)
	if l.row.AccountID != 0 {
		if cred, err := l.store.GetCredential(ctx, l.row.AccountID); err == nil {
			out = append(out, cred.AccessToken, cred.RefreshToken)
		}
	}
	if l.provider != nil && l.provider.IdentityRoot != "" {
		if client, err := l.store.GetOAuthClient(ctx, l.provider.IdentityRoot); err == nil {
			out = append(out, client.ClientSecret)
		}
	}
	return slices.DeleteFunc(out, func(s string) bool { return s == "" })
}

// request is what the caller asked to send, before addition attaches a token.
func (l *callLog) request(target *url.URL, rawPath string, secrets []string) CallDetails {
	d := CallDetails{Cwd: l.caller.Cwd, ParentProcess: l.caller.ParentProcess, ParentPID: l.caller.ParentPID,
		RequestHeaders: scrubHeader(l.req.header, secrets)}
	if target != nil {
		d.Path = scrub(target.EscapedPath(), secrets)
		if !l.grant {
			d.Query = scrub(target.RawQuery, secrets)
		}
	} else {
		d.Path = scrub(withoutUserinfo(rawPath), secrets)
	}
	if !l.grant {
		d.RequestBody = recordBytes(l.req.body, secrets)
	}
	l.row.RequestBytes = int64(len(l.req.body))
	l.row.RequestTruncated = d.RequestBody != nil && d.RequestBody.Truncated
	return d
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
	d := l.request(target, rawPath, l.secrets(ctx))
	d.Reason, d.Error = failure.Code, failure.Message
	l.settle(ctx, vault.CallRefused, d)
}

// start commits the started event; when it cannot, nothing may be sent.
func (l *callLog) start(ctx context.Context, target *url.URL, token string) error {
	if l.s.d.BeforeCallLog != nil {
		l.s.d.BeforeCallLog()
	}
	l.sent = append(l.sent, token)
	details, err := json.Marshal(l.request(target, "", l.secrets(ctx)))
	if err != nil {
		return logUnavailable()
	}
	row := l.row
	row.Event, row.Details = vault.CallStarted, details
	writeCtx, cancel := context.WithTimeout(ctx, l.s.d.AuditTimeout)
	defer cancel()
	l.startAt = l.s.now()
	if _, err := l.store.AppendCall(writeCtx, row); err != nil {
		if ctx.Err() != nil {
			return interrupted()
		}
		return logUnavailable()
	}
	return nil
}

func logUnavailable() *Error {
	return &Error{Code: "log-unavailable", Exit: ExitInternal,
		Message: "the call could not be recorded in the call log, so it was not sent; `addition doctor` checks the vault"}
}

// fail records a call that got no usable response; status is the last one the API answered with, 0 if none.
func (l *callLog) fail(ctx context.Context, failure *Error, status int) {
	l.row.Status = status
	l.settle(ctx, vault.CallFailed, CallDetails{Reason: failure.Code, Error: failure.Message})
}

// finish records the response: its status, headers and what addition read of its body, and why delivering
// it failed, if it did.
func (l *callLog) finish(ctx context.Context, resp *proxy.Response, body *bodyCapture, failure *Error) {
	l.sent = append(l.sent, resp.Tokens...)
	secrets := l.secrets(ctx)
	l.row.Status = resp.Status
	l.row.ResponseBytes = body.read
	d := CallDetails{ResponseHeaders: scrubHeader(resp.Header, secrets)}
	if !l.grant {
		d.ResponseBody = body.recorded(secrets)
	}
	l.row.ResponseTruncated = d.ResponseBody != nil && d.ResponseBody.Truncated
	if failure != nil {
		d.Reason, d.Error = failure.Code, failure.Message
	}
	l.settle(ctx, vault.CallFinished, d)
}

// settle writes a closing event whatever ctx says, within AuditTimeout, then prunes past the retention.
// The call has happened by now, so a failed write is a notice, not an error.
func (l *callLog) settle(ctx context.Context, event string, d CallDetails) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.s.d.AuditTimeout)
	defer cancel()
	row := l.row
	row.Event = event
	if !l.startAt.IsZero() {
		row.DurationMS = l.s.now().Sub(l.startAt).Milliseconds()
	}
	if event != vault.CallFinished {
		row.ResponseBytes, row.ResponseTruncated = 0, false
	}
	if event != vault.CallRefused {
		row.RequestBytes, row.RequestTruncated = 0, false
	}
	details, err := json.Marshal(d)
	if err == nil {
		row.Details = details
		_, err = l.store.AppendCall(ctx, row)
	}
	if err != nil {
		if l.notices != nil {
			_ = writeJSON(l.notices, map[string]string{"notice": "log-failed"})
		}
		return
	}
	_, _ = l.store.PruneCalls(ctx)
}

func scrub(s string, secrets []string) string {
	for _, secret := range secrets {
		s = strings.ReplaceAll(s, secret, redacted)
	}
	return s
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
	"Authorization": true, "Proxy-Authorization": true, "Cookie": true, "Set-Cookie": true,
	"Proxy-Authenticate": true, "Www-Authenticate": true,
}

func scrubHeader(h http.Header, secrets []string) http.Header {
	if len(h) == 0 {
		return nil
	}
	out := make(http.Header, len(h))
	for name, values := range h {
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
func recordBytes(data []byte, secrets []string) *RecordedBody {
	if len(data) == 0 {
		return nil
	}
	sum := sha256.Sum256(data)
	return textOrDigest(data, int64(len(data)), true, hex.EncodeToString(sum[:]), secrets)
}

// textOrDigest keeps data as scrubbed text up to MaxLoggedBody beside the body's size and digest, or only
// those when it is not text. complete is false when data is less than the whole body.
func textOrDigest(data []byte, size int64, complete bool, digest string, secrets []string) *RecordedBody {
	for _, secret := range secrets {
		data = bytes.ReplaceAll(data, []byte(secret), []byte(redacted))
	}
	truncated := !complete || len(data) > MaxLoggedBody
	data = trimPartialRune(data[:min(len(data), MaxLoggedBody)], truncated)
	if !utf8.Valid(data) {
		return &RecordedBody{Bytes: size, SHA256: digest, Binary: true, Truncated: truncated}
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

func (c *bodyCapture) recorded(secrets []string) *RecordedBody {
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
	return textOrDigest(c.kept, c.read, complete, digest, secrets)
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
