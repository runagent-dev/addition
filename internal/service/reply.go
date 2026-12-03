package service

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"unicode/utf8"

	"github.com/runagent-dev/addition/internal/proxy"
)

// Reply is a response kept for a caller that shows it rather than piping it: every credential is replaced, at most
// Limit bytes of a text body are held and a binary body is only counted. Status is 0 when no response arrived;
// Sent is false only when the request certainly never left.
type Reply struct {
	Limit   int
	Status  int
	Sent    bool
	URL     string
	Headers http.Header
	Body    *ReplyBody

	held   headBuffer
	binary bool
}

// ReplyBody is a response body as shown; ShownBytes is set when Text is only its first part. Partial means the
// body was not read to its end, so Bytes counts only what was read.
type ReplyBody struct {
	Text       string `json:"text,omitempty"`
	Bytes      int64  `json:"bytes"`
	Binary     bool   `json:"binary,omitempty"`
	Truncated  bool   `json:"truncated,omitempty"`
	ShownBytes int    `json:"shown_bytes,omitempty"`
	Partial    bool   `json:"partial,omitempty"`
}

// headBuffer keeps the first keep bytes written to it and drops the rest.
type headBuffer struct {
	data []byte
	keep int
}

func (b *headBuffer) Write(p []byte) (int, error) {
	if room := b.keep - len(b.data); room > 0 {
		b.data = append(b.data, p[:min(len(p), room)]...)
	}
	return len(p), nil
}

// receive is deliver into memory, with a binary body read to its end so its size is known.
func (r *Reply) receive(ctx context.Context, method string, resp *proxy.Response) error {
	r.held.keep = r.Limit + redactLookahead
	_, err := deliver(ctx, &r.held, method, resp, nil)
	if typed, ok := errors.AsType[*Error](err); !ok || typed.Code != binaryResponse().Code {
		return err
	}
	r.binary = true
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		return readFailure(ctx, err)
	}
	return nil
}

// fill sets what may be shown of resp. A response addition withholds from the CLI keeps its body withheld here.
func (r *Reply) fill(resp *proxy.Response, body *bodyCapture, failure *Error, secrets *secretMatcher) {
	r.Headers = scrubHeader(resp.Header, secrets)
	if body.read == 0 || failure != nil && (failure.Code == credentialEcho().Code || failure.Code == "unsupported-encoding") {
		return
	}
	r.Body = &ReplyBody{Bytes: body.read, Truncated: !body.eof, Partial: !body.eof}
	if r.binary || !isLoggableText(resp.Header.Get("Content-Type"), r.held.data) {
		r.Body.Binary = true
		return
	}
	complete := body.eof && int64(len(r.held.data)) == body.read
	text, truncated := scrubCut(r.held.data, complete, r.Limit, secrets)
	if !utf8.Valid(text) {
		r.Body.Binary = true
		return
	}
	r.Body.Text, r.Body.Truncated = string(text), truncated
	if truncated {
		r.Body.ShownBytes = len(text)
	}
}

// show fills reply once the call is logged. Nothing is shown when the vault's credentials could not be read to
// scrub it, or for one of the provider's OAuth endpoints.
func (l *callLog) show(ctx context.Context, reply *Reply, target *url.URL, resp *proxy.Response, body *bodyCapture, failure *Error) {
	if secrets, ok := l.showUnread(ctx, reply, target, resp.Status); ok {
		reply.fill(resp, body, failure, secrets)
	}
}

// showUnread sets the status and URL of reply, scrubbed of every credential seen during the call, and returns
// the matcher when more of the response may be shown.
func (l *callLog) showUnread(ctx context.Context, reply *Reply, target *url.URL, status int) (*secretMatcher, bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), l.s.d.AuditTimeout)
	defer cancel()
	reply.Status = status
	secrets := l.secrets(ctx)
	if l.unsure || l.grant {
		return nil, false
	}
	reply.URL = secrets.redact(target.String())
	return secrets, true
}
