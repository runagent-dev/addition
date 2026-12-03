package brokerchan

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/runagent-dev/addition/internal/mailbox"
)

// Failures of the channel. None carries text the other end sent.
var (
	ErrUnreachable = errors.New("the broker could not be reached")
	ErrDenied      = errors.New("the broker refused the request")
	ErrInviteUsed  = errors.New("another request already used this invite")
	ErrTooLarge    = errors.New("the broker, or a proxy in front of it, found the request too large")
	ErrBusy        = errors.New("the broker, or a proxy in front of it, is busy or limiting this client")
	ErrFailed      = errors.New("the broker, or a proxy in front of it, answered with an error")
	// ErrResponse is an answer that is not the pinned broker's to this request.
	ErrResponse = errors.New("the answer did not come from the paired broker unchanged")
	// ErrOversize is a request this side never sends.
	ErrOversize = errors.New("the request is larger than the broker takes")
)

// The broker's deadlines: for one operation, and for a request body in or an answer out.
const (
	OperationTimeout = 5 * time.Minute
	TransferTimeout  = time.Minute
	// requestTimeout outlasts them all together, so a client does not give up on a call still running.
	requestTimeout = OperationTimeout + 5*TransferTimeout
)

type ClientOptions struct {
	// HTTPClient sends the requests; nil sends https through HTTPS_PROXY/NO_PROXY, loopback http through none.
	HTTPClient *http.Client
	Now        func() time.Time
	Random     io.Reader
}

// Client speaks to one broker: a fresh connection per request, no redirect, no retry.
type Client struct {
	base   string
	http   *http.Client
	now    func() time.Time
	random io.Reader
}

func NewClient(address string, o ClientOptions) (*Client, error) {
	base, err := CheckURL(address)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Transport: &http.Transport{
		Proxy: proxyFor, DisableKeepAlives: true, TLSHandshakeTimeout: 10 * time.Second,
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}, // HTTP/2 can resend a refused stream
	}}
	if o.HTTPClient != nil {
		copied := *o.HTTPClient
		client = &copied
	}
	client.Timeout = requestTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Client{base: base, http: client, now: o.Now, random: orSystem(o.Random)}, nil
}

var environmentProxy = http.ProxyFromEnvironment

func proxyFor(req *http.Request) (*url.URL, error) {
	if req.URL.Scheme != "https" {
		return nil, nil
	}
	return environmentProxy(req)
}

// Identity is the keys the broker says it has; the caller checks them against the invite's fingerprint.
func (c *Client) Identity(ctx context.Context) (Identity, error) {
	var identity Identity
	body, _, err := c.send(ctx, http.MethodGet, IdentityPath, nil, nil, MaxPairRequest)
	if err != nil {
		return identity, err
	}
	if json.Unmarshal(body, &identity) != nil || identity.Validate() != nil {
		return Identity{}, ErrResponse
	}
	return identity, nil
}

// Pair sends a pairing request and reads the broker's signed reply.
func (c *Client) Pair(ctx context.Context, broker Identity, request []byte) (PairReply, error) {
	body, sig, err := c.send(ctx, http.MethodPost, PairPath, nil, request, MaxPairRequest)
	if err != nil {
		return PairReply{}, err
	}
	return OpenPairReply(broker, request, body, sig)
}

// Do sends one sealed request. It is never retried: an operation may already have run when its answer is lost.
func (c *Client) Do(ctx context.Context, broker Identity, key ed25519.PrivateKey, request Request) (Response, error) {
	sealed, err := SealRequest(c.random, broker, key, c.now(), request)
	if err != nil {
		return Response{}, err
	}
	if len(sealed.Body) > MaxSealedRequest {
		return Response{}, ErrOversize
	}
	header := http.Header{}
	header.Set(HeaderClient, sealed.Header.Client)
	header.Set(mailbox.HeaderDate, strconv.FormatInt(sealed.Header.Date, 10))
	header.Set(mailbox.HeaderNonce, sealed.Header.Nonce)
	header.Set(mailbox.HeaderBodyHash, sealed.Header.Body)
	header.Set(HeaderSignature, base64.StdEncoding.EncodeToString(sealed.Signature))
	body, sig, err := c.send(ctx, http.MethodPost, RPCPath, header, sealed.Body, MaxSealedResponse)
	if err != nil {
		return Response{}, err
	}
	return sealed.OpenResponse(broker, body, sig)
}

// send makes one attempt on a body the transport cannot rewind, and returns a 200's body and signature.
func (c *Client) send(ctx context.Context, method, path string, header http.Header, body []byte, limit int64) ([]byte, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, nil)
	if err != nil {
		return nil, nil, ErrURL
	}
	if header != nil {
		req.Header = header
	}
	if body != nil {
		req.Body, req.GetBody, req.ContentLength = io.NopCloser(bytes.NewReader(body)), nil, int64(len(body))
	}
	resp, err := c.http.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, ErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, statusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case ctx.Err() != nil:
		return nil, nil, ctx.Err()
	case err != nil:
		return nil, nil, ErrUnreachable
	case int64(len(data)) > limit:
		return nil, nil, ErrResponse
	}
	sig, err := base64.StdEncoding.DecodeString(resp.Header.Get(HeaderSignature))
	if err != nil {
		return nil, nil, ErrResponse
	}
	return data, sig, nil
}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized: // the broker never answers 403, so one is a proxy's
		return ErrDenied
	case http.StatusConflict:
		return ErrInviteUsed
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case http.StatusTooManyRequests:
		return ErrBusy
	}
	return fmt.Errorf("%w (HTTP %d)", ErrFailed, status)
}
