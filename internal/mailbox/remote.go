package mailbox

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Kinds of mailbox location.
const (
	KindFolder  = "folder"
	KindServe   = "serve"
	KindS3      = "s3"
	kindUnknown = "unknown"
)

// KindOf says what a mailbox location names: an http(s) address is `mailbox serve`, s3:// a bucket, a
// path a folder.
func KindOf(location string) string {
	scheme, _, found := strings.Cut(location, "://")
	if !found || strings.ContainsAny(scheme, `/\`) {
		return KindFolder
	}
	switch strings.ToLower(scheme) {
	case "https", "http":
		return KindServe
	case "s3":
		return KindS3
	}
	return kindUnknown
}

var (
	// ErrInsecureMailbox is a network mailbox reached over plain http off this machine.
	ErrInsecureMailbox = errors.New("a mailbox address must be https://, or http:// on this machine's loopback")
	ErrBadLocation     = errors.New("that is not a mailbox address")
)

// Remote is a network mailbox: `addition mailbox serve`, or H1. Every request is signed with the
// credentials the sync engine gives it.
type Remote struct {
	base   *url.URL
	client *http.Client
	setup  string
	now    func() time.Time
	random io.Reader
	creds  CredentialSource
}

type RemoteOptions struct {
	// Client sends the requests; nil uses one that honours the HTTPS_PROXY and NO_PROXY environment like
	// provider calls do. Redirects are never followed either way.
	Client *http.Client
	// Setup is the one-time setup code `mailbox serve` printed; only creating a group uses it.
	Setup  string
	Now    func() time.Time
	Random io.Reader
}

const remoteAttempts = 3

// OpenRemote checks the address and returns a client for it; nothing is sent yet.
func OpenRemote(raw string, o RemoteOptions) (*Remote, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || strings.Contains(u.Host, "%") || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, ErrBadLocation
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !loopbackHost(u.Hostname()) {
			return nil, ErrInsecureMailbox
		}
	default:
		return nil, ErrBadLocation
	}
	u.Scheme = strings.ToLower(u.Scheme)
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	client := &http.Client{Transport: defaultTransport()}
	if o.Client != nil {
		copied := *o.Client
		client = &copied
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Random == nil {
		o.Random = rand.Reader
	}
	return &Remote{base: u, client: client, setup: o.Setup, now: o.Now, random: o.Random}, nil
}

// environmentProxy is the HTTPS_PROXY and NO_PROXY the environment names.
var environmentProxy = http.ProxyFromEnvironment

// mailboxProxy sends https through the environment's proxy as provider calls go, and plain http (loopback
// only) never through one.
func mailboxProxy(req *http.Request) (*url.URL, error) {
	if req.URL.Scheme != "https" {
		return nil, nil
	}
	return environmentProxy(req)
}

func defaultTransport() *http.Transport {
	return &http.Transport{Proxy: mailboxProxy, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 30 * time.Second}
}

func loopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	addr, err := netip.ParseAddr(host)
	return err == nil && addr.Unmap().IsLoopback()
}

func (r *Remote) UseCredentials(src CredentialSource) { r.creds = src }

// Location is the address the client was opened with.
func (r *Remote) Location() string { return r.base.String() }

func groupPath(group string) string { return "/v1/groups/" + group }

func (r *Remote) Put(ctx context.Context, group string, blob []byte) (string, error) {
	return r.PutChecked(ctx, group, blob, nil)
}

// PutChecked is Put asking check right before every attempt is sent, retries included: a failing check sends
// nothing more.
func (r *Remote) PutChecked(ctx context.Context, group string, blob []byte, check func(context.Context) error) (string, error) {
	if len(blob) > MaxBlob {
		return "", ErrTooLarge
	}
	if !ValidName(group) {
		return "", ErrBadName
	}
	name := Name(blob)
	status, _, err := r.doChecked(ctx, http.MethodPut, groupPath(group)+"/blobs/"+name, "", blob, 4<<10, check)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", statusError(status)
	}
	return name, nil
}

type listPage struct {
	Names []string `json:"names"`
	Next  string   `json:"next"`
	More  bool     `json:"more"`
}

// maxListPages bounds one List, so a mailbox that keeps saying "more" cannot hold a command.
const maxListPages = 10000

// List returns every name after cursor, in the order the mailbox stored them, page by page.
func (r *Remote) List(ctx context.Context, group, cursor string) ([]string, string, error) {
	if !ValidName(group) {
		return nil, "", ErrBadName
	}
	var names []string
	for range maxListPages {
		query := ""
		if cursor != "" {
			query = url.Values{"after": {cursor}}.Encode()
		}
		status, data, err := r.do(ctx, http.MethodGet, groupPath(group)+"/blobs", query, nil, 8<<20)
		if err != nil {
			return nil, "", err
		}
		if status == http.StatusNotFound {
			return nil, "", ErrNotFound // the mailbox holds no such group: never an empty one
		}
		if status != http.StatusOK {
			return nil, "", statusError(status)
		}
		var page listPage
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, "", fmt.Errorf("mailbox: a malformed listing")
		}
		for _, n := range page.Names {
			if !ValidName(n) {
				return nil, "", fmt.Errorf("mailbox: a malformed listing")
			}
		}
		names = append(names, page.Names...)
		if page.Next != "" {
			cursor = page.Next
		}
		if !page.More {
			return names, cursor, nil
		}
	}
	return nil, "", fmt.Errorf("mailbox: the listing did not end")
}

func (r *Remote) Get(ctx context.Context, group, name string) ([]byte, error) {
	if !ValidName(group) || !ValidName(name) {
		return nil, ErrBadName
	}
	status, data, err := r.do(ctx, http.MethodGet, groupPath(group)+"/blobs/"+name, "", nil, MaxBlob+1)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, statusError(status)
	}
	if len(data) > MaxBlob || Name(data) != name {
		return nil, ErrCorrupt
	}
	return data, nil
}

type inviteBody struct {
	TokenHash string    `json:"token_hash"`
	ExpiresAt time.Time `json:"expires_at"`
}

// RegisterInvite gives the mailbox an invite's token hash, so the joining device can post its request.
func (r *Remote) RegisterInvite(ctx context.Context, group, tokenHash string, expires time.Time) error {
	if !ValidName(group) {
		return ErrBadName
	}
	body, _ := json.Marshal(inviteBody{TokenHash: tokenHash, ExpiresAt: expires.UTC()})
	status, _, err := r.do(ctx, http.MethodPost, groupPath(group)+"/invites", "", body, 4<<10)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return statusError(status)
	}
	return nil
}

func (r *Remote) DeleteGroup(ctx context.Context, group string) error {
	if !ValidName(group) {
		return ErrBadName
	}
	status, _, err := r.do(ctx, http.MethodDelete, groupPath(group), "", nil, 4<<10)
	if err != nil {
		return err
	}
	if status != http.StatusOK && status != http.StatusNoContent && status != http.StatusNotFound {
		return statusError(status)
	}
	return nil
}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrDenied
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case http.StatusTooManyRequests:
		return ErrBusy
	case http.StatusInsufficientStorage:
		return ErrFull
	}
	if status >= 500 {
		return fmt.Errorf("%w: the server answered HTTP %d", ErrUpstream, status)
	}
	return fmt.Errorf("mailbox: the server answered HTTP %d", status)
}

func retryable(status int) bool {
	return status == http.StatusInternalServerError || status == http.StatusBadGateway ||
		status == http.StatusServiceUnavailable || status == http.StatusGatewayTimeout
}

// do sends one request, signed afresh for every attempt. Every request is idempotent: a blob is named by
// its content, so a retry after a lost answer stores nothing twice.
func (r *Remote) do(ctx context.Context, method, path, query string, body []byte, limit int64) (int, []byte, error) {
	return r.doChecked(ctx, method, path, query, body, limit, nil)
}

// doChecked is do asking check, when set, right before every attempt is sent.
func (r *Remote) doChecked(ctx context.Context, method, path, query string, body []byte, limit int64, check func(context.Context) error) (int, []byte, error) {
	var lastErr error
	for attempt := range remoteAttempts {
		if attempt > 0 {
			if err := pause(ctx, time.Duration(100<<attempt)*time.Millisecond); err != nil {
				return 0, nil, err
			}
		}
		if check != nil {
			if err := check(ctx); err != nil {
				return 0, nil, err
			}
		}
		req, err := r.request(ctx, method, path, query, body)
		if err != nil {
			return 0, nil, err
		}
		resp, err := r.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			lastErr = transportError(err)
			continue
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			// Its headers say it all, and asking again at once only spends more of the rate.
			_ = resp.Body.Close()
			return 0, nil, busyFrom(resp.Header, r.now())
		}
		if resp.StatusCode >= 400 {
			_ = resp.Body.Close() // an error is judged on its status alone
			if retryable(resp.StatusCode) {
				lastErr = statusError(resp.StatusCode)
				continue
			}
			return resp.StatusCode, nil, nil
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = transportError(err)
			continue
		}
		if retryable(resp.StatusCode) {
			lastErr = statusError(resp.StatusCode)
			continue
		}
		return resp.StatusCode, data, nil
	}
	return 0, nil, lastErr
}

func (r *Remote) request(ctx context.Context, method, path, query string, body []byte) (*http.Request, error) {
	u := *r.base
	u.Path = r.base.Path + path
	u.RawQuery = query
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	nonReplayable(req, body)
	var creds Credentials
	if r.creds != nil {
		if creds, err = r.creds(ctx); err != nil {
			return nil, err
		}
	}
	nonce := make([]byte, 16)
	if _, err := io.ReadFull(r.random, nonce); err != nil {
		return nil, err
	}
	signed := Request{V: 1, Method: method, Path: path, Query: query, Date: r.now().UnixMilli(), Nonce: hex.EncodeToString(nonce), Body: BodyHash(body)}
	req.Header.Set(HeaderDate, strconv.FormatInt(signed.Date, 10))
	req.Header.Set(HeaderNonce, signed.Nonce)
	req.Header.Set(HeaderBodyHash, signed.Body)
	if creds.Device != "" && creds.DeviceKey != nil {
		signed.Signer = creds.Device
		req.Header.Set(HeaderDevice, creds.Device+" "+base64.StdEncoding.EncodeToString(SignRequest(creds.DeviceKey, signed)))
	}
	if creds.Recovery != nil {
		signed.Signer = SignerRecovery
		req.Header.Set(HeaderRecovery, base64.StdEncoding.EncodeToString(SignRequest(creds.Recovery, signed)))
	}
	if creds.Invite != nil {
		req.Header.Set(HeaderInvite, hex.EncodeToString(creds.Invite))
	}
	if r.setup != "" {
		req.Header.Set(HeaderSetup, r.setup)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/octet-stream")
	}
	return req, nil
}

// nonReplayable gives req a body the transport cannot rewind, so it never sends a signed request twice on
// its own (it replays a GET it can rewind when a reused connection drops); each retry here is signed afresh.
func nonReplayable(req *http.Request, body []byte) {
	req.Body = io.NopCloser(bytes.NewReader(body))
	req.GetBody = nil
	req.ContentLength = int64(len(body))
}

var (
	// ErrUnreachable is a mailbox that did not answer, after every attempt.
	ErrUnreachable = errors.New("mailbox: the mailbox could not be reached")
	// ErrUpstream is a mailbox that answered with a server error, after every attempt.
	ErrUpstream = errors.New("mailbox: the mailbox failed")

	errTimedOut       = fmt.Errorf("%w: it did not answer in time", ErrUnreachable)
	errConnectionLost = fmt.Errorf("%w: the connection failed", ErrUnreachable)
)

// transportError says what went wrong without a word the server sent: a malformed answer or redirect can
// echo anything, a key included.
func transportError(err error) error {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return errTimedOut
	}
	return errConnectionLost
}

func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}
