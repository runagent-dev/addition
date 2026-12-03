package mailbox

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// S3Credentials are one device's own bucket credentials. They stay sealed in its vault and never sync.
type S3Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token,omitempty"`
}

func (c S3Credentials) Valid() bool { return c.AccessKeyID != "" && c.SecretAccessKey != "" }

// S3Location is a bucket mailbox: s3://bucket/prefix?region=…&endpoint=…&style=path|virtual. It never
// holds a credential.
type S3Location struct {
	Bucket   string
	Prefix   string
	Region   string
	Endpoint *url.URL
	Virtual  bool
	custom   bool
	style    string
}

var (
	bucketPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionPattern = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9!_.*'()-]+$`)
	// ErrBadS3Location is an s3:// location that does not parse.
	ErrBadS3Location = errors.New("an S3 mailbox is s3://<bucket>[/<prefix>]?region=<region>[&endpoint=<https url>][&style=path|virtual]")
)

// ParseS3 reads an s3:// location. The endpoint must be https, or http on loopback.
func ParseS3(raw string) (S3Location, error) {
	u, err := url.Parse(raw)
	if err != nil || !strings.EqualFold(u.Scheme, "s3") || u.User != nil || u.Fragment != "" || !bucketPattern.MatchString(u.Host) {
		return S3Location{}, ErrBadS3Location
	}
	loc := S3Location{Bucket: u.Host}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return S3Location{}, ErrBadS3Location
	}
	for k, vs := range q {
		if len(vs) != 1 || k != "region" && k != "endpoint" && k != "style" {
			return S3Location{}, ErrBadS3Location
		}
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		for _, seg := range strings.Split(p, "/") {
			if seg == "." || seg == ".." || !prefixPattern.MatchString(seg) {
				return S3Location{}, ErrBadS3Location
			}
		}
		loc.Prefix = p
	}
	loc.Region = q.Get("region")
	if !regionPattern.MatchString(loc.Region) {
		return S3Location{}, ErrBadS3Location
	}
	if e := q.Get("endpoint"); e != "" {
		ep, err := url.Parse(e)
		if err != nil || ep.Host == "" || strings.Contains(ep.Host, "%") || ep.User != nil || ep.RawQuery != "" || ep.Fragment != "" || strings.Trim(ep.Path, "/") != "" {
			return S3Location{}, ErrBadS3Location
		}
		switch strings.ToLower(ep.Scheme) {
		case "https":
		case "http":
			if !loopbackHost(ep.Hostname()) {
				return S3Location{}, ErrInsecureMailbox
			}
		default:
			return S3Location{}, ErrBadS3Location
		}
		loc.Endpoint = &url.URL{Scheme: strings.ToLower(ep.Scheme), Host: ep.Host}
		loc.custom = true
	} else {
		loc.Endpoint = &url.URL{Scheme: "https", Host: "s3." + loc.Region + ".amazonaws.com"}
		loc.Virtual = !strings.Contains(loc.Bucket, ".") // a dotted name breaks the wildcard certificate
	}
	switch loc.style = q.Get("style"); loc.style {
	case "":
	case "path":
		loc.Virtual = false
	case "virtual":
		loc.Virtual = true
	default:
		return S3Location{}, ErrBadS3Location
	}
	if loc.Virtual && strings.Contains(loc.Bucket, ".") && loc.Endpoint.Scheme == "https" {
		return S3Location{}, ErrBadS3Location
	}
	if loc.Endpoint.Scheme == "http" && !loopbackHost(hostOnly(loc.Host())) {
		return S3Location{}, ErrInsecureMailbox // plain http only to the loopback host requests really go to
	}
	return loc, nil
}

func hostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return h
	}
	return hostport
}

// Host is the host requests go to.
func (l S3Location) Host() string {
	if l.Virtual {
		return l.Bucket + "." + l.Endpoint.Host
	}
	return l.Endpoint.Host
}

// String is the location in its canonical form.
func (l S3Location) String() string {
	u := url.URL{Scheme: "s3", Host: l.Bucket}
	if l.Prefix != "" {
		u.Path = "/" + l.Prefix
	}
	q := url.Values{"region": {l.Region}}
	if l.custom {
		q.Set("endpoint", l.Endpoint.String())
	}
	if l.style != "" {
		q.Set("style", l.style)
	}
	u.RawQuery = q.Encode()
	return u.String()
}

// S3 is a mailbox in an S3-compatible bucket: each blob an object <prefix>/<group>/<name>.
type S3 struct {
	loc    S3Location
	creds  S3Credentials
	client *http.Client
	now    func() time.Time
	// unconditional is set once the store refused If-None-Match (Backblaze B2 does): a HEAD alone guards puts.
	unconditional atomic.Bool
	resume        *S3ListResume
	// resumed is whether the last List went on from a carried-over listing.
	resumed atomic.Bool
}

// ErrOldVersionsRemain is a group deleted from a versioned bucket that would not let this device list or
// delete the old versions: the objects are gone, earlier versions of them are not.
var ErrOldVersionsRemain = errors.New("mailbox: the bucket keeps old versions of the deleted group this device may not remove; delete them in the bucket's console")

type S3Options struct {
	// Client sends the requests; nil uses one that honours HTTPS_PROXY and NO_PROXY like provider calls.
	Client *http.Client
	Now    func() time.Time
	// Resume, when set, carries a listing a rate limit cut short over to the next List of that group.
	Resume *S3ListResume
}

// ErrNoS3Credentials is a bucket mailbox opened without this device's credentials.
var ErrNoS3Credentials = errors.New("this device has no credentials for the bucket")

func OpenS3(raw string, creds S3Credentials, o S3Options) (*S3, error) {
	loc, err := ParseS3(raw)
	if err != nil {
		return nil, err
	}
	if !creds.Valid() {
		return nil, ErrNoS3Credentials
	}
	client := &http.Client{Transport: defaultTransport()}
	if o.Client != nil {
		copied := *o.Client
		client = &copied
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if o.Now == nil {
		o.Now = time.Now
	}
	return &S3{loc: loc, creds: creds, client: client, now: o.Now, resume: o.Resume}, nil
}

func (s *S3) key(group, name string) string {
	parts := []string{group}
	if name != "" {
		parts = append(parts, name)
	}
	if s.loc.Prefix != "" {
		parts = append([]string{s.loc.Prefix}, parts...)
	}
	return strings.Join(parts, "/")
}

// target is the URL of an object (key) or the bucket (key ""), with query given in canonical form.
func (s *S3) target(key, query string) *url.URL {
	u := &url.URL{Scheme: s.loc.Endpoint.Scheme, Host: s.loc.Host()}
	path := "/"
	if !s.loc.Virtual {
		path += s.loc.Bucket
		if key != "" {
			path += "/"
		}
	}
	path += key
	u.Path = path
	u.RawPath = awsPath(path)
	u.RawQuery = query
	return u
}

func (s *S3) Put(ctx context.Context, group string, blob []byte) (string, error) {
	return s.PutChecked(ctx, group, blob, nil)
}

// PutChecked is Put asking check right before each write request, after the existence check: a failing
// check writes nothing.
func (s *S3) PutChecked(ctx context.Context, group string, blob []byte, check func(context.Context) error) (string, error) {
	if len(blob) > MaxBlob {
		return "", ErrTooLarge
	}
	if !ValidName(group) {
		return "", ErrBadName
	}
	name := Name(blob)
	target := s.target(s.key(group, name), "")
	// A blob is named by its content, so one already there is this one: checked, never written again, which
	// on a versioned bucket would keep a second copy. Every attempt asks again, since a write whose answer
	// was lost may have landed; If-None-Match covers a write racing the check where the store supports it.
	var lastErr error
	for attempt := range remoteAttempts {
		if attempt > 0 {
			if err := pause(ctx, time.Duration(100<<attempt)*time.Millisecond); err != nil {
				return "", err
			}
		}
		status, _, err := s.once(ctx, http.MethodHead, target, nil, 0, nil)
		if err != nil {
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				if err := waitOutBusy(ctx, err); err != nil {
					return "", err
				}
			}
			lastErr = err
			continue
		}
		if status == http.StatusOK {
			return s.present(ctx, group, name)
		}
		if status != http.StatusNotFound { // not knowing whether it is there, never write it blind
			lastErr = s3Error(status)
			continue
		}
		if check != nil {
			if err := check(ctx); err != nil {
				return "", err
			}
		}
		var conditional http.Header
		if !s.unconditional.Load() {
			conditional = http.Header{"If-None-Match": {"*"}}
		}
		status, _, err = s.once(ctx, http.MethodPut, target, blob, 4<<10, conditional)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return "", ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				return "", err
			}
			lastErr = err
		case status == http.StatusOK:
			return name, nil
		case status == http.StatusPreconditionFailed:
			return s.present(ctx, group, name)
		case status == http.StatusConflict: // ConditionalRequestConflict: another write to the key raced this one
			lastErr = s3Error(status)
		case conditional != nil && (status == http.StatusNotImplemented || status == http.StatusBadRequest):
			s.unconditional.Store(true) // the store does not do conditional writes: the HEAD guards alone
			lastErr = s3Error(status)
		case retryable(status):
			lastErr = s3Error(status)
		default:
			return "", s3Error(status)
		}
	}
	return "", lastErr
}

// present confirms the object under a blob's name holds that blob.
func (s *S3) present(ctx context.Context, group, name string) (string, error) {
	if _, err := s.Get(ctx, group, name); err != nil {
		return "", err
	}
	return name, nil
}

type s3Listing struct {
	XMLName  xml.Name `xml:"ListBucketResult"`
	Contents []struct {
		Key string `xml:"Key"`
	} `xml:"Contents"`
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
}

// List returns every blob of the group: a bucket lists by name, not by arrival, so it has no cursor. With a
// Resume, a listing a 429 cut short goes on from the refused page; such a listing only fills a cache (see
// FreshLister).
func (s *S3) List(ctx context.Context, group, _ string) ([]string, string, error) {
	names, err := s.list(ctx, group, true)
	return names, "", err
}

// ListFresh lists every name from the first page, leaving any carried-over listing as it is.
func (s *S3) ListFresh(ctx context.Context, group string) ([]string, error) {
	return s.list(ctx, group, false)
}

// ListedFresh reports whether the last List started from the first page.
func (s *S3) ListedFresh() bool { return !s.resumed.Load() }

func (s *S3) list(ctx context.Context, group string, resume bool) ([]string, error) {
	if !ValidName(group) {
		return nil, ErrBadName
	}
	prefix := s.key(group, "") + "/"
	var token string
	var names []string
	if resume {
		token, names = s.resume.take(group)
		s.resumed.Store(token != "")
	}
	carried := token != ""
	for range maxListPages {
		q := map[string]string{"list-type": "2", "prefix": prefix, "encoding-type": "url"}
		if token != "" {
			q["continuation-token"] = token
		}
		status, data, err := s.do(ctx, http.MethodGet, s.target("", awsQuery(q)), nil, 16<<20, nil)
		if err != nil {
			if resume && errors.Is(err, ErrBusy) && token != "" {
				s.resume.keep(group, token, names)
			}
			return nil, err
		}
		if carried && status == http.StatusBadRequest { // the bucket no longer takes the carried token: start over
			s.resume.keep("", "", nil)
			s.resumed.Store(false)
			token, names, carried = "", nil, false
			continue
		}
		carried = false
		if status != http.StatusOK {
			return nil, s3Error(status)
		}
		var page s3Listing
		if err := xml.Unmarshal(data, &page); err != nil {
			return nil, errors.New("mailbox: a malformed bucket listing")
		}
		for _, c := range page.Contents {
			key, err := url.QueryUnescape(c.Key)
			if err != nil {
				return nil, errors.New("mailbox: a malformed bucket listing")
			}
			if name := strings.TrimPrefix(key, prefix); ValidName(name) {
				names = append(names, name)
			}
		}
		if !page.IsTruncated {
			if resume {
				s.resume.keep("", "", nil)
			}
			slices.Sort(names)
			return slices.Compact(names), nil
		}
		if page.NextContinuationToken == "" {
			return nil, errors.New("mailbox: the bucket cut its listing short without saying where it goes on")
		}
		token = page.NextContinuationToken
	}
	return nil, errors.New("mailbox: the bucket listing did not end")
}

func (s *S3) Get(ctx context.Context, group, name string) ([]byte, error) {
	if !ValidName(group) || !ValidName(name) {
		return nil, ErrBadName
	}
	status, data, err := s.do(ctx, http.MethodGet, s.target(s.key(group, name), ""), nil, MaxBlob+1, nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, s3Error(status)
	}
	if len(data) > MaxBlob || Name(data) != name {
		return nil, ErrCorrupt
	}
	return data, nil
}

type s3Versions struct {
	XMLName  xml.Name    `xml:"ListVersionsResult"`
	Versions []s3Version `xml:"Version"`
	Markers  []s3Version `xml:"DeleteMarker"`
	// IsTruncated with the markers says where the next page starts.
	IsTruncated         bool   `xml:"IsTruncated"`
	NextKeyMarker       string `xml:"NextKeyMarker"`
	NextVersionIDMarker string `xml:"NextVersionIdMarker"`
}

type s3Version struct {
	Key       string `xml:"Key"`
	VersionID string `xml:"VersionId"`
}

// DeleteGroup deletes every object of the group with every version of it, so a versioned bucket keeps
// nothing of a group no device should ever read; deleting by version leaves no delete marker behind.
// Where the bucket refuses version listing, the objects are deleted and ErrOldVersionsRemain says so.
func (s *S3) DeleteGroup(ctx context.Context, group string) error {
	versions, err := s.versions(ctx, group)
	if errors.Is(err, ErrDenied) || errors.Is(err, errNoVersionAPI) {
		if err := s.deleteCurrent(ctx, group); err != nil {
			return err
		}
		return ErrOldVersionsRemain
	}
	if err != nil {
		return err
	}
	for _, v := range versions {
		q := ""
		if v.VersionID != "" {
			q = awsQuery(map[string]string{"versionId": v.VersionID})
		}
		status, _, err := s.do(ctx, http.MethodDelete, s.target(v.Key, q), nil, 4<<10, nil)
		if err != nil {
			return err
		}
		switch status {
		case http.StatusNoContent, http.StatusOK, http.StatusNotFound:
		case http.StatusForbidden: // versions this device may not delete: the current objects go all the same
			if err := s.deleteCurrent(ctx, group); err != nil {
				return err
			}
			return ErrOldVersionsRemain
		default:
			return s3Error(status)
		}
	}
	return nil
}

var errNoVersionAPI = errors.New("mailbox: the bucket lists no versions")

// versions lists every version and delete marker under the group's prefix.
func (s *S3) versions(ctx context.Context, group string) ([]s3Version, error) {
	prefix := s.key(group, "") + "/"
	var out []s3Version
	keyMarker, versionMarker := "", ""
	for range maxListPages {
		q := map[string]string{"versions": "", "prefix": prefix, "encoding-type": "url"}
		if keyMarker != "" {
			q["key-marker"], q["version-id-marker"] = keyMarker, versionMarker
		}
		status, data, err := s.do(ctx, http.MethodGet, s.target("", awsQuery(q)), nil, 16<<20, nil)
		if err != nil {
			return nil, err
		}
		if status == http.StatusNotImplemented || status == http.StatusBadRequest {
			return nil, errNoVersionAPI
		}
		if status != http.StatusOK {
			return nil, s3Error(status)
		}
		var page s3Versions
		if err := xml.Unmarshal(data, &page); err != nil {
			return nil, errors.New("mailbox: a malformed version listing")
		}
		for _, v := range append(page.Versions, page.Markers...) {
			key, err := url.QueryUnescape(v.Key)
			if err != nil || !strings.HasPrefix(key, prefix) {
				return nil, errors.New("mailbox: a malformed version listing")
			}
			out = append(out, s3Version{Key: key, VersionID: v.VersionID})
		}
		if !page.IsTruncated {
			return out, nil
		}
		if page.NextKeyMarker == "" {
			return nil, errors.New("mailbox: the bucket cut its version listing short without saying where it goes on")
		}
		// With encoding-type=url the markers come encoded too: decoded once here, encoded once when sent.
		if keyMarker, err = url.QueryUnescape(page.NextKeyMarker); err != nil { // keys come encoded, version ids never
			return nil, errors.New("mailbox: a malformed version listing")
		}
		versionMarker = page.NextVersionIDMarker
	}
	return nil, errors.New("mailbox: the version listing did not end")
}

func (s *S3) deleteCurrent(ctx context.Context, group string) error {
	names, _, err := s.List(ctx, group, "")
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := s.deleteObject(ctx, s.target(s.key(group, n), "")); err != nil {
			return err
		}
	}
	return nil
}

// deleteObject deletes an object, asking before every attempt whether it is still there: on a versioned
// bucket each delete adds a marker, so a retry after a lost answer must not delete again.
func (s *S3) deleteObject(ctx context.Context, target *url.URL) error {
	var lastErr error
	for attempt := range remoteAttempts {
		if attempt > 0 {
			if err := pause(ctx, time.Duration(100<<attempt)*time.Millisecond); err != nil {
				return err
			}
		}
		status, _, err := s.once(ctx, http.MethodHead, target, nil, 0, nil)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				if err := waitOutBusy(ctx, err); err != nil {
					return err
				}
			}
			lastErr = err
			continue
		case status == http.StatusNotFound:
			return nil
		case status != http.StatusOK:
			lastErr = s3Error(status)
			continue
		}
		status, _, err = s.once(ctx, http.MethodDelete, target, nil, 4<<10, nil)
		switch {
		case err != nil:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				return err
			}
			lastErr = err
		case status == http.StatusNoContent || status == http.StatusOK || status == http.StatusNotFound:
			return nil
		case retryable(status):
			lastErr = s3Error(status)
		default:
			return s3Error(status)
		}
	}
	return lastErr
}

// s3Error never repeats the response: an S3 error body can echo the access key and what was signed.
func s3Error(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return ErrDenied
	case http.StatusNotFound:
		return ErrNotFound
	case http.StatusRequestEntityTooLarge:
		return ErrTooLarge
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return ErrBusy
	}
	if status >= 500 {
		return fmt.Errorf("%w: the bucket answered HTTP %d", ErrUpstream, status)
	}
	return fmt.Errorf("mailbox: the bucket answered HTTP %d", status)
}

// do sends a request, again on a network error or a 5xx, signed afresh each time; a put does its own retries.
func (s *S3) do(ctx context.Context, method string, u *url.URL, body []byte, limit int64, extra http.Header) (int, []byte, error) {
	var lastErr error
	for attempt := range remoteAttempts {
		if attempt > 0 {
			if err := pause(ctx, time.Duration(100<<attempt)*time.Millisecond); err != nil {
				return 0, nil, err
			}
		}
		status, data, err := s.once(ctx, method, u, body, limit, extra)
		if err != nil {
			if ctx.Err() != nil {
				return 0, nil, ctx.Err()
			}
			if errors.Is(err, ErrBusy) {
				return 0, nil, err
			}
			lastErr = err
			continue
		}
		if retryable(status) {
			lastErr = s3Error(status)
			continue
		}
		return status, data, nil
	}
	return 0, nil, lastErr
}

// once sends one signed request.
func (s *S3) once(ctx context.Context, method string, u *url.URL, body []byte, limit int64, extra http.Header) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return 0, nil, err
	}
	req.URL = u
	nonReplayable(req, body)
	for k, vs := range extra {
		req.Header[k] = vs
	}
	SignS3Request(req, BodyHash(body), s.creds, s.loc.Region, s.now())
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, transportError(err)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		_ = resp.Body.Close() // its headers say it all; a body that stalls must not hold the answer
		return 0, nil, busyFrom(resp.Header, s.now())
	}
	if resp.StatusCode >= 400 {
		_ = resp.Body.Close() // an error is judged on its status alone, and its body can echo the request
		return resp.StatusCode, nil, nil
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, limit))
	_ = resp.Body.Close()
	if err != nil {
		return 0, nil, transportError(err)
	}
	return resp.StatusCode, data, nil
}

// SignS3Request signs req with AWS Signature Version 4 for S3: every header req carries is signed, with
// the host, the payload hash and the time.
func SignS3Request(req *http.Request, payloadHash string, creds S3Credentials, region string, at time.Time) {
	at = at.UTC()
	stamp := at.Format("20060102T150405Z")
	day := at.Format("20060102")
	req.Header.Set("X-Amz-Date", stamp)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)
	if creds.SessionToken != "" {
		req.Header.Set("X-Amz-Security-Token", creds.SessionToken)
	}
	req.Header.Del("Authorization")
	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	values := map[string]string{"host": host}
	for k, vs := range req.Header {
		values[strings.ToLower(k)] = strings.TrimSpace(strings.Join(vs, ","))
	}
	names := make([]string, 0, len(values))
	for k := range values {
		names = append(names, k)
	}
	sort.Strings(names)
	var canonicalHeaders strings.Builder
	for _, k := range names {
		canonicalHeaders.WriteString(k + ":" + values[k] + "\n")
	}
	signed := strings.Join(names, ";")
	query := map[string]string{}
	for k, vs := range req.URL.Query() {
		if len(vs) > 0 {
			query[k] = vs[0]
		}
	}
	canonical := strings.Join([]string{req.Method, awsPath(req.URL.Path), awsQuery(query), canonicalHeaders.String(), signed, payloadHash}, "\n")
	scope := day + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + stamp + "\n" + scope + "\n" + BodyHash([]byte(canonical))
	key := []byte("AWS4" + creds.SecretAccessKey)
	for _, part := range []string{day, region, "s3", "aws4_request"} {
		key = hmacSum(key, part)
	}
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+creds.AccessKeyID+"/"+scope+
		",SignedHeaders="+signed+",Signature="+hex.EncodeToString(hmacSum(key, toSign)))
}

func hmacSum(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// awsEscape is SigV4's URI encoding: every byte but the unreserved ones as %XX.
func awsEscape(s string, keepSlash bool) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch {
		case 'A' <= c && c <= 'Z', 'a' <= c && c <= 'z', '0' <= c && c <= '9', c == '-', c == '_', c == '.', c == '~':
			b.WriteByte(c)
		case c == '/' && keepSlash:
			b.WriteByte(c)
		default:
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}

func awsPath(path string) string {
	if path == "" {
		return "/"
	}
	return awsEscape(path, true)
}

func awsQuery(q map[string]string) string {
	pairs := make([]string, 0, len(q))
	for k, v := range q {
		pairs = append(pairs, awsEscape(k, false)+"="+awsEscape(v, false))
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

// S3ListResume keeps a listing a rate limit cut short, for a caller that lists one group again and again:
// the next listing goes on from the page that was refused instead of starting over.
type S3ListResume struct {
	mu    sync.Mutex
	group string
	token string
	names []string
	// pages counts the cut-short listings carried over in a row.
	pages int
}

func (r *S3ListResume) take(group string) (string, []string) {
	if r == nil {
		return "", nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.group != group {
		return "", nil
	}
	return r.token, slices.Clone(r.names)
}

func (r *S3ListResume) keep(group, token string, names []string) {
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if group == "" || token == "" {
		r.group, r.token, r.names, r.pages = "", "", nil, 0
		return
	}
	pages := 1
	if r.group == group && r.token != "" {
		pages = r.pages + 1
	}
	if len(names) > maxResumeNames || pages > maxResumePages { // too much to carry: the next listing starts over
		r.group, r.token, r.names, r.pages = "", "", nil, 0
		return
	}
	r.group, r.token, r.names, r.pages = group, token, slices.Clone(names), pages
}

// The most a cut-short listing carries over to the next: past it, the next listing starts over.
var (
	maxResumeNames = 100000
	maxResumePages = 64
)
