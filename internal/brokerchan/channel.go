package brokerchan

import (
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

const (
	requestDomain  = "addition-broker-request/v1"
	responseDomain = "addition-broker-response/v1"
	nonceSize      = 16
)

// The operations a client may ask for; the broker has no others.
const (
	OpStatus        = "status"
	OpLogout        = "logout"
	OpCall          = "call"
	OpAccountsList  = "accounts.list"
	OpAccountsShow  = "accounts.show"
	OpAccountsCheck = "accounts.check"
	OpSearch        = "search"
	OpDescribe      = "describe"
	// The connect operations are for a client whose grant includes connect.
	OpConnectStart    = "connect.start"
	OpConnectComplete = "connect.complete"
	OpConnectToken    = "connect.token"
)

// CallArgs are an `addition call`; Body is sent only when HasBody, and Save keeps the response for the client's -o file.
type CallArgs struct {
	App     string   `json:"app"`
	Account string   `json:"account,omitempty"`
	Method  string   `json:"method"`
	Path    string   `json:"path"`
	Query   []string `json:"query,omitempty"`
	Headers []string `json:"headers,omitempty"`
	Body    []byte   `json:"body,omitempty"`
	HasBody bool     `json:"has_body,omitempty"`
	Save    bool     `json:"save,omitempty"`
}

type RefArgs struct {
	Ref string `json:"ref"`
}

type CheckArgs struct {
	Refs []string `json:"refs,omitempty"`
	Live bool     `json:"live,omitempty"`
}

type SearchArgs struct {
	Query  string `json:"query,omitempty"`
	App    string `json:"app,omitempty"`
	Effect string `json:"effect,omitempty"`
	Limit  int    `json:"limit"`
}

type DescribeArgs struct {
	Op string `json:"op"`
}

// ConnectArgs are an `addition connect`: App, Alias and Method to start one or to connect Token, URL to complete one.
type ConnectArgs struct {
	App    string `json:"app,omitempty"`
	Alias  string `json:"alias,omitempty"`
	Method string `json:"method,omitempty"`
	URL    string `json:"url,omitempty"`
	Token  string `json:"token,omitempty"`
}

// Status is where a client stands and what it was granted, as app:alias.
type Status struct {
	State    string   `json:"state"`
	Accounts []string `json:"accounts"`
}

// Caller is what the client's addition observed about who ran the command; the broker can only take its word.
type Caller struct {
	Agent  string `json:"agent"`
	Cwd    string `json:"cwd"`
	Parent string `json:"parent"`
	PID    int    `json:"pid"`
}

// Request is the sealed part of a request.
type Request struct {
	V        int             `json:"v"`
	ReplyKey []byte          `json:"reply_key"`
	Op       string          `json:"op"`
	Args     json.RawMessage `json:"args,omitempty"`
	Caller   Caller          `json:"caller"`
}

// Failure is a command's error envelope and exit code.
type Failure struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Exit    int    `json:"exit"`
}

// File is a response body for the client's -o file.
type File struct {
	Status      int    `json:"status"`
	ContentType string `json:"content_type"`
	Body        []byte `json:"body"`
}

// Response is the sealed answer: what the command printed on each stream, and how it ended.
type Response struct {
	V       int      `json:"v"`
	Stdout  []byte   `json:"stdout,omitempty"`
	Notices []byte   `json:"notices,omitempty"`
	Error   *Failure `json:"error,omitempty"`
	File    *File    `json:"file,omitempty"`
}

// Header is the part of a request in the clear, which the client signs.
type Header struct {
	V      int    `json:"v"`
	Broker string `json:"broker"`
	Client string `json:"client"`
	Date   int64  `json:"date"`
	Nonce  string `json:"nonce"`
	Body   string `json:"body"`
}

func (h Header) Verify(key ed25519.PublicKey, sig []byte) bool {
	return syncrypto.Verify(key, requestDomain, encode(h), sig)
}

// Hash names the request; its response is bound to it.
func (h Header) Hash() string { return syncrypto.Hash(requestDomain, encode(h)) }

// sealContext binds the sealed body to every header field but the body's own hash.
func (h Header) sealContext() []byte {
	h.Body = ""
	return slices.Concat([]byte(requestDomain+"\x00"), encode(h))
}

// BodyHash is hex(sha256(body)).
func BodyHash(body []byte) string {
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

// Sealed is a request ready to send, holding the one key its response opens with.
type Sealed struct {
	Header    Header
	Body      []byte
	Signature []byte
	reply     *ecdh.PrivateKey
}

// SealRequest seals and signs request for broker with a fresh nonce and reply key; random nil uses the system's.
func SealRequest(random io.Reader, broker Identity, key ed25519.PrivateKey, at time.Time, request Request) (*Sealed, error) {
	random = orSystem(random)
	fresh := make([]byte, nonceSize+keySize)
	if _, err := io.ReadFull(random, fresh); err != nil {
		return nil, err
	}
	reply, err := ecdh.X25519().NewPrivateKey(fresh[nonceSize:])
	if err != nil {
		return nil, err
	}
	to, err := ecdh.X25519().NewPublicKey(broker.Exchange)
	if err != nil {
		return nil, err
	}
	header := Header{V: 1, Broker: broker.Fingerprint(), Client: ClientID(key.Public().(ed25519.PublicKey)),
		Date: at.UnixMilli(), Nonce: hex.EncodeToString(fresh[:nonceSize])}
	request.V, request.ReplyKey = 1, reply.PublicKey().Bytes()
	plain, err := json.Marshal(request)
	if err != nil {
		return nil, err
	}
	body, err := syncrypto.Seal(random, to, plain, header.sealContext())
	if err != nil {
		return nil, err
	}
	header.Body = BodyHash(body)
	return &Sealed{Header: header, Body: body, Signature: syncrypto.Sign(key, requestDomain, encode(header)), reply: reply}, nil
}

// OpenRequest opens a request sealed to the broker under header; the caller has checked its signature.
func OpenRequest(keys Keys, header Header, body []byte) (Request, error) {
	var r Request
	plain, err := syncrypto.Open(keys.Exchange, body, header.sealContext())
	if err != nil {
		return r, err
	}
	if err := decodeStrict(plain, &r); err != nil || r.V != 1 || len(r.ReplyKey) != keySize {
		return r, syncrypto.ErrOpen
	}
	return r, nil
}

func responseContext(requestHash string) []byte { return []byte(responseDomain + "\x00" + requestHash) }

func responseMessage(requestHash string, body []byte) []byte {
	return []byte(requestHash + "\x00" + BodyHash(body))
}

// SealResponse seals response to the request's reply key and signs it for that request.
func (k Keys) SealResponse(random io.Reader, requestHash string, replyKey []byte, response Response) (body, sig []byte, err error) {
	to, err := ecdh.X25519().NewPublicKey(replyKey)
	if err != nil {
		return nil, nil, err
	}
	response.V = 1
	plain, err := json.Marshal(response)
	if err != nil {
		return nil, nil, err
	}
	if body, err = syncrypto.Seal(orSystem(random), to, plain, responseContext(requestHash)); err != nil {
		return nil, nil, err
	}
	return body, syncrypto.Sign(k.Signing, responseDomain, responseMessage(requestHash, body)), nil
}

// OpenResponse opens the answer the pinned broker made to this request.
func (s *Sealed) OpenResponse(broker Identity, body, sig []byte) (Response, error) {
	var r Response
	hash := s.Header.Hash()
	if !syncrypto.Verify(broker.Signing, responseDomain, responseMessage(hash, body), sig) {
		return r, ErrResponse
	}
	plain, err := syncrypto.Open(s.reply, body, responseContext(hash))
	if err != nil {
		return r, ErrResponse
	}
	if err := decodeStrict(plain, &r); err != nil || r.V != 1 {
		return Response{}, ErrResponse
	}
	return r, nil
}
