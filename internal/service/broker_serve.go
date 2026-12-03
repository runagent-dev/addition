package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

// Refusals of the device listener that are made before anything is sealed.
var (
	ErrBrokerDenied     = errors.New("denied")
	ErrBrokerInviteUsed = errors.New("invite used")
)

var errBrokerStorage = errors.New("the broker's own storage failed")

const (
	// nonceRetention is how long an accepted nonce is kept: past it the date window refuses the request itself.
	nonceRetention = 2 * brokerchan.Window
)

// Broker answers the device listener from one vault. It never prompts, opens a browser or writes a local file.
type Broker struct {
	s     *Service
	store *vault.Store
	keys  brokerchan.Keys
}

// OpenBroker opens the broker over a vault PrepareBroker has set up.
func (s *Service) OpenBroker(ctx context.Context) (*Broker, error) {
	d := s.d
	d.Prompter, d.Terminal, d.OpenBrowser, d.OpenPage, d.Caller = nil, nil, nil, nil, nil
	d.LocalFiles, d.ReadOnly = false, false
	inner := New(d)
	st, err := inner.openVault(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := brokerKeys(ctx, st)
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	return &Broker{s: inner, store: st, keys: keys}, nil
}

func (b *Broker) Close() {
	_ = b.store.Close()
	b.s.Close()
}

func (b *Broker) Identity() brokerchan.Identity { return b.keys.Identity() }

// Pair takes the one pairing request an invite allows: the client is stored pending until a person confirms it.
func (b *Broker) Pair(ctx context.Context, body []byte) (reply, signature []byte, err error) {
	request, err := brokerchan.ParsePairRequest(body)
	if err != nil {
		return nil, nil, ErrBrokerDenied
	}
	id, hash := brokerchan.ClientID(request.Key), brokerchan.BodyHash(body)
	err = b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		invite, found, err := readRecord[inviteRecord](ctx, tx, vault.BrokerInvite, request.Invite)
		if err != nil {
			return err
		}
		if !found || !b.s.now().Before(invite.Expires) || !request.Verify(b.Identity().Fingerprint(), invite.MACKey) {
			return ErrBrokerDenied
		}
		if invite.Request != "" {
			if invite.Request != hash {
				return ErrBrokerInviteUsed
			}
			return nil
		}
		_, taken, err := readRecord[clientRecord](ctx, tx, vault.BrokerClient, id)
		switch {
		case err != nil:
			return err
		case taken:
			return ErrBrokerDenied
		}
		if err := b.roomForClient(ctx, tx); err != nil {
			return err
		}
		client := clientRecord{ID: id, Serial: newSerial(), Name: defaultName(invite.Name, id), Key: request.Key, Accounts: invite.Accounts,
			Connect: invite.Connect, ConnectNew: invite.ConnectNew,
			Pending: true, Invite: invite.ID, CreatedAt: b.s.now().UTC(), ExpiresAt: invite.Expires}
		if err := writeRecord(ctx, tx, vault.BrokerClient, id, client); err != nil {
			return err
		}
		invite.Request, invite.Client = hash, id
		return writeRecord(ctx, tx, vault.BrokerInvite, invite.ID, invite)
	})
	if err != nil {
		return nil, nil, err
	}
	reply, signature = b.keys.SignPairReply(body, brokerchan.PairReply{V: 1, State: brokerchan.StatePending, Client: id})
	return reply, signature, nil
}

// roomForClient refuses a pairing past the client limit: invites outstanding together may outnumber the places left.
func (b *Broker) roomForClient(ctx context.Context, tx *vault.Tx) error {
	if err := dropLapsed(ctx, tx, b.s.now()); err != nil {
		return err
	}
	clients, err := tx.BrokerKeys(ctx, vault.BrokerClient)
	if err == nil && len(clients) >= maxBrokerClients {
		err = ErrBrokerDenied
	}
	return err
}

// BrokerAccess is a request whose headers were accepted; its body is not read yet.
type BrokerAccess struct {
	Header brokerchan.Header
	// admitted is the grant the headers were accepted under; no later one serves this request.
	admitted clientRecord
}

// Authorize judges a request on its headers alone: a known client's signature, a date inside the window and a
// nonce not seen.
func (b *Broker) Authorize(ctx context.Context, header brokerchan.Header, signature []byte) (*BrokerAccess, error) {
	header.V, header.Broker = 1, b.Identity().Fingerprint()
	client, found, err := readRecord[clientRecord](ctx, b.store, vault.BrokerClient, header.Client)
	if err != nil {
		return nil, err
	}
	now, date := b.s.now(), time.UnixMilli(header.Date)
	if !found || len(client.Key) != ed25519.PublicKeySize || !header.Verify(client.Key, signature) ||
		date.Before(now.Add(-brokerchan.Window)) || date.After(now.Add(brokerchan.Window)) || client.expired(now) {
		return nil, ErrBrokerDenied
	}
	fresh, err := b.store.NonceFresh(ctx, client.ID, header.Nonce, date)
	switch {
	case err != nil:
		return nil, err
	case !fresh:
		return nil, ErrBrokerDenied
	}
	return &BrokerAccess{Header: header, admitted: client}, nil
}

// Execute opens an authorized request, spends its nonce, runs it and seals the answer.
func (b *Broker) Execute(ctx context.Context, access *BrokerAccess, body []byte) (sealed, signature []byte, err error) {
	if brokerchan.BodyHash(body) != access.Header.Body {
		return nil, nil, ErrBrokerDenied
	}
	request, err := brokerchan.OpenRequest(b.keys, access.Header, body)
	if err != nil {
		return nil, nil, ErrBrokerDenied
	}
	client, err := b.spend(ctx, access, request.Op)
	if err != nil {
		return nil, nil, err
	}
	var response brokerchan.Response
	if request.Op == brokerchan.OpLogout {
		err = b.end(ctx, client)
	} else {
		response, err = b.perform(ctx, client, request)
	}
	if err != nil {
		return nil, nil, err
	}
	return b.keys.SealResponse(nil, access.Header.Hash(), request.ReplyKey, response)
}

// perform runs an operation; a client removed or expired while it ran gets nothing of it.
func (b *Broker) perform(ctx context.Context, client clientRecord, request brokerchan.Request) (brokerchan.Response, error) {
	one := b.forRequest()
	defer one.s.Close()
	response := one.run(ctx, client, request)
	one.addSyncNotice(ctx, request.Op, &response)
	if f := response.Error; f != nil && storageFailure(f.Code) {
		return response, errBrokerStorage
	}
	_, err := b.current(context.WithoutCancel(ctx), b.store, client)
	return response, err
}

// end removes the grant the request came under, and never a later one of the same key.
func (b *Broker) end(ctx context.Context, admitted clientRecord) error {
	return b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		client, err := b.current(ctx, tx, admitted)
		if err != nil {
			return err
		}
		return removeClient(ctx, tx, client)
	})
}

// current reads the admitted grant as it is now, refusing once it was removed or its time is over. Pairing the
// same key again makes another grant.
func (b *Broker) current(ctx context.Context, r BrokerReader, admitted clientRecord) (clientRecord, error) {
	client, found, err := readRecord[clientRecord](ctx, r, vault.BrokerClient, admitted.ID)
	if err == nil && (!found || client.Serial != admitted.Serial || client.expired(b.s.now())) {
		err = ErrBrokerDenied
	}
	return client, err
}

// storageFailure reports an error code that says the broker's own vault failed, not the request. A name the vault
// would not take is the request's.
func storageFailure(code string) bool {
	if code == "invalid-account" {
		return false
	}
	return code == "vault" || code == "vault-busy" || code == "internal" ||
		slices.ContainsFunc(vaultErrorCodes, func(c vaultErrorCode) bool { return c.code == code })
}

// forRequest is b with a service of its own, so one request's sync outcome is never another's.
func (b *Broker) forRequest() *Broker { return &Broker{s: New(b.s.d), store: b.store, keys: b.keys} }

// syncingOps are the operations whose local commands sync and warn about it.
var syncingOps = map[string]bool{
	brokerchan.OpCall: true, brokerchan.OpAccountsList: true, brokerchan.OpAccountsShow: true, brokerchan.OpAccountsCheck: true,
	brokerchan.OpConnectStart: true, brokerchan.OpConnectComplete: true, brokerchan.OpConnectToken: true,
}

// syncNotices word a local command's warnings for a client, with nothing of the broker's own in them.
var syncNotices = map[string]string{
	"sync-pending":     "changes may exist only on the broker until a push to its sync mailbox succeeds",
	"sync-unavailable": "the broker could not reach its sync mailbox in time, so it used its own copy",
}

// addSyncNotice uploads what the operation changed, as a command does, and passes on what it would warn of.
func (b *Broker) addSyncNotice(ctx context.Context, op string, response *brokerchan.Response) {
	if !syncingOps[op] {
		return
	}
	code, _ := b.s.SyncNotice(ctx)
	if code == "" {
		return
	}
	line := bytes.NewBuffer(response.Notices)
	if writeJSON(line, map[string]map[string]string{"notice": {"code": code, "message": syncNotices[code]}}) == nil {
		response.Notices = line.Bytes()
	}
}

// spend records the nonce, checks the grant again and uses up a single-use identity, in one transaction.
// logout costs nothing; it and status are all an unconfirmed client may do.
func (b *Broker) spend(ctx context.Context, access *BrokerAccess, op string) (clientRecord, error) {
	var client clientRecord
	header := access.Header
	err := b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		fresh, err := tx.SpendNonce(ctx, header.Client, header.Nonce, time.UnixMilli(header.Date), b.s.now().Add(-nonceRetention))
		switch {
		case err != nil:
			return err
		case !fresh:
			return ErrBrokerDenied
		}
		if client, err = b.current(ctx, tx, access.admitted); err != nil {
			return err
		}
		switch {
		case op == brokerchan.OpLogout || client.Pending && op == brokerchan.OpStatus:
			return nil
		case client.Pending || client.SingleUse && client.Used:
			return ErrBrokerDenied
		case !client.SingleUse:
			return nil
		}
		client.Used = true
		return writeRecord(ctx, tx, vault.BrokerClient, client.ID, client)
	})
	return client, err
}

var errClientGone = remoteDenied()

// live is current for a command, in its own errors.
func (b *Broker) live(admitted clientRecord) func(context.Context, BrokerReader) error {
	return func(ctx context.Context, r BrokerReader) error {
		switch _, err := b.current(ctx, r, admitted); {
		case errors.Is(err, ErrBrokerDenied):
			return errClientGone
		case err != nil:
			return vaultError(err)
		}
		return nil
	}
}

func (b *Broker) grant(client clientRecord) *Grant {
	return &Grant{Client: LoggedClient{ID: client.ID, Name: client.Name}, Accounts: client.Accounts, Live: b.live(client)}
}

// The longest arguments a client may send: all are far past any real one, and a refused call is logged.
const (
	maxArgumentName = 256
	maxArgumentText = 16 << 10
	maxArgumentList = 64 << 10
	maxSearchText   = 1 << 10
)

var errLongArgument = &Error{Code: "bad-request", Exit: ExitUsage, Message: "an argument is longer than a broker takes"}

type bounded interface{ tooLong() bool }

// argumentList refuses an over-long list by its spelling, before any of it is decoded.
type argumentList []string

func (l *argumentList) UnmarshalJSON(data []byte) error {
	// JSON spells one byte with at most six.
	if len(data) > 6*maxArgumentList+2 {
		return errLongArgument
	}
	return json.Unmarshal(data, (*[]string)(l))
}

type callArgs struct {
	brokerchan.CallArgs
	Query   argumentList `json:"query,omitempty"`
	Headers argumentList `json:"headers,omitempty"`
}

func (a *callArgs) tooLong() bool {
	list := 0
	for _, values := range []argumentList{a.Query, a.Headers} {
		for _, v := range values {
			if len(v) > maxArgumentText {
				return true
			}
			list += len(v) + 1
		}
	}
	return list > maxArgumentList || len(a.Path) > maxArgumentText ||
		max(len(a.App), len(a.Account), len(a.Method)) > maxArgumentName
}

type refArgs struct{ brokerchan.RefArgs }

func (a *refArgs) tooLong() bool { return len(a.Ref) > maxArgumentName }

type checkArgs struct {
	brokerchan.CheckArgs
	Refs argumentList `json:"refs,omitempty"`
}

// tooLong also keeps `accounts check` to the one account the command takes.
func (a *checkArgs) tooLong() bool {
	return len(a.Refs) > 1 || len(a.Refs) == 1 && len(a.Refs[0]) > maxArgumentName
}

type searchArgs struct{ brokerchan.SearchArgs }

func (a *searchArgs) tooLong() bool {
	return len(a.Query) > maxSearchText || max(len(a.App), len(a.Effect)) > maxArgumentName
}

type describeArgs struct{ brokerchan.DescribeArgs }

func (a *describeArgs) tooLong() bool { return len(a.Op) > maxArgumentName }

type connectArgs struct{ brokerchan.ConnectArgs }

func (a *connectArgs) tooLong() bool {
	return max(len(a.App), len(a.Alias), len(a.Method)) > maxArgumentName || max(len(a.URL), len(a.Token)) > maxArgumentText
}

// run does one listed operation besides logout; there is no other.
func (b *Broker) run(ctx context.Context, client clientRecord, request brokerchan.Request) brokerchan.Response {
	grant := b.grant(client)
	var value any
	var err error
	switch request.Op {
	case brokerchan.OpCall:
		return b.call(ctx, grant, request)
	case brokerchan.OpConnectStart, brokerchan.OpConnectComplete, brokerchan.OpConnectToken:
		return b.connect(ctx, client, request)
	case brokerchan.OpStatus:
		value, err = b.status(ctx, client)
	case brokerchan.OpAccountsList:
		value, err = b.s.ListGranted(ctx, grant)
	case brokerchan.OpAccountsShow:
		var args refArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.ShowGranted(ctx, grant, args.Ref)
		}
	case brokerchan.OpAccountsCheck:
		var args checkArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.CheckAccounts(ctx, CheckOptions{Refs: args.Refs, Live: args.Live, Grant: grant})
		}
	case brokerchan.OpSearch:
		var args searchArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.SearchGranted(ctx, grant, SearchOptions{Query: args.Query, App: args.App, Effect: args.Effect, Limit: args.Limit})
		}
	case brokerchan.OpDescribe:
		var args describeArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.DescribeGranted(ctx, grant, args.Op)
		}
	default:
		err = &Error{Code: "not-allowed", Exit: ExitPolicyDenied, Message: "a broker client may not do that"}
	}
	if err != nil {
		return brokerchan.Response{Error: failureFor(err)}
	}
	var stdout bytes.Buffer
	if err := writeJSON(&stdout, value); err != nil {
		return brokerchan.Response{Error: failureFor(err)}
	}
	return brokerchan.Response{Stdout: stdout.Bytes()}
}

// connect is `addition connect` for a client whose grant includes it.
func (b *Broker) connect(ctx context.Context, client clientRecord, request brokerchan.Request) brokerchan.Response {
	if !client.Connect {
		return brokerchan.Response{Error: failureFor(connectRefused(client.Name))}
	}
	var args connectArgs
	if err := decodeArgs(request.Args, &args); err != nil {
		return brokerchan.Response{Error: failureFor(err)}
	}
	delegate := &delegatedConnect{b: b, client: client}
	options := ConnectOptions{App: args.App, Alias: args.Alias, Method: args.Method, delegate: delegate}
	switch request.Op {
	case brokerchan.OpConnectStart:
		options.NoBrowser = true
		out, err := b.s.Connect(ctx, options)
		return printed(out.Pending, err)
	case brokerchan.OpConnectToken:
		options.Token = func(context.Context) (string, error) { return args.Token, nil }
		out, err := b.s.Connect(ctx, options)
		return printed(out.Result, err)
	}
	result, err := b.s.completeConnect(ctx, args.URL, delegate)
	return printed(result, err)
}

// printed is a command's answer: what it printed, if anything, and how it ended; a connect can do both.
func printed[T any](value *T, err error) brokerchan.Response {
	var response brokerchan.Response
	if value != nil {
		var stdout bytes.Buffer
		if writeErr := writeJSON(&stdout, value); writeErr != nil {
			return brokerchan.Response{Error: failureFor(writeErr)}
		}
		response.Stdout = stdout.Bytes()
	}
	if err != nil {
		response.Error = failureFor(err)
	}
	return response
}

func decodeArgs(raw json.RawMessage, args bounded) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(args); err != nil {
		if errors.Is(err, errLongArgument) {
			return errLongArgument
		}
		return usageError("the request's arguments are not understood; is the client newer than the broker?")
	}
	if args.tooLong() {
		return errLongArgument
	}
	return nil
}

func (b *Broker) status(ctx context.Context, client clientRecord) (brokerchan.Status, error) {
	if client.Pending {
		return brokerchan.Status{State: brokerchan.StatePending, Accounts: []string{}}, nil
	}
	names, err := accountNames(ctx, b.store, client.Accounts)
	if err != nil {
		return brokerchan.Status{}, err
	}
	return brokerchan.Status{State: brokerchan.StateActive, Accounts: grantedNames(client.Accounts, names)}, nil
}

// call is `addition call` for a client: the same engine and call log, its output held for sealing.
func (b *Broker) call(ctx context.Context, grant *Grant, request brokerchan.Request) brokerchan.Response {
	var args callArgs
	if err := decodeArgs(request.Args, &args); err != nil {
		return b.refuseArguments(ctx, grant, request.Caller, err)
	}
	var notices bytes.Buffer
	forward := &Forward{Save: args.Save}
	options := CallOptions{
		App: args.App, Account: args.Account, Method: args.Method, Path: args.Path, Query: args.Query, Headers: args.Headers,
		Grant: grant, Forward: forward, Notices: &notices, Caller: reportedCaller(request.Caller),
	}
	if args.HasBody {
		options.Body = func(context.Context, int64) ([]byte, error) { return capBody(args.Body, brokerchan.MaxCallBody) }
	}
	saved, err := b.s.Call(ctx, options, nil)
	response := brokerchan.Response{Stdout: forward.Stdout(), Notices: notices.Bytes()}
	if err != nil {
		response.Error = failureFor(err)
	} else if saved != nil {
		response.File = forward.File
	}
	return response
}

// refuseArguments logs a call whose arguments were not taken, keeping none of them.
func (b *Broker) refuseArguments(ctx context.Context, grant *Grant, caller brokerchan.Caller, err error) brokerchan.Response {
	var notices bytes.Buffer
	b.s.refuseUnsent(ctx, CallOptions{Grant: grant, Notices: &notices}, callRequest{grant: grant, caller: reportedCaller(caller)}, err)
	return brokerchan.Response{Notices: notices.Bytes(), Error: failureFor(err)}
}

// reportedCaller is what the client says about who ran it; the log scrubs and bounds it like any caller.
// A field longer than any real one is dropped whole, since a cut could leave the start of a secret.
func reportedCaller(c brokerchan.Caller) *Caller {
	bound := func(field string) string {
		if len(field) > maxArgumentText {
			return ""
		}
		return field
	}
	return &Caller{ClaimedAgent: bound(c.Agent), Cwd: bound(c.Cwd), ParentProcess: bound(c.Parent), ParentPID: c.PID}
}

// passedOn are the errors whose text is the same on the broker as it would be on the client's own machine and
// names nothing outside the grant. Any other could name a path or another record, so its text is replaced.
var passedOn = map[string]bool{
	"usage": true, "bad-method": true, "bad-path": true, "bad-query": true, "bad-header": true, "forbidden-header": true,
	"bad-data": true, "bad-request": true, "bad-provider": true, "body-too-large": true, "host-not-allowed": true,
	"path-not-allowed": true, "unknown-provider": true, "not-an-app": true, "not-identity-root": true, "not-granted": true,
	"account-required": true, "account-changed": true, "alias-conflict": true, "needs-reauth": true, "client-changed": true,
	"refresh-owned-elsewhere": true, "no-refresh-token": true, "not-connected": true,
	"revocation-in-progress": true, "refresh-rejected": true, "network": true, "upstream-error": true,
	"unsupported-encoding": true, "binary-response": true, "credential-echo": true, "response-too-large": true,
	"interrupted": true, "log-tampered": true, "unknown-operation": true,
	"remote-denied": true, "not-allowed": true,
	"method-not-supported": true, "invalid-account": true, "identity-not-allowed": true, "grant-full": true,
	"redirect-mismatch": true, "bad-redirect": true, "state-mismatch": true, "unknown-state": true,
	"authorization-expired": true, "authorization-in-progress": true, "authorization-error": true, "access-denied": true,
	"token-exchange-rejected": true, "identity-rejected": true, "invalid-token": true, "token-prefix-mismatch": true,
	"bad-token": true, "empty-token": true, "identity-mismatch": true, "stale-authorization": true, "scopes-not-granted": true,
}

// reworded are errors whose local text names a command the client cannot run.
var reworded = map[string]string{
	"no-oauth-client": "the broker has no OAuth client for this app; add one on the broker with `addition client add`",
	"log-unavailable": "the broker could not record the call in its log, so it was not sent; check the log on the broker",
}

func failureFor(err error) *brokerchan.Failure {
	typed, ok := errors.AsType[*Error](err)
	if !ok {
		typed = &Error{Code: "internal", Exit: ExitInternal}
	}
	message, ok := reworded[typed.Code]
	switch {
	case ok:
	case passedOn[typed.Code]:
		message = typed.Message
	default:
		message = "the broker could not do this (" + typed.Code + "); check it on the broker"
	}
	return &brokerchan.Failure{Code: typed.Code, Message: message, Exit: typed.Exit}
}
