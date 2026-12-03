package service

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

// Refusals of the device listener that are made before anything is sealed.
var (
	ErrBrokerDenied     = errors.New("denied")
	ErrBrokerInviteUsed = errors.New("invite used")
)

const (
	maxCwd    = 4096
	maxParent = 256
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
		if _, taken, err := readRecord[clientRecord](ctx, tx, vault.BrokerClient, id); err != nil || taken {
			return errors.Join(err, ErrBrokerDenied)
		}
		client := clientRecord{ID: id, Name: defaultName(invite.Name, id), Key: request.Key, Accounts: invite.Accounts,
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

// BrokerAccess is a request whose headers were accepted; its body is not read yet.
type BrokerAccess struct {
	Header brokerchan.Header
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
	if err != nil || !fresh {
		return nil, errors.Join(err, ErrBrokerDenied)
	}
	return &BrokerAccess{Header: header}, nil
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
	client, err := b.spend(ctx, access.Header, request.Op)
	if err != nil {
		return nil, nil, err
	}
	response := b.run(ctx, client, request)
	// A client removed while its operation ran gets nothing of it.
	if request.Op != brokerchan.OpLogout && b.live(client.ID)(context.WithoutCancel(ctx), b.store) != nil {
		return nil, nil, ErrBrokerDenied
	}
	return b.keys.SealResponse(nil, access.Header.Hash(), request.ReplyKey, response)
}

// spend records the nonce, checks the client again and uses up a single-use identity, in one transaction.
// status and logout cost nothing and are all an unconfirmed client may do.
func (b *Broker) spend(ctx context.Context, header brokerchan.Header, op string) (clientRecord, error) {
	var client clientRecord
	err := b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		fresh, err := tx.SpendNonce(ctx, header.Client, header.Nonce, time.UnixMilli(header.Date), b.s.now().Add(-nonceRetention))
		if err != nil || !fresh {
			return errors.Join(err, ErrBrokerDenied)
		}
		var found bool
		client, found, err = readRecord[clientRecord](ctx, tx, vault.BrokerClient, header.Client)
		if err != nil || !found || client.expired(b.s.now()) {
			return errors.Join(err, ErrBrokerDenied)
		}
		if op == brokerchan.OpStatus || op == brokerchan.OpLogout {
			return nil
		}
		if client.Pending || client.SingleUse && client.Used {
			return ErrBrokerDenied
		}
		if !client.SingleUse {
			return nil
		}
		client.Used = true
		return writeRecord(ctx, tx, vault.BrokerClient, client.ID, client)
	})
	return client, err
}

// live fails once the client was removed.
func (b *Broker) live(id string) func(context.Context, BrokerReader) error {
	return func(ctx context.Context, r BrokerReader) error {
		_, found, err := r.BrokerValue(ctx, vault.BrokerClient, id)
		if err != nil {
			return vaultError(err)
		}
		if !found {
			return remoteDenied()
		}
		return nil
	}
}

func (b *Broker) grant(client clientRecord) *Grant {
	return &Grant{Client: LoggedClient{ID: client.ID, Name: client.Name}, Accounts: client.Accounts, Live: b.live(client.ID)}
}

// run does one listed operation; there is no other.
func (b *Broker) run(ctx context.Context, client clientRecord, request brokerchan.Request) brokerchan.Response {
	grant := b.grant(client)
	var value any
	var err error
	switch request.Op {
	case brokerchan.OpCall:
		return b.call(ctx, grant, request)
	case brokerchan.OpStatus:
		value, err = b.status(ctx, client)
	case brokerchan.OpLogout:
		err = txError(b.store.WithImmediateTx(ctx, func(tx *vault.Tx) error { return removeClient(ctx, tx, client) }))
	case brokerchan.OpAccountsList:
		value, err = b.s.ListGranted(ctx, grant)
	case brokerchan.OpAccountsShow:
		var args brokerchan.RefArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.ShowGranted(ctx, grant, args.Ref)
		}
	case brokerchan.OpAccountsCheck:
		var args brokerchan.CheckArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.CheckAccounts(ctx, CheckOptions{Refs: args.Refs, Live: args.Live, Grant: grant})
		}
	case brokerchan.OpSearch:
		var args brokerchan.SearchArgs
		if err = decodeArgs(request.Args, &args); err == nil {
			value, err = b.s.SearchGranted(ctx, grant, SearchOptions{Query: args.Query, App: args.App, Effect: args.Effect, Limit: args.Limit})
		}
	case brokerchan.OpDescribe:
		var args brokerchan.DescribeArgs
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
	if request.Op != brokerchan.OpLogout {
		if err := writeJSON(&stdout, value); err != nil {
			return brokerchan.Response{Error: failureFor(err)}
		}
	}
	return brokerchan.Response{Stdout: stdout.Bytes()}
}

func decodeArgs(raw json.RawMessage, args any) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(args); err != nil {
		return usageError("the request's arguments are not understood; is the client newer than the broker?")
	}
	return nil
}

func (b *Broker) status(ctx context.Context, client clientRecord) (brokerchan.Status, error) {
	names, err := accountNames(ctx, b.store)
	if err != nil {
		return brokerchan.Status{}, err
	}
	state := brokerchan.StateActive
	if client.Pending {
		state = brokerchan.StatePending
	}
	return brokerchan.Status{State: state, Accounts: grantedNames(client.Accounts, names)}, nil
}

// call is `addition call` for a client: the same engine and call log, its output held for sealing.
func (b *Broker) call(ctx context.Context, grant *Grant, request brokerchan.Request) brokerchan.Response {
	var args brokerchan.CallArgs
	if err := decodeArgs(request.Args, &args); err != nil {
		return brokerchan.Response{Error: failureFor(err)}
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

// reportedCaller is what the client says about who ran it, bounded; the log scrubs it like any caller.
func reportedCaller(c brokerchan.Caller) *Caller {
	cut := func(s string, limit int) string { return s[:min(len(s), limit)] }
	return &Caller{ClaimedAgent: cut(c.Agent, maxCwd), Cwd: cut(c.Cwd, maxCwd), ParentProcess: cut(c.Parent, maxParent), ParentPID: c.PID}
}

// passedOn are the errors whose text is the same on the broker as it would be on the client's own machine and
// names nothing outside the grant. Any other could name a path or another record, so its text is replaced.
var passedOn = map[string]bool{
	"usage": true, "bad-method": true, "bad-path": true, "bad-query": true, "bad-header": true, "forbidden-header": true,
	"bad-data": true, "bad-request": true, "bad-provider": true, "body-too-large": true, "host-not-allowed": true,
	"path-not-allowed": true, "unknown-provider": true, "not-an-app": true, "not-identity-root": true, "not-granted": true,
	"account-required": true, "account-changed": true, "alias-conflict": true, "needs-reauth": true, "client-changed": true,
	"refresh-owned-elsewhere": true, "no-refresh-token": true, "not-connected": true, "no-oauth-client": true,
	"revocation-in-progress": true, "refresh-rejected": true, "network": true, "upstream-error": true,
	"unsupported-encoding": true, "binary-response": true, "credential-echo": true, "response-too-large": true,
	"interrupted": true, "log-unavailable": true, "log-tampered": true, "vault-busy": true, "unknown-operation": true,
	"remote-denied": true, "not-allowed": true,
}

func failureFor(err error) *brokerchan.Failure {
	typed, ok := errors.AsType[*Error](err)
	if !ok {
		typed = &Error{Code: "internal", Exit: ExitInternal}
	}
	message := typed.Message
	if !passedOn[typed.Code] {
		message = "the broker could not do this (" + typed.Code + "); check it on the broker"
	}
	return &brokerchan.Failure{Code: typed.Code, Message: message, Exit: typed.Exit}
}

// Pushed uploads what an operation changed, as a command does on the broker's own machine.
func (b *Broker) Pushed(ctx context.Context) {
	_, _ = b.s.SyncNotice(ctx)
}
