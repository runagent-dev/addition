package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/oauth"
	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	// remoteEnv names the broker for a machine with no vault of its own, such as a CI runner.
	remoteEnv   = "ADDITION_REMOTE"
	stateRemote = "remote"

	cancelTimeout = 10 * time.Second
	// statusTimeout bounds one pairing status poll, so a stalled one cannot long outlast the invite.
	statusTimeout = 10 * time.Second
)

// Remote is a login to a broker: the commands that can be forwarded run there.
type Remote struct {
	s     *Service
	login brokerchan.Remote
	// stored is the login as the vault keeps it, which logout deletes; empty when ADDITION_REMOTE named it.
	stored string
}

func invalidRemote(message string) *Error {
	return &Error{Code: "invalid-remote", Exit: ExitUsage, Message: message}
}

// Remote is the broker this machine's commands go to, or nil when they run here. It never guesses: a login
// that cannot be read, or one beside accounts of this machine's own, is an error.
func (s *Service) Remote(ctx context.Context) (*Remote, error) {
	value, named := s.lookupEnv(remoteEnv)
	// An interrupted command reports that itself, so this short read is not cancelled.
	state, err := vault.Inspect(context.WithoutCancel(ctx), s.d.Env)
	if err != nil {
		return nil, vaultError(err)
	}
	if named {
		if !state.Empty() || state.RemoteMarked {
			return nil, &Error{Code: "remote-ambiguous", Exit: ExitUsage, Message: "ADDITION_REMOTE is set, but this data dir has its own " +
				"accounts, sync group or broker login; unset it, or point ADDITION_HOME at an empty directory"}
		}
		login, err := brokerchan.ParseRemoteValue(value)
		if err != nil {
			return nil, invalidRemote("ADDITION_REMOTE does not hold a client identity from `addition serve invite --unattended`")
		}
		return &Remote{s: s, login: login}, nil
	}
	if !state.RemoteMarked {
		return nil, nil
	}
	return s.openRemote(ctx, state.RemoteLogin)
}

// openRemote reads the login as it was seen with the mark, so a login stored since is not this command's.
func (s *Service) openRemote(ctx context.Context, sealed string) (*Remote, error) {
	st, err := vault.Open(ctx, s.d.Env)
	if err != nil {
		return nil, vaultError(err)
	}
	defer st.Close()
	var value string
	if sealed != "" {
		value, err = st.OpenBrokerValue(vault.BrokerState, stateRemote, sealed)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, vault.ErrBusy) {
		return nil, vaultError(err)
	}
	login, parseErr := brokerchan.ParseRemoteValue(value)
	if err != nil || parseErr != nil {
		return nil, invalidRemote("the stored broker login is damaged; `addition remote logout --local` forgets it")
	}
	return &Remote{s: s, login: login, stored: sealed}, nil
}

func (s *Service) brokerClient(url string) (*brokerchan.Client, error) {
	client, err := brokerchan.NewClient(url, brokerchan.ClientOptions{HTTPClient: s.d.BrokerHTTPClient, Now: s.now})
	if err != nil {
		return nil, usageError(err.Error())
	}
	return client, nil
}

// channelError names a failure of the channel with addition's own words. warning is for an operation that must
// not be repeated blindly, since no unsigned answer says whether it ran; others pass "".
func channelError(err error, warning string) *Error {
	var typed *Error
	switch {
	case errors.Is(err, context.Canceled):
		typed = interrupted()
	case errors.Is(err, brokerchan.ErrDenied):
		typed = remoteDenied() // unsigned, and access may have ended after the call went out
	case errors.Is(err, brokerchan.ErrOversize):
		return &Error{Code: "body-too-large", Exit: ExitUsage, Message: err.Error()}
	case errors.Is(err, brokerchan.ErrTooLarge):
		typed = &Error{Code: "body-too-large", Exit: ExitUsage, Message: err.Error()}
	case errors.Is(err, brokerchan.ErrBusy):
		typed = &Error{Code: "broker-busy", Exit: ExitUpstreamServer, Message: err.Error()}
		if warning == "" {
			typed.Message += "; try again shortly"
		}
	case errors.Is(err, brokerchan.ErrResponse):
		typed = &Error{Code: "broker-response-invalid", Exit: ExitUpstreamServer, Message: brokerchan.ErrResponse.Error()}
	case errors.Is(err, brokerchan.ErrFailed):
		typed = &Error{Code: "broker-error", Exit: ExitUpstreamServer, Message: err.Error()}
	default:
		typed = &Error{Code: "broker-unreachable", Exit: ExitUpstreamServer, Message: brokerchan.ErrUnreachable.Error()}
	}
	typed.Message += warning
	return typed
}

const (
	mayHaveRun       = "; the call may have run, so check with the user before repeating a write"
	mayHaveConnected = "; the account may have been connected, so check `addition accounts list` before connecting it again"
)

// lostWarning is what to say when an operation's outcome is not known.
func lostWarning(op string) string {
	switch op {
	case brokerchan.OpCall:
		return mayHaveRun
	case brokerchan.OpConnectComplete, brokerchan.OpConnectToken:
		return mayHaveConnected
	}
	return ""
}

// warnInterrupted warns of an operation the broker reports as interrupted, which may have been after it took effect.
func warnInterrupted(op string, err error) error {
	if typed, ok := errors.AsType[*Error](err); ok && typed.Code == interrupted().Code {
		typed.Message += lostWarning(op)
	}
	return err
}

// do sends one operation, telling the broker who ran the command as addition here sees it.
func (r *Remote) do(ctx context.Context, op string, args any) (brokerchan.Response, error) {
	client, err := r.s.brokerClient(r.login.URL)
	if err != nil {
		return brokerchan.Response{}, err
	}
	request := brokerchan.Request{Op: op}
	if args != nil {
		if request.Args, err = json.Marshal(args); err != nil {
			return brokerchan.Response{}, err
		}
	}
	if r.s.d.Caller != nil {
		c := r.s.d.Caller()
		request.Caller = brokerchan.Caller{Agent: c.ClaimedAgent, Cwd: c.Cwd, Parent: c.ParentProcess, PID: c.ParentPID}
	}
	response, err := client.Do(ctx, r.login.Broker, r.login.Key, request)
	if err != nil {
		return response, channelError(err, lostWarning(op))
	}
	return response, nil
}

// finish writes what the broker's command printed on each stream and returns how it ended.
func finish(response brokerchan.Response, stdout, stderr io.Writer) error {
	if stderr != nil {
		_, _ = stderr.Write(response.Notices)
	}
	if _, err := stdout.Write(response.Stdout); err != nil {
		return &Error{Code: "output", Exit: ExitInternal, Message: "writing output: " + err.Error()}
	}
	if f := response.Error; f != nil {
		return &Error{Code: f.Code, Message: f.Message, Exit: f.Exit}
	}
	return nil
}

// Run does an operation that only prints.
func (r *Remote) Run(ctx context.Context, op string, args any, stdout, stderr io.Writer) error {
	response, err := r.do(ctx, op, args)
	if err != nil {
		return err
	}
	return warnInterrupted(op, finish(response, stdout, stderr))
}

// Connect is Service.Connect on the broker. A command that cannot work is refused here, before anything is sent; a
// token is read here, sent sealed and kept nowhere.
func (r *Remote) Connect(ctx context.Context, f ConnectOptions, stdout io.Writer) error {
	c, err := r.s.loadCatalog()
	if err != nil {
		return err
	}
	app, err := ResolveApp(c, f.App)
	if err != nil {
		return err
	}
	method, err := chooseMethod(app, f)
	if err != nil {
		return err
	}
	if err := vault.ValidateAccountName(app.ID, f.Alias); err != nil {
		return vaultError(err)
	}
	args := brokerchan.ConnectArgs{App: app.ID, Alias: f.Alias, Method: method}
	if method == catalog.MethodAPIKey {
		if args.Token, err = r.s.checkedToken(ctx, app, f); err != nil {
			return err
		}
		return r.Run(ctx, brokerchan.OpConnectToken, args, stdout, f.Notices)
	}
	if !f.NoBrowser {
		return usageError("through a broker OAuth takes two steps: run `addition connect <app> --as <alias> --no-browser`, " +
			"then `addition connect --complete '<redirect-url>'`")
	}
	return r.Run(ctx, brokerchan.OpConnectStart, args, stdout, f.Notices)
}

// CompleteConnect is Service.CompleteConnect on the broker.
func (r *Remote) CompleteConnect(ctx context.Context, pasted string, stdout, stderr io.Writer) error {
	if _, err := oauth.ParseCallback(pasted); err != nil {
		return oauthError(err)
	}
	return r.Run(ctx, brokerchan.OpConnectComplete, brokerchan.ConnectArgs{URL: pasted}, stdout, stderr)
}

// Call is Service.Call on the broker. The --data source is read and the -o file is opened here, before
// anything is sent, and written here from what comes back.
func (r *Remote) Call(ctx context.Context, f CallOptions, stdout io.Writer) (*SavedFile, error) {
	args := brokerchan.CallArgs{App: f.App, Account: f.Account, Method: f.Method, Path: f.Path, Query: f.Query, Headers: f.Headers}
	var out *outputFile
	defer func() { out.discard() }()
	// A malformed method or header goes as it is: the broker refuses it and records the refusal.
	if _, methodErr := proxy.ParseMethod(f.Method); methodErr == nil && validHeaders(f.Headers) {
		if f.Body != nil {
			body, err := f.Body(ctx, brokerchan.MaxCallBody)
			if err != nil {
				return nil, err
			}
			if args.Body, err = capBody(body, brokerchan.MaxCallBody); err != nil {
				return nil, err
			}
			args.HasBody = true
		}
		if f.Output != "" {
			var err error
			if out, err = openOutputFile(f.Output, f.Force, r.s.d.LinkInDirectory); err != nil {
				return nil, err
			}
			args.Save = true
		}
	}
	response, err := r.do(ctx, brokerchan.OpCall, args)
	if err != nil {
		return nil, err
	}
	if err := finish(response, stdout, f.Notices); err != nil || out == nil {
		return nil, warnInterrupted(brokerchan.OpCall, err)
	}
	file := response.File
	if file == nil {
		return nil, channelError(brokerchan.ErrResponse, mayHaveRun)
	}
	if err := out.store(file.Body); err != nil {
		return nil, err
	}
	return &SavedFile{Status: file.Status, ContentType: file.ContentType, Bytes: int64(len(file.Body)), Path: out.given}, nil
}

func validHeaders(headers []string) bool {
	_, err := proxy.ParseHeaders(headers)
	return err == nil
}

// LoginOptions are `remote login`'s flags.
type LoginOptions struct {
	// KeyFile keeps the master key in a file when the vault has to be created.
	KeyFile bool
}

// LoginResult is `remote login`'s output.
type LoginResult struct {
	State    string   `json:"state"`
	Broker   string   `json:"broker"`
	Client   string   `json:"client"`
	Accounts []string `json:"accounts"`
}

var errLoggedIn = &Error{Code: "remote-logged-in", Exit: ExitUsage,
	Message: "this machine already uses a broker; `addition remote logout` first"}

var errNotEmpty = &Error{Code: "vault-not-empty", Exit: ExitUsage, Message: "this data dir holds accounts, an OAuth client, " +
	"a sync group or the history of earlier use; a broker's client holds none, so use an empty ADDITION_HOME"}

// RemoteLogin pairs this machine with a broker, for a person at a terminal who types the invite code and
// compares the words. The vault holds only this machine's own key and the broker's.
func (s *Service) RemoteLogin(ctx context.Context, o LoginOptions) (*LoginResult, error) {
	if err := s.RequireHuman("remote login"); err != nil {
		return nil, err
	}
	if err := s.requireNoRemote(ctx, o); err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	_, _ = io.WriteString(tty, "Invite code: ")
	code, err := s.d.Prompter.ReadSecret()
	if err != nil {
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not read the invite code"}
	}
	invite, err := brokerchan.ParseInvite(strings.TrimSpace(code))
	if err != nil {
		return nil, &Error{Code: "invalid-invite", Exit: ExitUsage, Message: "that is not an invite code from `addition serve invite`"}
	}
	remote, client, err := s.requestPairing(ctx, invite)
	if err != nil {
		return nil, err
	}
	stored := false
	defer func() {
		if !stored {
			remote.cancel(ctx)
		}
	}()
	words := brokerchan.Words(remote.login.Broker, remote.login.Key.Public().(ed25519.PublicKey), invite.ID())
	ok, err := s.confirmWordsBefore(ctx, invite.Expires, tty, words, "the broker")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &Error{Code: "words-mismatch", Exit: ExitPolicyDenied,
			Message: "the words did not match, so nothing was stored; answer no on the broker too and make a new invite"}
	}
	_, _ = io.WriteString(tty, "Now confirm the same words on the broker. Waiting.\n")
	status, err := s.awaitGrant(ctx, tty, remote, invite.Expires)
	if err != nil {
		return nil, err
	}
	if err := s.storeRemote(ctx, remote.login); err != nil {
		return nil, err
	}
	stored = true
	return &LoginResult{State: "logged-in", Broker: remote.login.URL, Client: client, Accounts: status.Accounts}, nil
}

// requireNoRemote creates the vault if there is none and checks it may become a thin client's.
func (s *Service) requireNoRemote(ctx context.Context, o LoginOptions) error {
	current, err := s.Remote(ctx)
	if err != nil {
		return err
	}
	if current != nil {
		return errLoggedIn
	}
	state, err := vault.Inspect(ctx, s.d.Env)
	if err != nil {
		return vaultError(err)
	}
	if !state.Empty() || state.History {
		return errNotEmpty
	}
	_, err = s.Init(ctx, vault.InitOptions{KeyFile: o.KeyFile})
	return err
}

// requestPairing checks the broker holds the keys the code names and sends it this machine's new key.
func (s *Service) requestPairing(ctx context.Context, invite brokerchan.Invite) (*Remote, string, error) {
	client, err := s.brokerClient(invite.URL)
	if err != nil {
		return nil, "", err
	}
	identity, err := client.Identity(ctx)
	if err != nil {
		return nil, "", channelError(err, "")
	}
	if identity.Fingerprint() != invite.Fingerprint {
		return nil, "", &Error{Code: "broker-mismatch", Exit: ExitPolicyDenied,
			Message: "the broker at that address does not hold the keys the invite names; nothing was sent"}
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", vaultError(err)
	}
	remote := &Remote{s: s, login: brokerchan.Remote{URL: invite.URL, Broker: identity, Key: key}}
	reply, err := client.Pair(ctx, identity, brokerchan.NewPairRequest(invite.Fingerprint, invite.ID(), invite.MACKey(), key))
	switch {
	case errors.Is(err, brokerchan.ErrDenied):
		return nil, "", &Error{Code: "invalid-invite", Exit: ExitUsage,
			Message: "the broker did not take this invite: it is wrong, expired or spent, or the broker has no room for another client"}
	case errors.Is(err, brokerchan.ErrInviteUsed):
		return nil, "", &Error{Code: "invite-used", Exit: ExitPolicyDenied,
			Message: "someone else already used this invite; answer no on the broker and make a new one"}
	case err != nil:
		return nil, "", channelError(err, "")
	case reply.Client != remote.login.ClientID():
		return nil, "", channelError(brokerchan.ErrResponse, "")
	}
	return remote, reply.Client, nil
}

// awaitGrant waits for the person at the broker, as long as the invite lives. Only the broker's signed answer
// ends the wait early: a refusal or failure without one may be a proxy's, and the new key is kept for it.
func (s *Service) awaitGrant(ctx context.Context, tty io.Writer, remote *Remote, expires time.Time) (brokerchan.Status, error) {
	var status brokerchan.Status
	warned := false
	for {
		response, err := remote.pollStatus(ctx)
		if err == nil {
			if response.Error != nil || json.Unmarshal(response.Stdout, &status) != nil {
				return status, channelError(brokerchan.ErrResponse, "")
			}
			if status.State == brokerchan.StateActive {
				return status, nil
			}
		}
		switch {
		case ctx.Err() != nil:
			return status, interrupted()
		case !s.now().Before(expires):
			return status, unconfirmed(err)
		case err != nil && !warned:
			warned = true
			_, _ = io.WriteString(tty, "The broker, or something in between, did not answer with its signature; still waiting. "+
				"If you answered no on the broker, press Ctrl-C.\n")
		}
		if err := s.sleep(ctx, pairingPoll); err != nil {
			return status, interrupted()
		}
	}
}

func (r *Remote) pollStatus(ctx context.Context) (brokerchan.Response, error) {
	ctx, done := context.WithTimeout(ctx, statusTimeout)
	defer done()
	return r.do(ctx, brokerchan.OpStatus, nil)
}

// unconfirmed is why a pairing ran out of time, given how the last try failed.
func unconfirmed(last error) error {
	typed, ok := errors.AsType[*Error](last)
	switch {
	case ok && typed.Code == remoteDenied().Code:
		return &Error{Code: "pairing-denied", Exit: ExitPolicyDenied,
			Message: "the broker did not confirm this pairing, so nothing was stored"}
	case last != nil:
		return last
	}
	return &Error{Code: "invite-expired", Exit: ExitUsage, Message: "the broker did not confirm before the invite expired"}
}

// cancel ends a login this machine is not going to keep, as far as the broker can be reached.
func (r *Remote) cancel(ctx context.Context) {
	ctx, done := context.WithTimeout(context.WithoutCancel(ctx), cancelTimeout)
	defer done()
	_, _ = r.do(ctx, brokerchan.OpLogout, nil)
}

// storeRemote keeps the login and marks the vault, if it still holds no other login and nothing of its own.
func (s *Service) storeRemote(ctx context.Context, login brokerchan.Remote) error {
	st, err := s.openVault(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	return txError(st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		accounts, err := tx.ListAccounts(ctx, "")
		if err != nil {
			return err
		}
		clients, err := tx.ListOAuthClients(ctx)
		if err != nil {
			return err
		}
		_, synced, err := tx.SyncValue(ctx, syncengine.ConfigKey)
		if err != nil {
			return err
		}
		used, err := tx.HasHistory(ctx)
		if err != nil {
			return err
		}
		keys, err := tx.BrokerKeys(ctx, vault.BrokerState)
		if err != nil {
			return err
		}
		if slices.Contains(keys, stateRemote) {
			return errLoggedIn
		}
		if len(accounts) > 0 || len(clients) > 0 || synced || used || slices.Contains(keys, statePublicURL) {
			return errNotEmpty
		}
		if err := tx.SetBrokerValue(ctx, vault.BrokerState, stateRemote, login.Value()); err != nil {
			return err
		}
		if err := tx.SetRemoteLogin(ctx, true); err != nil {
			return err
		}
		return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditRemoteLogin, Client: login.ClientID()})
	}))
}

// LogoutResult is `remote logout`'s output; BrokerConfirmed is false when the broker did not say it ended access.
type LogoutResult struct {
	State           string `json:"state"`
	BrokerConfirmed bool   `json:"broker_confirmed"`
	Next            string `json:"next,omitempty"`
}

// RemoteLogout ends this client at the broker and forgets its login. Only the broker's signed answer ends it
// here too; anything else keeps the login. local forgets a stored login without asking the broker.
func (s *Service) RemoteLogout(ctx context.Context, local bool) (*LogoutResult, error) {
	if local {
		return s.logoutLocally(ctx)
	}
	remote, err := s.Remote(ctx)
	if err != nil {
		return nil, err
	}
	if remote == nil {
		return nil, errNotLoggedIn
	}
	response, err := remote.do(ctx, brokerchan.OpLogout, nil)
	if err == nil {
		err = finish(response, io.Discard, nil)
	}
	if err != nil {
		return nil, logoutRefused(err, remote.stored != "")
	}
	if remote.stored == "" {
		return logoutResult(true), nil
	}
	return s.forgetRemote(ctx, remote.stored, true)
}

var errNotLoggedIn = &Error{Code: "not-logged-in", Exit: ExitUsage, Message: "this machine does not use a broker"}

// logoutLocally deletes the stored login without reading it first, so a damaged one goes too.
func (s *Service) logoutLocally(ctx context.Context) (*LogoutResult, error) {
	state, err := vault.Inspect(ctx, s.d.Env)
	if err != nil {
		return nil, vaultError(err)
	}
	if !state.RemoteMarked {
		if _, named := s.lookupEnv(remoteEnv); named {
			return nil, usageError("--local forgets a stored login; this one is ADDITION_REMOTE, so unset it")
		}
		return nil, errNotLoggedIn
	}
	return s.forgetRemote(ctx, state.RemoteLogin, false)
}

// logoutRefused says what an unsigned refusal, which a proxy could have made, leaves the person to do.
func logoutRefused(err error, stored bool) error {
	if typed, ok := errors.AsType[*Error](err); !ok || typed.Code != remoteDenied().Code {
		return err
	}
	next := "once `addition serve clients list` on the broker no longer shows this client, "
	if stored {
		next += "`addition remote logout --local` forgets it here"
	} else {
		next += "unset ADDITION_REMOTE"
	}
	refused := remoteDenied()
	refused.Message = "the logout was refused without the broker's signature, so it may be a proxy's answer and nothing was forgotten; " + next
	return refused
}

// forgetRemote deletes the login the logout began with, as it was stored then; a newer one is kept. It need
// not open, so a damaged login goes too.
func (s *Service) forgetRemote(ctx context.Context, began string, confirmed bool) (*LogoutResult, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	err = st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		sealed, found, err := tx.SealedBrokerValue(ctx, vault.BrokerState, stateRemote)
		if err != nil {
			return err
		}
		if found && sealed != began {
			return &Error{Code: "login-changed", Exit: ExitUsage,
				Message: "another `remote login` replaced this one while it was logging out; the newer login is kept"}
		}
		if err := tx.DeleteBrokerValue(ctx, vault.BrokerState, stateRemote); err != nil {
			return err
		}
		if err := tx.SetRemoteLogin(ctx, false); err != nil {
			return err
		}
		return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditRemoteLogout, Client: loggedClientID(tx, sealed)})
	})
	if err != nil {
		return nil, txError(err)
	}
	return logoutResult(confirmed), nil
}

// loggedClientID is the client a stored login names, or "" when there is none that reads.
func loggedClientID(tx *vault.Tx, sealed string) string {
	value, err := tx.OpenBrokerValue(vault.BrokerState, stateRemote, sealed)
	if err != nil {
		return ""
	}
	login, err := brokerchan.ParseRemoteValue(value)
	if err != nil {
		return ""
	}
	return login.ClientID()
}

func logoutResult(confirmed bool) *LogoutResult {
	result := &LogoutResult{State: "logged-out", BrokerConfirmed: confirmed}
	if !confirmed {
		result.Next = "on the broker, `addition serve clients list`, and remove this client if it is still there"
	}
	return result
}
