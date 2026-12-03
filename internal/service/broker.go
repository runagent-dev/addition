package service

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

const (
	stateIdentity  = "identity"
	statePublicURL = "public_url"

	defaultUnattendedLifetime = 15 * time.Minute
	minUnattendedLifetime     = time.Minute
	maxUnattendedLifetime     = 90 * 24 * time.Hour

	maxGrantAccounts = 64
	// maxConnectName leaves an alias room after the name and the -- that follows it.
	maxConnectName   = 24
	maxLiveInvites   = 16
	maxBrokerClients = 128
	pairingPoll      = time.Second
)

// The states `serve clients` and `serve invite` report.
const (
	clientActive  = "active"
	clientPending = "pending"
	clientExpired = "expired"
	clientUsed    = "used"

	inviteStatePaired    = "paired"
	inviteStateIssued    = "issued"
	inviteStateExpired   = "expired"
	inviteStateCancelled = "cancelled"
)

var clientNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$`)

// clientRecord is a broker client as the vault seals it.
type clientRecord struct {
	ID string `json:"id"`
	// Serial tells one grant from a later one to the same key.
	Serial   string   `json:"serial"`
	Name     string   `json:"name"`
	Key      []byte   `json:"key"`
	Accounts []string `json:"accounts"`
	// Connect lets the client reconnect those accounts, and ConnectNew add accounts named <name>--<alias>.
	Connect    bool `json:"connect,omitempty"`
	ConnectNew bool `json:"connect_new,omitempty"`
	// Pending is a client the person at the broker has not confirmed; Invite is the one it came with.
	Pending    bool      `json:"pending,omitempty"`
	Invite     string    `json:"invite,omitempty"`
	Unattended bool      `json:"unattended,omitempty"`
	SingleUse  bool      `json:"single_use,omitempty"`
	Used       bool      `json:"used,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
	// ExpiresAt is zero for a client that lasts until removed.
	ExpiresAt time.Time `json:"expires_at"`
}

func newSerial() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails
	return hex.EncodeToString(b[:])
}

func (c clientRecord) expired(now time.Time) bool {
	return !c.ExpiresAt.IsZero() && !now.Before(c.ExpiresAt)
}

// inviteRecord is a live invite; the secret itself is not kept.
type inviteRecord struct {
	ID         string    `json:"id"`
	MACKey     []byte    `json:"mac_key"`
	Expires    time.Time `json:"expires"`
	Name       string    `json:"name"`
	Accounts   []string  `json:"accounts"`
	Connect    bool      `json:"connect,omitempty"`
	ConnectNew bool      `json:"connect_new,omitempty"`
	// Request is the hash of the one pairing request the invite took, and Client who sent it.
	Request string `json:"request,omitempty"`
	Client  string `json:"client,omitempty"`
}

// brokerStore is what reads and writes broker records: the store or one of its transactions.
type brokerStore interface {
	BrokerReader
	SetBrokerValue(ctx context.Context, kind vault.BrokerKind, key, value string) error
	DeleteBrokerValue(ctx context.Context, kind vault.BrokerKind, key string) error
	BrokerKeys(ctx context.Context, kind vault.BrokerKind) ([]string, error)
}

func readRecord[T any](ctx context.Context, st BrokerReader, kind vault.BrokerKind, key string) (record T, found bool, err error) {
	value, found, err := st.BrokerValue(ctx, kind, key)
	if err != nil || !found {
		return record, false, err
	}
	err = json.Unmarshal([]byte(value), &record)
	return record, err == nil, err
}

func writeRecord(ctx context.Context, st brokerStore, kind vault.BrokerKind, key string, record any) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return st.SetBrokerValue(ctx, kind, key, string(data))
}

func allRecords[T any](ctx context.Context, st brokerStore, kind vault.BrokerKind) ([]T, error) {
	keys, err := st.BrokerKeys(ctx, kind)
	if err != nil {
		return nil, err
	}
	var out []T
	for _, key := range keys {
		record, found, err := readRecord[T](ctx, st, kind, key)
		if err != nil {
			return nil, err
		}
		if found {
			out = append(out, record)
		}
	}
	return out, nil
}

type brokerSeeds struct {
	Signing  []byte `json:"signing_seed"`
	Exchange []byte `json:"exchange_seed"`
}

var errNoBroker = &Error{Code: "broker-not-configured", Exit: ExitUsage,
	Message: "no broker has run on this vault; start `addition serve --public-url <url>` first"}

func brokerKeys(ctx context.Context, st BrokerReader) (brokerchan.Keys, error) {
	seeds, found, err := readRecord[brokerSeeds](ctx, st, vault.BrokerState, stateIdentity)
	if err != nil {
		return brokerchan.Keys{}, vaultError(err)
	}
	if !found {
		return brokerchan.Keys{}, errNoBroker
	}
	keys, err := brokerchan.KeysFromSeeds(seeds.Signing, seeds.Exchange)
	if err != nil {
		return keys, &Error{Code: "vault", Exit: ExitInternal, Message: "the broker's stored keys are damaged"}
	}
	return keys, nil
}

// PrepareBroker makes the broker's keys once and, when publicURL is set, records where invites point.
func (s *Service) PrepareBroker(ctx context.Context, publicURL string) error {
	st, err := s.openVault(ctx)
	if err != nil {
		return err
	}
	defer st.Close()
	return txError(st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		// Checked under the write lock: a `remote login` may have finished since the command started.
		keys, err := tx.BrokerKeys(ctx, vault.BrokerState)
		if err != nil {
			return err
		}
		if slices.Contains(keys, stateRemote) {
			return errLoggedIn
		}
		_, found, err := tx.BrokerValue(ctx, vault.BrokerState, stateIdentity)
		if err != nil {
			return err
		}
		if !found {
			seeds := brokerSeeds{Signing: make([]byte, 32), Exchange: make([]byte, 32)}
			_, _ = rand.Read(seeds.Signing) // never fails
			_, _ = rand.Read(seeds.Exchange)
			if err := writeRecord(ctx, tx, vault.BrokerState, stateIdentity, seeds); err != nil {
				return err
			}
		}
		if publicURL == "" {
			return nil
		}
		return tx.SetBrokerValue(ctx, vault.BrokerState, statePublicURL, publicURL)
	}))
}

// txError passes addition's own errors out of a transaction and names any other as a vault failure.
func txError(err error) error {
	if err == nil {
		return nil
	}
	if typed, ok := errors.AsType[*Error](err); ok {
		return typed
	}
	return vaultError(err)
}

// BrokerInviteOptions are `serve invite`'s flags; Expires and Reusable apply to an unattended identity only.
type BrokerInviteOptions struct {
	Allow      []string
	Name       string
	Unattended bool
	Expires    time.Duration
	Reusable   bool
	Connect    bool
	ConnectNew bool
}

// BrokerClient is a client as `serve clients` lists it.
type BrokerClient struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	State      string     `json:"state"`
	Unattended bool       `json:"unattended"`
	SingleUse  bool       `json:"single_use"`
	Accounts   []string   `json:"accounts"`
	Connect    bool       `json:"connect"`
	ConnectNew bool       `json:"connect_new"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  *time.Time `json:"expires_at"`
}

// BrokerInviteResult is `serve invite`'s output; the code or identity goes only to the terminal.
type BrokerInviteResult struct {
	State  string        `json:"state"`
	Client *BrokerClient `json:"client,omitempty"`
}

func (o *BrokerInviteOptions) check() error {
	switch {
	case len(o.Allow) == 0:
		return usageError("name what the client may use with --allow <app>:<alias> (repeatable)")
	case len(o.Allow) > maxGrantAccounts:
		return usageError(fmt.Sprintf("a grant holds at most %d accounts", maxGrantAccounts))
	case o.Name != "" && (!clientNamePattern.MatchString(o.Name) || strings.Contains(o.Name, "--")):
		return usageError("--name takes up to 32 lower-case letters, digits and single dashes")
	case o.ConnectNew && !o.Connect:
		return usageError("--connect-new needs --connect")
	case o.ConnectNew && (o.Name == "" || len(o.Name) > maxConnectName):
		return usageError(fmt.Sprintf("--connect-new needs --name of at most %d characters: the client's new accounts are named <name>--<alias>", maxConnectName))
	case o.ConnectNew && vault.ValidateAccountName("gmail", vault.ClientNamespace(o.Name)+"a") != nil:
		return usageError("--name looks like a credential, so no account could be named after it; choose another")
	case o.Unattended && o.Connect && !o.Reusable:
		return usageError("--unattended --connect needs --reusable: an OAuth connect takes two operations")
	case !o.Unattended && (o.Expires != 0 || o.Reusable):
		return usageError("--expires and --reusable apply only with --unattended")
	}
	if !o.Unattended {
		return nil
	}
	if o.Expires == 0 {
		o.Expires = defaultUnattendedLifetime
	}
	if o.Expires < minUnattendedLifetime || o.Expires > maxUnattendedLifetime {
		return usageError("--expires takes from 1m to 2160h (90 days)")
	}
	return nil
}

// inviteSession is `serve invite` with its vault, broker keys and terminal.
type inviteSession struct {
	s       *Service
	tty     io.Writer
	store   *vault.Store
	keys    brokerchan.Keys
	url     string
	grant   []string
	display []string
	name    string
	// connect and connectNew are what the invite grants besides use.
	connect, connectNew bool
}

// scope says what the grant lets the client do, for the person deciding.
func (in *inviteSession) scope() string {
	scope := strings.Join(in.display, ", ")
	if in.connect {
		scope += ", and to reconnect them"
	}
	if in.connectNew {
		scope += " and add new accounts named " + vault.ClientNamespace(in.name) + "<alias>"
	}
	return scope
}

// BrokerInvite lets a new client in, for a person at the broker's terminal: an interactive invite waits here for
// the client and asks them to compare words; an unattended identity is granted at once.
func (s *Service) BrokerInvite(ctx context.Context, o BrokerInviteOptions) (*BrokerInviteResult, error) {
	if err := s.RequireHuman("serve invite"); err != nil {
		return nil, err
	}
	if err := o.check(); err != nil {
		return nil, err
	}
	tty, closeTTY, err := s.terminal()
	if err != nil {
		return nil, err
	}
	defer closeTTY()
	in := &inviteSession{s: s, tty: tty, name: o.Name, connect: o.Connect, connectNew: o.ConnectNew}
	if err := in.resolveGrant(ctx, o.Allow); err != nil {
		return nil, err
	}
	defer in.store.Close()
	if err := in.loadBroker(ctx); err != nil {
		return nil, err
	}
	if o.Unattended {
		return in.issue(ctx, o)
	}
	return in.pair(ctx)
}

// resolveGrant turns <app>:<alias> references into the record ids of the accounts they name now.
func (in *inviteSession) resolveGrant(ctx context.Context, refs []string) error {
	a, err := in.s.openAccountSession(ctx)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		acct, err := a.account(ctx, ref)
		if err != nil {
			_ = a.store.Close()
			return err
		}
		if !slices.Contains(in.grant, acct.RecordID) {
			in.grant = append(in.grant, acct.RecordID)
			in.display = append(in.display, acct.Provider+":"+acct.Alias)
		}
	}
	in.store = a.store
	return nil
}

func (in *inviteSession) loadBroker(ctx context.Context) error {
	var err error
	if in.keys, err = brokerKeys(ctx, in.store); err != nil {
		return err
	}
	url, found, err := in.store.BrokerValue(ctx, vault.BrokerState, statePublicURL)
	if err != nil {
		return vaultError(err)
	}
	if !found {
		return errNoBroker
	}
	in.url = url
	return nil
}

// namespaceTaken refuses a name some account's alias is already named after, so that a later client of a name
// never takes over what an earlier one added.
func namespaceTaken(ctx context.Context, tx *vault.Tx, name string) error {
	accounts, err := tx.ListAccounts(ctx, "")
	if err != nil {
		return err
	}
	prefix := vault.ClientNamespace(name)
	if slices.ContainsFunc(accounts, func(a vault.Account) bool { return strings.HasPrefix(a.Alias, prefix) }) {
		return &Error{Code: "namespace-taken", Exit: ExitUsage, Message: "accounts named " + prefix + "... already exist; choose another --name"}
	}
	return nil
}

// admit refuses a name already taken and a broker holding too many clients or invites, dropping lapsed ones.
func (in *inviteSession) admit(ctx context.Context, tx *vault.Tx) error {
	if err := dropLapsed(ctx, tx, in.s.now()); err != nil {
		return err
	}
	clients, err := allRecords[clientRecord](ctx, tx, vault.BrokerClient)
	if err != nil {
		return err
	}
	invites, err := allRecords[inviteRecord](ctx, tx, vault.BrokerInvite)
	if err != nil {
		return err
	}
	taken := slices.ContainsFunc(clients, func(c clientRecord) bool { return c.Name == in.name }) ||
		slices.ContainsFunc(invites, func(i inviteRecord) bool { return i.Name == in.name })
	switch {
	case in.name != "" && taken:
		return &Error{Code: "client-exists", Exit: ExitUsage, Message: "a client or invite already has the name " + in.name}
	case len(clients) >= maxBrokerClients:
		return &Error{Code: "too-many-clients", Exit: ExitUsage, Message: "remove clients with `addition serve clients remove` first"}
	case len(invites) >= maxLiveInvites:
		return &Error{Code: "too-many-clients", Exit: ExitUsage, Message: "too many invites are waiting; let them expire first"}
	case in.name != "":
		return namespaceTaken(ctx, tx, in.name)
	}
	return nil
}

// dropLapsed removes invites and clients past their time, and the clients that never got a yes.
func dropLapsed(ctx context.Context, tx *vault.Tx, now time.Time) error {
	clients, err := allRecords[clientRecord](ctx, tx, vault.BrokerClient)
	if err != nil {
		return err
	}
	for _, c := range clients {
		if c.expired(now) {
			if err := removeClient(ctx, tx, c); err != nil {
				return err
			}
		}
	}
	invites, err := allRecords[inviteRecord](ctx, tx, vault.BrokerInvite)
	if err != nil {
		return err
	}
	for _, i := range invites {
		if !now.Before(i.Expires) {
			if err := dropInvite(ctx, tx, i.ID); err != nil {
				return err
			}
		}
	}
	return nil
}

// dropInvite deletes an invite and its unconfirmed client.
func dropInvite(ctx context.Context, tx *vault.Tx, id string) error {
	invite, found, err := readRecord[inviteRecord](ctx, tx, vault.BrokerInvite, id)
	if err != nil || !found {
		return err
	}
	client, found, err := readRecord[clientRecord](ctx, tx, vault.BrokerClient, invite.Client)
	if err != nil {
		return err
	}
	if found && client.Pending && client.Invite == id {
		if err := tx.DeleteBrokerValue(ctx, vault.BrokerClient, client.ID); err != nil {
			return err
		}
	}
	return tx.DeleteBrokerValue(ctx, vault.BrokerInvite, id)
}

// issue makes an unattended identity: the client's key is made here, shown once, and granted at once.
func (in *inviteSession) issue(ctx context.Context, o BrokerInviteOptions) (*BrokerInviteResult, error) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, vaultError(err)
	}
	remote := brokerchan.Remote{URL: in.url, Broker: in.keys.Identity(), Key: key}
	record := clientRecord{
		ID: remote.ClientID(), Serial: newSerial(), Name: o.Name, Key: key.Public().(ed25519.PublicKey), Accounts: in.grant,
		Connect: in.connect, ConnectNew: in.connectNew,
		Unattended: true, SingleUse: !o.Reusable, CreatedAt: in.s.now().UTC(), ExpiresAt: in.s.now().Add(o.Expires).UTC(),
	}
	record.Name = defaultName(record.Name, record.ID)
	err = in.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if err := in.admit(ctx, tx); err != nil {
			return err
		}
		if err := writeRecord(ctx, tx, vault.BrokerClient, record.ID, record); err != nil {
			return err
		}
		return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditBrokerPair, Client: record.ID})
	})
	if err != nil {
		return nil, txError(err)
	}
	uses := "one operation"
	if o.Reusable {
		uses = "any number of operations"
	}
	if _, err := fmt.Fprintf(in.tty, "Client identity for %s, shown once. It is a secret: it may use %s, for %s, until %s.\n"+
		"Store it as the CI secret ADDITION_REMOTE:\n\n    ADDITION_REMOTE=%s\n\n",
		record.Name, in.scope(), uses, record.ExpiresAt.Format(time.RFC3339), remote.Value()); err != nil {
		_ = in.store.WithImmediateTx(context.WithoutCancel(ctx), func(tx *vault.Tx) error {
			return tx.DeleteBrokerValue(context.WithoutCancel(ctx), vault.BrokerClient, record.ID)
		})
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the identity on the terminal; no client was made"}
	}
	view, err := in.view(ctx, record)
	if err != nil {
		return nil, err
	}
	return &BrokerInviteResult{State: inviteStateIssued, Client: &view}, nil
}

func defaultName(name, id string) string {
	if name != "" {
		return name
	}
	return "client-" + id[:8]
}

// pair shows a one-time code, waits for the client that uses it and activates it only on a yes. Leaving by any
// other way deletes the invite and the unconfirmed client.
func (in *inviteSession) pair(ctx context.Context) (*BrokerInviteResult, error) {
	invite := brokerchan.Invite{Fingerprint: in.keys.Identity().Fingerprint(), Secret: brokerchan.NewSecret(),
		URL: in.url, Expires: in.s.now().Add(brokerchan.InviteLifetime).UTC().Truncate(time.Second)}
	if _, err := rand.Read(invite.Secret); err != nil {
		return nil, vaultError(err)
	}
	record := inviteRecord{ID: invite.ID(), MACKey: invite.MACKey(), Expires: invite.Expires, Name: in.name, Accounts: in.grant,
		Connect: in.connect, ConnectNew: in.connectNew}
	err := in.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		if err := in.admit(ctx, tx); err != nil {
			return err
		}
		if err := writeRecord(ctx, tx, vault.BrokerInvite, record.ID, record); err != nil {
			return err
		}
		return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditBrokerInvite})
	})
	if err != nil {
		return nil, txError(err)
	}
	defer in.abandon(context.WithoutCancel(ctx), record.ID)
	if _, err := fmt.Fprintf(in.tty, "Invite code (one use, valid %s):\n\n    %s\n\n"+
		"It lets one client use %s.\nOn that machine run `addition remote login` and type it there. Waiting here; "+
		"`addition serve` must be running.\n", brokerchan.InviteLifetime, invite.Code(), in.scope()); err != nil {
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the invite code on the terminal"}
	}
	client, state, err := in.awaitClient(ctx, record.ID)
	if err != nil || state != "" {
		return &BrokerInviteResult{State: state}, err
	}
	words := brokerchan.Words(in.keys.Identity(), client.Key, record.ID)
	if _, err := fmt.Fprintf(in.tty, "\nA client asks to pair as %s, to use %s.\n", client.Name, in.scope()); err != nil {
		return nil, &Error{Code: "no-terminal", Exit: ExitPolicyDenied, Message: "could not show the request on the terminal"}
	}
	ok, err := in.s.confirmWordsBefore(ctx, invite.Expires, in.tty, words, "the new client")
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, &Error{Code: "words-mismatch", Exit: ExitPolicyDenied,
			Message: "the words were not confirmed, so nothing was granted; make a new invite"}
	}
	return in.activate(ctx, record.ID, client.ID)
}

func (in *inviteSession) abandon(ctx context.Context, invite string) {
	_ = in.store.WithImmediateTx(ctx, func(tx *vault.Tx) error { return dropInvite(ctx, tx, invite) })
}

// awaitClient waits for the invite's pairing request; a non-empty state says why none will be confirmed.
func (in *inviteSession) awaitClient(ctx context.Context, id string) (clientRecord, string, error) {
	for {
		invite, found, err := readRecord[inviteRecord](ctx, in.store, vault.BrokerInvite, id)
		switch {
		case err != nil:
			return clientRecord{}, "", vaultError(err)
		case !found:
			return clientRecord{}, inviteStateCancelled, nil
		case !in.s.now().Before(invite.Expires):
			return clientRecord{}, inviteStateExpired, nil
		}
		if invite.Client != "" {
			client, found, err := readRecord[clientRecord](ctx, in.store, vault.BrokerClient, invite.Client)
			if err != nil {
				return client, "", vaultError(err)
			}
			if !found {
				return client, inviteStateCancelled, nil
			}
			return client, "", nil
		}
		if err := in.s.sleep(ctx, pairingPoll); err != nil {
			return clientRecord{}, "", interrupted()
		}
	}
}

// activate turns the confirmed request into a client, checking it is still the one whose words were shown.
func (in *inviteSession) activate(ctx context.Context, inviteID, clientID string) (*BrokerInviteResult, error) {
	var client clientRecord
	err := in.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		invite, found, err := readRecord[inviteRecord](ctx, tx, vault.BrokerInvite, inviteID)
		if err != nil {
			return err
		}
		if !found || invite.Client != clientID || !in.s.now().Before(invite.Expires) {
			return &Error{Code: "invite-expired", Exit: ExitUsage, Message: "the invite expired or was cancelled; nothing was granted"}
		}
		client, found, err = readRecord[clientRecord](ctx, tx, vault.BrokerClient, clientID)
		switch {
		case err != nil:
			return err
		case !found:
			return &Error{Code: "invite-expired", Exit: ExitUsage, Message: "the client gave up; nothing was granted"}
		}
		client.Pending, client.Invite, client.ExpiresAt = false, "", time.Time{}
		if err := writeRecord(ctx, tx, vault.BrokerClient, client.ID, client); err != nil {
			return err
		}
		if err := tx.DeleteBrokerValue(ctx, vault.BrokerInvite, inviteID); err != nil {
			return err
		}
		return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditBrokerPair, Client: client.ID})
	})
	if err != nil {
		return nil, txError(err)
	}
	view, err := in.view(ctx, client)
	if err != nil {
		return nil, err
	}
	return &BrokerInviteResult{State: inviteStatePaired, Client: &view}, nil
}

func (in *inviteSession) view(ctx context.Context, record clientRecord) (BrokerClient, error) {
	names, err := accountNames(ctx, in.store, record.Accounts)
	if err != nil {
		return BrokerClient{}, err
	}
	return viewClient(record, names, in.s.now()), nil
}

// accountNames maps the record ids of those accounts that still exist to app:alias; no other account is read.
func accountNames(ctx context.Context, st *vault.Store, records []string) (map[string]string, error) {
	accts, err := st.AccountsByRecord(ctx, records)
	if err != nil {
		return nil, vaultError(err)
	}
	names := map[string]string{}
	for _, a := range accts {
		names[a.RecordID] = a.Provider + ":" + a.Alias
	}
	return names, nil
}

// grantedNames are the accounts of a grant that still exist.
func grantedNames(grant []string, names map[string]string) []string {
	out := []string{}
	for _, id := range grant {
		if name, ok := names[id]; ok {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func viewClient(c clientRecord, names map[string]string, now time.Time) BrokerClient {
	view := BrokerClient{ID: c.ID, Name: c.Name, State: clientActive, Unattended: c.Unattended, SingleUse: c.SingleUse,
		Accounts: grantedNames(c.Accounts, names), Connect: c.Connect, ConnectNew: c.ConnectNew, CreatedAt: c.CreatedAt}
	if !c.ExpiresAt.IsZero() {
		view.ExpiresAt = &c.ExpiresAt
	}
	switch {
	case c.expired(now):
		view.State = clientExpired
	case c.Pending:
		view.State = clientPending
	case c.SingleUse && c.Used:
		view.State = clientUsed
	}
	return view
}

// BrokerClients lists the broker's clients.
func (s *Service) BrokerClients(ctx context.Context) ([]BrokerClient, error) {
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	records, err := allRecords[clientRecord](ctx, st, vault.BrokerClient)
	if err != nil {
		return nil, vaultError(err)
	}
	var granted []string
	for _, r := range records {
		granted = append(granted, r.Accounts...)
	}
	names, err := accountNames(ctx, st, granted)
	if err != nil {
		return nil, err
	}
	rows := []BrokerClient{}
	for _, r := range records {
		rows = append(rows, viewClient(r, names, s.now()))
	}
	slices.SortFunc(rows, func(a, b BrokerClient) int { return strings.Compare(a.Name, b.Name) })
	return rows, nil
}

// BrokerRemoved is `serve clients remove`'s output.
type BrokerRemoved struct {
	Removed BrokerClient `json:"removed"`
}

// BrokerRemoveClient ends a client's access at once, for a person at the broker's terminal.
func (s *Service) BrokerRemoveClient(ctx context.Context, ref string) (*BrokerRemoved, error) {
	if err := s.RequireHuman("serve clients remove"); err != nil {
		return nil, err
	}
	st, err := s.openVault(ctx)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	var removed clientRecord
	err = st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		records, err := allRecords[clientRecord](ctx, tx, vault.BrokerClient)
		if err != nil {
			return err
		}
		at := slices.IndexFunc(records, func(c clientRecord) bool { return c.ID == ref })
		if at < 0 {
			at = slices.IndexFunc(records, func(c clientRecord) bool { return c.Name == ref })
		}
		if at < 0 {
			return &Error{Code: "unknown-client", Exit: ExitUsage, Message: "no such client; `addition serve clients` lists them"}
		}
		removed = records[at]
		return removeClient(ctx, tx, removed)
	})
	if err != nil {
		return nil, txError(err)
	}
	// Access has ended by now, so an account that no longer reads only goes unnamed.
	names, _ := accountNames(ctx, st, removed.Accounts)
	return &BrokerRemoved{Removed: viewClient(removed, names, s.now())}, nil
}

func removeClient(ctx context.Context, tx *vault.Tx, c clientRecord) error {
	if c.Invite != "" {
		if err := tx.DeleteBrokerValue(ctx, vault.BrokerInvite, c.Invite); err != nil {
			return err
		}
	}
	if err := tx.DeleteBrokerValue(ctx, vault.BrokerClient, c.ID); err != nil {
		return err
	}
	if err := tx.DeletePendingAuthOf(ctx, c.Serial); err != nil {
		return err
	}
	return tx.Audit(ctx, vault.BrokerEvent{Event: vault.AuditBrokerClientRemoved, Client: c.ID})
}

// confirmWordsBefore is confirmWords for an invite: it gives up when the invite expires or ctx ends, though
// the read of the answer itself cannot be interrupted.
func (s *Service) confirmWordsBefore(ctx context.Context, expires time.Time, tty io.Writer, words []string, other string) (bool, error) {
	if err := showWords(tty, words, other); err != nil {
		return false, err
	}
	ctx, done := context.WithCancel(ctx)
	defer done()
	type answer struct {
		yes bool
		err error
	}
	answered, expired := make(chan answer, 1), make(chan struct{})
	go func() {
		yes, err := s.readYes()
		answered <- answer{yes, err}
	}()
	go func() {
		if s.until(ctx, expires) == nil {
			close(expired)
		}
	}()
	select {
	case a := <-answered:
		return a.yes, a.err
	case <-expired:
		return false, &Error{Code: "invite-expired", Exit: ExitUsage, Message: "the invite expired before the words were confirmed; make a new one"}
	case <-ctx.Done():
		return false, interrupted()
	}
}

// until waits for the clock to reach t.
func (s *Service) until(ctx context.Context, t time.Time) error {
	if s.d.Until != nil {
		return s.d.Until(ctx, t)
	}
	timer := time.NewTimer(t.Sub(s.now()))
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
