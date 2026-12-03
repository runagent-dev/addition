package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/runagent-dev/addition/internal/vault"
)

// maxPendingPerGrant bounds the authorizations one grant keeps waiting; the oldest gives way.
const maxPendingPerGrant = 8

// delegatedConnect is a connect the broker makes for one client, under the grant its request was admitted with.
// A nil one is a connect by this machine's own person, which nothing here limits.
type delegatedConnect struct {
	b      *Broker
	client clientRecord
}

// connectRefused is one text for everything a client may not connect: it depends on the client's own name alone.
func connectRefused(client string) *Error {
	return &Error{Code: "not-granted", Exit: ExitPolicyDenied, Message: fmt.Sprintf("this client's grant does not let it connect "+
		"that account: with connect granted it may reconnect an account of its grant and, if new accounts are allowed, add one "+
		"as %s<alias>", vault.ClientNamespace(client))}
}

func reservedAlias() *Error {
	return &Error{Code: "reserved-alias", Exit: ExitUsage,
		Message: "aliases containing -- are kept for the accounts broker clients add; choose another alias"}
}

// refuseReserved keeps a person from creating a reserved alias; one that already exists may be connected again.
func refuseReserved(ctx context.Context, st *vault.Store, app, alias string) error {
	if !vault.ReservedAlias(alias) {
		return nil
	}
	switch _, err := st.GetAccount(ctx, app, alias); {
	case errors.Is(err, vault.ErrNotFound):
		return reservedAlias()
	case err != nil:
		return vaultError(err)
	}
	return nil
}

// ownAlias reports an alias in client's namespace, <client>--<rest>.
func ownAlias(client, alias string) bool {
	rest, ok := strings.CutPrefix(alias, vault.ClientNamespace(client))
	return ok && rest != "" && rest[0] != '-' && rest[0] != '_' && !vault.ReservedAlias(rest)
}

func roomInGrant(client clientRecord) error {
	if len(client.Accounts) >= maxGrantAccounts {
		return &Error{Code: "grant-full", Exit: ExitUsage, Message: fmt.Sprintf(
			"this client's grant already holds %d accounts, so it takes no new one", maxGrantAccounts)}
	}
	return nil
}

// grant reads the admitted grant as it is now, which must still be live and include connect.
func (d *delegatedConnect) grant(ctx context.Context, r BrokerReader) (clientRecord, error) {
	client, err := d.b.current(ctx, r, d.client)
	switch {
	case errors.Is(err, ErrBrokerDenied):
		return client, remoteDenied()
	case err != nil:
		return client, vaultError(err)
	case !client.Connect:
		return client, connectRefused(d.client.Name)
	}
	return client, nil
}

// live is checked before each request to a provider.
func (d *delegatedConnect) live(ctx context.Context) error {
	if d == nil {
		return nil
	}
	_, err := d.grant(ctx, d.b.store)
	return err
}

// target is what app:alias is to this client: an account of its grant, or a free alias of its namespace. Anything
// else is one refusal, decided without reading another account's row.
func (d *delegatedConnect) target(ctx context.Context, st *vault.Store, app, alias string) (*ExpectedConnection, error) {
	client, err := d.grant(ctx, st)
	if err != nil {
		return nil, err
	}
	granted, err := st.AccountsByRecord(ctx, client.Accounts)
	if err != nil {
		return nil, vaultError(err)
	}
	if i := slices.IndexFunc(granted, func(a vault.Account) bool { return a.Provider == app && a.Alias == alias }); i >= 0 {
		return &ExpectedConnection{Record: granted[i].RecordID, Connection: granted[i].ConnectionID}, nil
	}
	if !client.ConnectNew || !ownAlias(client.Name, alias) {
		return nil, connectRefused(client.Name)
	}
	switch _, err := st.GetAccount(ctx, app, alias); {
	case err == nil:
		return nil, connectRefused(client.Name)
	case !errors.Is(err, vault.ErrNotFound):
		return nil, vaultError(err)
	}
	return &ExpectedConnection{Absent: true}, roomInGrant(client)
}

// permit checks the grant still covers the target the flow started with. Inside the storing transaction it is the
// last word, under the writer lock.
func (d *delegatedConnect) permit(ctx context.Context, r BrokerReader, expect *ExpectedConnection) (clientRecord, error) {
	if d == nil {
		return clientRecord{}, nil
	}
	client, err := d.grant(ctx, r)
	switch {
	case err != nil:
		return client, err
	case expect.Absent && !client.ConnectNew, !expect.Absent && !slices.Contains(client.Accounts, expect.Record):
		return client, connectRefused(client.Name)
	case expect.Absent:
		return client, roomInGrant(client)
	}
	return client, nil
}

// adopt adds an account the client created to its grant, in the transaction that stored it.
func (d *delegatedConnect) adopt(ctx context.Context, tx *vault.Tx, acct vault.Account, expect *ExpectedConnection) error {
	if d == nil || !expect.Absent {
		return nil
	}
	client, err := d.grant(ctx, tx)
	if err != nil {
		return err
	}
	client.Accounts = append(slices.Clone(client.Accounts), acct.RecordID)
	return writeRecord(ctx, tx, vault.BrokerClient, client.ID, client)
}

func (d *delegatedConnect) clientID() string {
	if d == nil {
		return ""
	}
	return d.client.ID
}

// pendingBinding is what a pending authorization is tied to: the grant that started it and the connection it may
// replace. An empty Record means the alias was free.
type pendingBinding struct {
	Client     string `json:"client"`
	Serial     string `json:"serial"`
	Record     string `json:"record"`
	Connection string `json:"connection"`
}

// keepPending stores a client's authorization, bound to its grant and to the target as it is under the lock.
func (d *delegatedConnect) keepPending(ctx context.Context, st *vault.Store, pending vault.PendingAuth, expect *ExpectedConnection) error {
	return txError(st.WithImmediateTx(ctx, func(tx *vault.Tx) error {
		client, err := d.permit(ctx, tx, expect)
		if err != nil {
			return err
		}
		if err := expect.check(tx.GetAccount(ctx, pending.Provider, pending.Alias)); err != nil {
			return err
		}
		binding, err := json.Marshal(pendingBinding{Client: client.ID, Serial: client.Serial, Record: expect.Record, Connection: expect.Connection})
		if err != nil {
			return err
		}
		pending.Grant, pending.Binding = client.Serial, string(binding)
		if err := tx.TrimPendingAuth(ctx, client.Serial, maxPendingPerGrant-1); err != nil {
			return err
		}
		return tx.PutPendingAuth(ctx, pending)
	}))
}

// started is the target a pending authorization was made for, if d is who made it. One another grant or this
// machine's person started is, to d, one that does not exist.
func (d *delegatedConnect) started(pending vault.PendingAuth) (*ExpectedConnection, error) {
	if d == nil {
		if pending.Grant != "" || pending.Binding != "" {
			return nil, pendingError(vault.ErrNotFound)
		}
		return nil, nil
	}
	var bound pendingBinding
	if json.Unmarshal([]byte(pending.Binding), &bound) != nil || bound.Client != d.client.ID || bound.Serial != d.client.Serial {
		return nil, pendingError(vault.ErrNotFound)
	}
	return &ExpectedConnection{Record: bound.Record, Connection: bound.Connection, Absent: bound.Record == ""}, nil
}

// stillTheTarget refuses to go on with an authorization whose grant or target changed since it started.
func (d *delegatedConnect) stillTheTarget(ctx context.Context, st *vault.Store, pending vault.PendingAuth, expect *ExpectedConnection) error {
	if d == nil {
		return nil
	}
	if _, err := d.permit(ctx, st, expect); err != nil {
		return err
	}
	err := expect.check(st.GetAccount(ctx, pending.Provider, pending.Alias))
	if err == nil {
		return nil
	}
	if _, changed := errors.AsType[*Error](err); changed {
		_ = st.DeleteUnclaimedPendingAuth(context.WithoutCancel(ctx), pending.State)
	}
	return commitError(err)
}
