package vault

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// An Op is one synced write. Author and Seq say which device appended it to its log and where; S1b
// carries them in the op's signed core header. Body is what S1b seals with the group key, unchanged:
//
//	{"v":1,"hlc":{"wall":<unix ms>,"logical":<n>},"origin":"<device id>","record":"<record id>","kind":"<kind>","fields":{…}}
//
// origin is the device that first wrote the op and hlc its time then; both survive re-publishing, so the
// merge order never changes. Fields depend on kind: ClientFields, ConnectionFields, StatusFields,
// TombstoneFields or DefaultFields.
type Op struct {
	Author string `json:"author"`
	Seq    int64  `json:"seq"`
	Body   OpBody `json:"body"`
}

// OpVersion is the body format this binary writes and reads.
const OpVersion = 1

type OpBody struct {
	Version int             `json:"v"`
	HLC     HLC             `json:"hlc"`
	Origin  string          `json:"origin"`
	Record  string          `json:"record"`
	Kind    OpKind          `json:"kind"`
	Fields  json.RawMessage `json:"fields"`
}

type OpKind string

const (
	// OpClient sets the OAuth client of an identity root; its record is the client's id.
	OpClient OpKind = "client"
	// OpConnection is an account's whole connection: identity, scopes, status and credential; its record is the account's id.
	OpConnection OpKind = "connection"
	// OpStatus is a status judged on one connection of an account.
	OpStatus OpKind = "status"
	// OpTombstone removes an account for good; its record is the account's id.
	OpTombstone OpKind = "tombstone"
	// OpDefault names a provider's default account; its record is the provider id.
	OpDefault OpKind = "default"
)

// ClientFields: Replaces is the client record this one replaced on its device, empty for the first.
type ClientFields struct {
	Root         string `json:"root"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	Replaces     string `json:"replaces,omitempty"`
}

type ConnectionFields struct {
	Provider     string            `json:"provider"`
	Alias        string            `json:"alias"`
	ConnectionID string            `json:"connection_id"`
	Identity     string            `json:"identity"`
	Subject      string            `json:"subject"`
	Scopes       []string          `json:"scopes"`
	Status       string            `json:"status"`
	Credential   *CredentialFields `json:"credential,omitempty"`
}

// CredentialFields is the part of a credential that syncs. A refreshable credential carries its refresh
// token, or, when that token must stay on the device that connected it, only RefreshHome naming that
// device; its access token is a cache each device refreshes. A credential that cannot be refreshed
// carries its access token and expiry: they are the credential.
type CredentialFields struct {
	Kind           string    `json:"kind"`
	TokenType      string    `json:"token_type"`
	AccessToken    string    `json:"access_token,omitempty"`
	ExpiresAt      time.Time `json:"expires_at,omitzero"`
	RefreshToken   string    `json:"refresh_token,omitempty"`
	RefreshHome    string    `json:"refresh_home,omitempty"`
	IssuerClientID string    `json:"issuer_client_id,omitempty"`
}

func (c *CredentialFields) refreshable() bool {
	return c != nil && (c.RefreshToken != "" || c.RefreshHome != "")
}

type StatusFields struct {
	ConnectionID string `json:"connection_id"`
	Status       string `json:"status"`
}

type TombstoneFields struct {
	Provider string `json:"provider"`
	Alias    string `json:"alias"`
}

// DefaultFields: Account is the record id of the default account.
type DefaultFields struct {
	Provider string `json:"provider"`
	Account  string `json:"account"`
}

func opSlot(author string, seq int64) slot {
	return slot{"sync_ops", author + "/" + strconv.FormatInt(seq, 10), "body_encrypted"}
}

// journal collects the records a transaction wrote, so it appends one op per record when it commits.
type journal struct {
	entries  []*journalEntry
	accounts map[int64]*journalEntry
	clients  map[string]*journalEntry
	defaults map[string]*journalEntry
}

type journalEntry struct {
	kind OpKind
	// accounts
	accountID          int64
	connection, status bool
	removed            bool
	tombstone          TombstoneFields
	record             string
	// clients: the client record the root held before this transaction
	root, replaces string
	// defaults
	provider string
}

func newJournal() *journal {
	return &journal{accounts: map[int64]*journalEntry{}, clients: map[string]*journalEntry{}, defaults: map[string]*journalEntry{}}
}

var errOutsideTx = errors.New("vault writes must run inside a transaction")

func (o ops) noteAccount(accountID int64) (*journalEntry, error) {
	if o.journal == nil {
		return nil, errOutsideTx
	}
	e, ok := o.journal.accounts[accountID]
	if !ok {
		e = &journalEntry{kind: OpConnection, accountID: accountID}
		o.journal.accounts[accountID] = e
		o.journal.entries = append(o.journal.entries, e)
	}
	return e, nil
}

func (o ops) noteTombstone(accountID int64, record string, t TombstoneFields) error {
	if o.journal == nil {
		return errOutsideTx
	}
	if e, ok := o.journal.accounts[accountID]; ok {
		e.removed = true
	}
	o.journal.entries = append(o.journal.entries, &journalEntry{kind: OpTombstone, record: record, tombstone: t})
	return nil
}

func (o ops) noteClient(root, before string) error {
	if o.journal == nil {
		return errOutsideTx
	}
	if _, ok := o.journal.clients[root]; !ok {
		e := &journalEntry{kind: OpClient, root: root, replaces: before}
		o.journal.clients[root] = e
		o.journal.entries = append(o.journal.entries, e)
	}
	return nil
}

func (o ops) noteDefault(provider string) error {
	if o.journal == nil {
		return errOutsideTx
	}
	if _, ok := o.journal.defaults[provider]; !ok {
		e := &journalEntry{kind: OpDefault, provider: provider}
		o.journal.defaults[provider] = e
		o.journal.entries = append(o.journal.entries, e)
	}
	return nil
}

// flushJournal appends the transaction's ops, in the order their records were first written, and returns them.
func (o ops) flushJournal(ctx context.Context) ([]Op, error) {
	if o.journal == nil || len(o.journal.entries) == 0 {
		return nil, nil
	}
	author, err := o.deviceID(ctx)
	if err != nil {
		return nil, err
	}
	var appended []Op
	for _, e := range o.journal.entries {
		record, kind, fields, err := o.journalOp(ctx, author, e)
		if err != nil {
			return appended, err
		}
		if fields == nil {
			continue
		}
		op, err := o.appendLocalOp(ctx, author, record, kind, fields)
		if err != nil {
			return appended, err
		}
		appended = append(appended, op)
		if err := o.bindConnection(ctx, op); err != nil {
			return appended, err
		}
		if op.Body.Kind == OpConnection {
			if err := o.recordHistory(ctx, op); err != nil {
				return appended, err
			}
		}
	}
	o.journal.entries = nil
	return appended, nil
}

// commitJournal appends the transaction's ops and applies them to the groups they touch, so a local write
// settles alias ownership and conflicts exactly as a rebuild would.
func (o ops) commitJournal(ctx context.Context) error {
	appended, err := o.flushJournal(ctx)
	if err != nil {
		return err
	}
	return o.applyOps(ctx, appended)
}

// journalOp reads the record's state as the transaction leaves it; nil fields means no op.
func (o ops) journalOp(ctx context.Context, author string, e *journalEntry) (string, OpKind, any, error) {
	switch e.kind {
	case OpTombstone:
		return e.record, OpTombstone, e.tombstone, nil
	case OpClient:
		c, err := o.GetOAuthClient(ctx, e.root)
		if errors.Is(err, ErrNotFound) {
			return "", "", nil, nil
		}
		if err != nil {
			return "", "", nil, err
		}
		return c.RecordID, OpClient, ClientFields{Root: c.Provider, ClientID: c.ClientID, ClientSecret: c.ClientSecret, Replaces: e.replaces}, nil
	case OpDefault:
		alias, err := o.DefaultAccount(ctx, e.provider)
		if errors.Is(err, ErrNotFound) {
			return "", "", nil, nil
		}
		if err != nil {
			return "", "", nil, err
		}
		acct, err := o.GetAccount(ctx, e.provider, alias)
		if errors.Is(err, ErrNotFound) {
			return "", "", nil, nil
		}
		if err != nil {
			return "", "", nil, err
		}
		return e.provider, OpDefault, DefaultFields{Provider: e.provider, Account: acct.RecordID}, nil
	}
	if e.removed || !e.connection && !e.status {
		return "", "", nil, nil
	}
	acct, err := o.accountByID(ctx, e.accountID)
	if err != nil {
		return "", "", nil, err
	}
	if !e.connection {
		return acct.RecordID, OpStatus, StatusFields{ConnectionID: acct.ConnectionID, Status: acct.Status}, nil
	}
	conn := ConnectionFields{Provider: acct.Provider, Alias: acct.Alias, ConnectionID: acct.ConnectionID, Identity: acct.Identity,
		Subject: acct.Subject, Scopes: nonNil(acct.Scopes), Status: acct.Status}
	cred, err := o.GetCredential(ctx, acct.ID)
	if err == nil {
		conn.Credential = syncedCredential(cred, author)
	} else if !errors.Is(err, ErrNotFound) {
		return "", "", nil, err
	}
	return acct.RecordID, OpConnection, conn, nil
}

// syncedCredential is the part of c that may leave this device (home names it).
func syncedCredential(c Credential, home string) *CredentialFields {
	f := &CredentialFields{Kind: c.Kind, TokenType: c.TokenType, IssuerClientID: c.IssuerClientID}
	switch {
	case c.RefreshHome != "" && c.RefreshToken == "":
		f.RefreshHome = c.RefreshHome
	case c.Kind == KindAPIKey || c.RefreshToken == "":
		f.AccessToken, f.ExpiresAt = c.AccessToken, c.ExpiresAt.UTC()
	case c.RefreshPortable:
		f.RefreshToken = c.RefreshToken
	default:
		f.RefreshHome = home
	}
	return f
}

func sameSyncedCredential(a, b Credential) bool {
	x, y := syncedCredential(a, "home"), syncedCredential(b, "home")
	xExpiry, yExpiry := x.ExpiresAt, y.ExpiresAt
	x.ExpiresAt, y.ExpiresAt = time.Time{}, time.Time{}
	return *x == *y && xExpiry.Equal(yExpiry)
}

func (o ops) appendLocalOp(ctx context.Context, author, record string, kind OpKind, fields any) (Op, error) {
	data, err := json.Marshal(fields)
	if err != nil {
		return Op{}, err
	}
	hlc, err := o.tickHLC(ctx)
	if err != nil {
		return Op{}, err
	}
	var last int64
	if err := o.q.QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0) FROM sync_ops WHERE author = ?`, author).Scan(&last); err != nil {
		return Op{}, err
	}
	op := Op{Author: author, Seq: last + 1, Body: OpBody{Version: OpVersion, HLC: hlc, Origin: author, Record: record, Kind: kind, Fields: data}}
	op, err = canonicalOp(op)
	if err != nil {
		return Op{}, err
	}
	return op, o.insertOp(ctx, op)
}

func (o ops) insertOp(ctx context.Context, op Op) error {
	body, err := json.Marshal(op.Body)
	if err != nil {
		return err
	}
	sealed, err := o.seal(opSlot(op.Author, op.Seq), string(body))
	if err != nil {
		return err
	}
	if _, err := o.q.ExecContext(ctx, `INSERT INTO sync_ops (author, seq, body_encrypted) VALUES (?, ?, ?)`, op.Author, op.Seq, sealed); err != nil {
		return err
	}
	if op.Body.Kind == OpClient {
		return o.recordClientHistory(ctx, op)
	}
	return nil
}

func (o ops) loadOps(ctx context.Context) ([]Op, error) {
	rows, err := o.q.QueryContext(ctx, `SELECT author, seq, body_encrypted FROM sync_ops ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Op
	for rows.Next() {
		var op Op
		var sealed string
		if err := rows.Scan(&op.Author, &op.Seq, &sealed); err != nil {
			return nil, err
		}
		body, err := o.open(opSlot(op.Author, op.Seq), sealed)
		if err != nil {
			return nil, fmt.Errorf("op %s/%d: %w", op.Author, op.Seq, err)
		}
		if err := json.Unmarshal([]byte(body), &op.Body); err != nil {
			return nil, fmt.Errorf("%w: op %s/%d is malformed", ErrCorrupt, op.Author, op.Seq)
		}
		out = append(out, op)
	}
	return out, rows.Err()
}

// Ops returns the op log in the order this vault appended it, bodies opened.
func (s *Store) Ops(ctx context.Context) ([]Op, error) { return s.loadOps(ctx) }
