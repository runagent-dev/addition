package vault_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

func opsOf(t *testing.T, s *vault.Store) []vault.Op {
	t.Helper()
	ops, err := s.Ops(context.Background())
	if err != nil {
		t.Fatalf("Ops: %v", err)
	}
	return ops
}

func decodeFields[T any](t *testing.T, op vault.Op) T {
	t.Helper()
	var out T
	if err := json.Unmarshal(op.Body.Fields, &out); err != nil {
		t.Fatalf("op %s fields: %v", op.Body.Kind, err)
	}
	return out
}

// opsText is every op body in plaintext, to search for what must never be in one.
func opsText(t *testing.T, ops []vault.Op) string {
	t.Helper()
	data, err := json.Marshal(ops)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// rotation is the providers' rotation policy the tests merge under: Google's and GitHub's refresh tokens do not rotate.
func rotation(provider string) bool {
	switch provider {
	case "gmail", "google-drive", "google-calendar", "github":
		return false
	}
	return true
}

// tid is a fixed UUID for a short test name; names order as their ids do.
func tid(name string) string {
	b := make([]byte, 6)
	copy(b, name)
	return fmt.Sprintf("00000000-0000-4000-8000-%x", b)
}

// mkOp builds an op by hand, as another device would have written it.
func mkOp(t *testing.T, author string, seq int64, wall int64, record string, kind vault.OpKind, fields any) vault.Op {
	t.Helper()
	data, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return vault.Op{Author: author, Seq: seq, Body: vault.OpBody{
		Version: vault.OpVersion, HLC: vault.HLC{Wall: wall}, Origin: author, Record: record, Kind: kind, Fields: data,
	}}
}

// canonical is the synced content of the vault's tables. logOnly leaves out what is a device's own cache
// (refreshable access tokens, refresh tokens that stay home), which no op carries.
func canonical(t *testing.T, s *vault.Store, logOnly bool) string {
	t.Helper()
	snap, err := s.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	var lines []string
	for _, c := range snap.Clients {
		lines = append(lines, fmt.Sprintf("client %s %s %s %s", c.Provider, c.RecordID, c.ClientID, c.ClientSecret))
	}
	for _, a := range snap.Accounts {
		lines = append(lines, fmt.Sprintf("account %s:%s %s %s %q %q %v %s", a.Provider, a.Alias, a.RecordID, a.ConnectionID, a.Identity, a.Subject, a.Scopes, a.Status))
		cred, ok := snap.Credentials[a.ID]
		if !ok {
			continue
		}
		refreshable := cred.RefreshToken != "" || cred.AccessToken == ""
		access, expires, refresh := cred.AccessToken, cred.ExpiresAt.UTC().Format(time.RFC3339), cred.RefreshToken
		if logOnly && refreshable {
			access, expires = "", ""
		}
		if logOnly && !cred.RefreshPortable {
			refresh = ""
		}
		lines = append(lines, fmt.Sprintf("  credential %s %s %q %q %q portable=%v issuer=%s", cred.Kind, cred.TokenType, access, expires, refresh, cred.RefreshPortable, cred.IssuerClientID))
	}
	var defaults []string
	for p, alias := range snap.Defaults {
		defaults = append(defaults, "default "+p+" "+alias)
	}
	sort.Strings(defaults)
	return strings.Join(append(lines, defaults...), "\n")
}

// device drives random local writes on one vault, the way commands would.
type device struct {
	t     *testing.T
	s     *vault.Store
	f     *fakeEnv
	rng   *rand.Rand
	name  string
	count int
}

var (
	randomApps    = []string{"gmail", "google-drive", "github"}
	randomAliases = []string{"work", "home", "ci"}
)

func (d *device) token(kind string) string {
	d.count++
	return fmt.Sprintf("%s-%s-%d", kind, d.name, d.count)
}

func (d *device) randomCredential() vault.Credential {
	switch d.rng.Intn(4) {
	case 0:
		return vault.Credential{Kind: vault.KindAPIKey, AccessToken: d.token("apikey")}
	case 1:
		return vault.Credential{AccessToken: d.token("access"), RefreshToken: d.token("portable-refresh"), RefreshPortable: true,
			IssuerClientID: "client-" + d.name, ExpiresAt: d.f.env().Now().Add(time.Hour)}
	case 2:
		return vault.Credential{AccessToken: d.token("access"), RefreshToken: d.token("home-refresh"), ExpiresAt: d.f.env().Now().Add(time.Hour)}
	default:
		return vault.Credential{AccessToken: d.token("static-access")}
	}
}

// step makes one random write, moving the clock back or forward at times.
func (d *device) step() {
	t := d.t
	ctx := context.Background()
	if d.rng.Intn(5) == 0 {
		now := d.f.env().Now()
		d.f.now = now.Add(time.Duration(d.rng.Intn(7200)-3600) * time.Second)
	}
	app, alias := randomApps[d.rng.Intn(len(randomApps))], randomAliases[d.rng.Intn(len(randomAliases))]
	acct, err := d.s.GetAccount(ctx, app, alias)
	exists := err == nil
	if err != nil && !errors.Is(err, vault.ErrNotFound) {
		t.Fatal(err)
	}
	switch op := d.rng.Intn(8); {
	case op == 0:
		secret := d.token("secret")
		if err := d.s.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: "client-" + d.name + fmt.Sprint(d.rng.Intn(2)), ClientSecret: secret}); err != nil {
			t.Fatal(err)
		}
	case !exists || op == 1:
		err := d.s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
			if exists {
				acct.Identity, acct.Scopes, acct.Status = alias+"@"+d.name, []string{"s" + fmt.Sprint(d.rng.Intn(3))}, vault.AccountActive
				if _, err := tx.UpdateAccount(ctx, acct); err != nil {
					return err
				}
			} else if acct, err = tx.CreateAccount(ctx, vault.Account{Provider: app, Alias: alias, Identity: alias + "@" + d.name, Subject: "sub-" + alias, Scopes: []string{"s"}}); err != nil {
				return err
			}
			return tx.PutCredential(ctx, acct.ID, d.randomCredential())
		})
		if err != nil {
			t.Fatal(err)
		}
	case op == 2:
		cred, err := d.s.GetCredential(ctx, acct.ID)
		if errors.Is(err, vault.ErrNotFound) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		cred.AccessToken, cred.ExpiresAt = d.token("refreshed-access"), d.f.env().Now().Add(time.Hour)
		if d.rng.Intn(2) == 0 && cred.RefreshToken != "" {
			cred.RefreshToken = d.token("rotated-refresh")
		}
		if d.rng.Intn(3) == 0 {
			cred.IssuerClientID = "client-" + d.name
		}
		if err := d.s.RefreshCredential(ctx, acct.ID, cred); err != nil {
			t.Fatal(err)
		}
	case op == 3:
		acct.Status = map[bool]string{true: vault.AccountActive, false: vault.AccountNeedsReauth}[acct.Status != vault.AccountActive]
		if _, err := d.s.UpdateAccount(ctx, acct); err != nil {
			t.Fatal(err)
		}
	case op == 4:
		if err := d.s.RemoveAccount(ctx, app, alias); err != nil {
			t.Fatal(err)
		}
	case op == 5:
		if err := d.s.SetDefaultAccount(ctx, app, alias); err != nil {
			t.Fatal(err)
		}
	default:
		if err := d.s.WithImmediateTx(ctx, func(tx *vault.Tx) error {
			if err := tx.RemoveAccount(ctx, app, alias); err != nil {
				return err
			}
			created, err := tx.CreateAccount(ctx, vault.Account{Provider: app, Alias: alias, Identity: "replaced@" + d.name, Subject: "sub-other"})
			if err != nil {
				return err
			}
			return tx.PutCredential(ctx, created.ID, d.randomCredential())
		}); err != nil {
			t.Fatal(err)
		}
	}
}

func newDevice(t *testing.T, name string, seed int64) *device {
	s, f := newStore(t)
	return &device{t: t, s: s, f: f, rng: rand.New(rand.NewSource(seed)), name: name}
}

func sameState(a, b vault.State) bool { return reflect.DeepEqual(a, b) }

// downgradeToSchemaFive undoes schemas 7 and 6 on a vault, as a binary from before sync left it.
const downgradeToSchemaFive = `
	DROP TABLE IF EXISTS sync_state; DROP TABLE IF EXISTS sync_headers; DROP TABLE IF EXISTS sync_outbox;
	DROP TABLE IF EXISTS sync_seen; ALTER TABLE credentials DROP COLUMN refresh_home;
	DROP TABLE IF EXISTS sync_ops; DROP TABLE IF EXISTS sync_conflicts; DROP TABLE IF EXISTS credential_history;
	DROP TABLE IF EXISTS home_refresh_tokens; DROP TABLE IF EXISTS sync_groups; DROP TABLE IF EXISTS sync_record_groups;
	DROP TABLE IF EXISTS sync_connection_owners; DROP TABLE IF EXISTS upgrade_parked;
	DROP INDEX IF EXISTS accounts_by_record;
	ALTER TABLE accounts DROP COLUMN record_id; ALTER TABLE accounts DROP COLUMN connection_id;
	ALTER TABLE oauth_clients DROP COLUMN record_id;
	ALTER TABLE credentials DROP COLUMN issuer_client_id; ALTER TABLE credentials DROP COLUMN refresh_portable;
	DELETE FROM meta WHERE key LIKE 'device_%' OR key LIKE 'sync_%';
	UPDATE meta SET value = '5' WHERE key = 'schema_version'`
