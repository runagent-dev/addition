package proxy_test

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"

	"github.com/runagent-dev/addition/internal/proxy"
	"github.com/runagent-dev/addition/internal/vault"
)

// An alias that was removed and used again names another record, which may be damaged and is never read.
func TestAReplacedRecordIsNeverReadByItsAlias(t *testing.T) {
	for name, damage := range map[string]string{
		"its credential": `UPDATE credentials SET access_token_encrypted = 'AAAA'`,
		"its account":    `UPDATE accounts SET scopes = 'not json'`,
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newVaultFixture(t, stamped(clientID))
			m := f.manager(f.store)
			err := f.store.WithImmediateTx(ctx, func(tx *vault.Tx) error {
				if err := tx.RemoveAccount(ctx, "gmail", "work"); err != nil {
					return err
				}
				acct, err := tx.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Subject: "9009"})
				if err != nil {
					return err
				}
				return tx.PutCredential(ctx, acct.ID, stamped(clientID))
			})
			if err != nil {
				t.Fatal(err)
			}
			home, _ := f.env.LookupEnv("ADDITION_HOME")
			db, err := sql.Open("sqlite", filepath.Join(home, "addition.db"))
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			if _, err := db.Exec(damage); err != nil {
				t.Fatal(err)
			}

			if _, err := m.Access(ctx); !errors.Is(err, proxy.ErrAccountChanged) {
				t.Errorf("Access = %v", err)
			}
			if _, err := m.Renew(ctx, oldAccess); !errors.Is(err, proxy.ErrAccountChanged) {
				t.Errorf("Renew = %v", err)
			}
		})
	}
}
