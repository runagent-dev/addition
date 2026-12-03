package service

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zalando/go-keyring"

	"github.com/runagent-dev/addition/internal/catalog"
	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

func exposureFixture(t *testing.T) (*catalog.Catalog, *vault.Store) {
	t.Helper()
	keyring.MockInit()
	home := filepath.Join(t.TempDir(), "home")
	env := vault.Env{LookupEnv: func(k string) (string, bool) {
		if k == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}, GOOS: "linux", Now: func() time.Time { return time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC) }}
	ctx := context.Background()
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	c, err := catalog.Load(shared.FS)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"old-client.apps.googleusercontent.com", "new-client.apps.googleusercontent.com"} {
		if err := st.PutOAuthClient(ctx, vault.OAuthClient{Provider: "google", ClientID: id, ClientSecret: "secret-" + id}); err != nil {
			t.Fatal(err)
		}
	}
	acct, _ := st.CreateAccount(ctx, vault.Account{Provider: "github", Alias: "gone", Identity: "gone@example"})
	_ = st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: "gho_gone"})
	if err := st.RemoveAccount(ctx, "github", "gone"); err != nil {
		t.Fatal(err)
	}
	return c, st
}

func TestTheRemovalListNamesReplacedClients(t *testing.T) {
	c, st := exposureFixture(t)
	steps, err := exposureList(context.Background(), c, st, map[string]bool{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var clients []string
	for _, s := range steps {
		if s.Client != "" {
			clients = append(clients, s.ClientID)
		}
	}
	if len(clients) != 2 || !strings.Contains(strings.Join(clients, " "), "old-client") {
		t.Errorf("clients listed = %v, want the replaced one too", clients)
	}
}

func TestStatusNamesExposedClientsAndDeletedAccounts(t *testing.T) {
	c, st := exposureFixture(t)
	ctx := context.Background()
	history, _ := st.ClientHistory(ctx)
	accounts, _ := st.CredentialHistory(ctx)
	var oldClient vault.ClientHistoryEntry
	for _, h := range history {
		if strings.HasPrefix(h.ClientID, "old-client") {
			oldClient = h
		}
	}
	exposed := []syncengine.Exposure{
		{Record: oldClient.Records[0], Kind: "client", Provider: oldClient.Root, ClientID: oldClient.ClientID},
		{Record: accounts[0].AccountRecordID, Kind: "connection", Connection: accounts[0].ConnectionID},
	}
	steps, err := exposedSteps(ctx, c, st, exposed)
	if err != nil {
		t.Fatal(err)
	}
	var named []string
	for _, s := range steps {
		named = append(named, s.Account+s.ClientID+" "+s.Step)
	}
	text := strings.Join(named, "\n")
	if !strings.Contains(text, "old-client") || !strings.Contains(text, "github:gone") || !strings.Contains(text, "no longer stored") {
		t.Errorf("exposed steps = %s", text)
	}
}

func TestStatusGivesStepsForExposedOpsThatNeverEnteredTheHistory(t *testing.T) {
	c, st := exposureFixture(t)
	exposed := []syncengine.Exposure{
		{Record: "00000000-0000-4000-8000-0000000000e1", Kind: "connection", Provider: "github", Alias: "refused", Credential: "oauth2", Connection: "00000000-0000-4000-8000-0000000000c1"},
		{Record: "00000000-0000-4000-8000-0000000000e2", Kind: "client", Provider: "google", ClientID: "refused-client.apps.googleusercontent.com"},
	}
	steps, err := exposedSteps(context.Background(), c, st, exposed)
	if err != nil {
		t.Fatal(err)
	}
	var text []string
	for _, s := range steps {
		text = append(text, s.Account+s.ClientID+" "+s.Step)
	}
	joined := strings.Join(text, "\n")
	if !strings.Contains(joined, "github:refused") || !strings.Contains(joined, "refused-client") {
		t.Errorf("steps = %s", joined)
	}
}
