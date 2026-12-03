package service

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

const internalMasterKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// internalVault is an initialised vault with gmail:work holding token, and a service over it.
func internalVault(t *testing.T, token string) (*Service, vault.Env, int64) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	vars := map[string]string{"ADDITION_HOME": home, "ADDITION_MASTER_KEY": internalMasterKey}
	env := vault.Env{LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Now: func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) }}
	ctx := context.Background()
	if _, err := vault.Init(ctx, env, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	acct, err := st.CreateAccount(ctx, vault.Account{Provider: "gmail", Alias: "work", Subject: "sub-1", Status: vault.AccountActive})
	if err != nil {
		t.Fatal(err)
	}
	if err := st.PutCredential(ctx, acct.ID, vault.Credential{AccessToken: token, TokenType: "Bearer"}); err != nil {
		t.Fatal(err)
	}
	s := New(Deps{Env: env, ReadOnly: true})
	t.Cleanup(s.Close)
	return s, env, acct.ID
}

func TestRedactorReadsTheSecretsAgainOnlyAfterTheVaultChanges(t *testing.T) {
	t.Parallel()
	s, env, id := internalVault(t, "ya29.first-token")
	loads := 0
	s.hooks.secretsLoaded = func() { loads++ }
	ctx := context.Background()
	for range 3 {
		redact, err := s.Redactor(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if got := redact("x ya29.first-token y"); got != "x [redacted] y" {
			t.Fatalf("redact = %q", got)
		}
	}
	if loads != 1 {
		t.Fatalf("three answers over an unchanged vault read the secrets %d times, want 1", loads)
	}

	other, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 10 {
		if _, err := other.AppendCall(ctx, vault.CallRecord{CallID: strings.Repeat("c", i+1), Event: vault.CallStarted, Provider: "gmail", Method: "GET"}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Redactor(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if loads != 1 {
		t.Fatalf("ten logged calls made the redactor read the secrets %d times, want none", loads-1)
	}
	if err := other.PutCredential(ctx, id, vault.Credential{AccessToken: "ya29.second-token", TokenType: "Bearer"}); err != nil {
		t.Fatal(err)
	}
	_ = other.Close()
	redact, err := s.Redactor(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := redact("ya29.second-token"); got != "[redacted]" || loads != 2 {
		t.Errorf("after another process stored a token: redact = %q after %d loads, want it redacted after 2", got, loads)
	}
}

func TestSecretFormsCoverJSONEscapes(t *testing.T) {
	t.Parallel()
	secret := "ab/c<é"
	forms := secretForms([]string{secret})
	for _, spelled := range []string{
		`ab\/c<é`,
		`ab/c<é`,
		`ab/c<é`,
		`ab/c<é`,
		`ab/c<é`,
		`ab/c<é`,
	} {
		if scrub("<"+spelled+">", forms) != "<[redacted]>" {
			t.Errorf("the JSON spelling %s of the secret is not redacted", spelled)
		}
	}
}

func TestLogListNeverOpensABodysDetails(t *testing.T) {
	t.Parallel()
	s, env, id := internalVault(t, "ya29.token")
	ctx := context.Background()
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	legacy, _ := json.Marshal(CallDetails{Path: "/old"})
	if _, err := st.AppendCall(ctx, vault.CallRecord{CallID: "legacy", Event: vault.CallStarted, Provider: "gmail", Method: "GET", Details: legacy}); err != nil {
		t.Fatal(err)
	}
	for i := range 6 {
		call := strings.Repeat(string(rune('a'+i)), 4)
		for _, event := range []string{vault.CallStarted, vault.CallFinished} {
			d := CallDetails{Path: "/p"}
			details, _ := json.Marshal(d)
			if _, err := st.AppendCall(ctx, vault.CallRecord{CallID: call, Event: event, AccountID: id, Provider: "gmail", Method: "GET", Status: 200,
				Details: details, Summary: summarize(d)}); err != nil {
				t.Fatal(err)
			}
		}
	}
	_ = st.Close()
	opened := 0
	s.hooks.detailsOpened = func() { opened++ }
	page, err := s.CallLogPage(ctx, LogFilter{Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(page.Calls) != 2 || page.Next == 0 || opened != 0 {
		t.Errorf("a page of 2 of 6 calls opened %d rows' details (calls %d, next %d); want none", opened, len(page.Calls), page.Next)
	}
	all, err := s.CallLogPage(ctx, LogFilter{})
	if err != nil || len(all.Calls) != 7 || all.Calls[6].Path != "/old" || opened != 1 {
		t.Fatalf("a row from before summaries: path %q after %d detail reads (%v); want /old after 1", all.Calls[6].Path, opened, err)
	}
	if err := s.PrepareVault(ctx); err != nil {
		t.Fatal(err)
	}
	if again, _ := s.CallLogPage(ctx, LogFilter{}); again.Calls[6].Path != "/old" || opened != 1 {
		t.Errorf("after PrepareVault the old row still needed its details read (%d reads)", opened)
	}
	for _, c := range page.Calls {
		if c.Path != "/p" {
			t.Errorf("call %s path = %q, want it from the row's summary", c.CallID, c.Path)
		}
	}
}
