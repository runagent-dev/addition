package service

import (
	"context"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/brokerchan"
	"github.com/runagent-dev/addition/internal/vault"
)

// Not parallel: it reads the process's allocation counter.
func TestTheCredentialScanDoesNotCopyTheResponse(t *testing.T) {
	ctx := context.Background()
	env := vault.OSEnv()
	home := filepath.Join(t.TempDir(), "addition")
	env.LookupEnv = func(key string) (string, bool) {
		if key == "ADDITION_HOME" {
			return home, true
		}
		return "", false
	}
	if _, err := vault.Init(ctx, env, vault.InitOptions{KeyFile: true}); err != nil {
		t.Fatal(err)
	}
	st, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	calls := &callLog{store: st, seen: []string{"ya29.another-account-token-0001"}}
	body := []byte(strings.Repeat(`{"a":"%41\\\\n"} `, 1<<18))
	forward := &Forward{File: &brokerchan.File{Status: 200, ContentType: "application/json", Body: body}}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)

	failure := calls.withholdSecrets(ctx, forward, nil)

	runtime.ReadMemStats(&after)
	if failure != nil || forward.File == nil {
		t.Fatalf("a clean response was withheld: %v", failure)
	}
	if allocated := after.TotalAlloc - before.TotalAlloc; allocated > uint64(len(body))/4 {
		t.Errorf("scanning %d bytes allocated %d", len(body), allocated)
	}
}
