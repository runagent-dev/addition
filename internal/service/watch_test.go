package service_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

// watchedService is a service whose polls wait for a tick from the test.
func watchedService(t *testing.T) (*service.Service, vault.Env, chan struct{}) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": filepath.Join(dir, "home"), "ADDITION_MASTER_KEY": testMasterKey}
	env := vault.Env{
		LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Now:       func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) },
	}
	tick := make(chan struct{})
	s := service.New(service.Deps{
		CatalogFS: shared.FS, GuideFS: shared.Guide, Env: env, Version: "test",
		Sleep: func(ctx context.Context, _ time.Duration) error {
			select {
			case <-tick:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
	})
	return s, env, tick
}

func TestWatchVaultReportsWritesFromElsewhereButNotItsOwnReads(t *testing.T) {
	s, env, tick := watchedService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := s.Init(ctx, vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	polls := make(chan bool)
	done := make(chan error, 1)
	go func() {
		done <- s.WatchVault(ctx, func(changed bool) error {
			select {
			case polls <- changed:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		})
	}()
	next := func() bool {
		t.Helper()
		select {
		case changed := <-polls:
			return changed
		case err := <-done:
			t.Fatalf("WatchVault ended: %v", err)
		case <-time.After(10 * time.Second):
			t.Fatal("no poll")
		}
		return false
	}

	if next() {
		t.Error("the first poll reported a change")
	}
	if _, err := s.Doctor(ctx, service.DoctorOptions{}); err != nil {
		var typed *service.Error
		if !errors.As(err, &typed) || typed.Code != "needs-action" {
			t.Fatal(err)
		}
	}
	if _, err := s.ListAccounts(ctx); err != nil {
		t.Fatal(err)
	}
	tick <- struct{}{}
	if next() {
		t.Error("reading the doctor report and the accounts was reported as a change")
	}

	other, err := vault.Open(ctx, env)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.SetCallLogRetention(ctx, 30); err != nil {
		t.Fatal(err)
	}
	tick <- struct{}{}
	if !next() {
		t.Error("a commit from another store was not reported")
	}
}

func TestWatchVaultWaitsForAVaultThatDoesNotExistYet(t *testing.T) {
	s, _, tick := watchedService(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	polls := make(chan bool)
	done := make(chan error, 1)
	go func() {
		done <- s.WatchVault(ctx, func(changed bool) error { polls <- changed; return nil })
	}()

	if <-polls {
		t.Error("a missing vault was reported as a change")
	}
	if _, err := s.Init(context.Background(), vault.InitOptions{}); err != nil {
		t.Fatal(err)
	}
	tick <- struct{}{}
	if !<-polls {
		t.Error("the vault appearing was not reported")
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("cancelling ended WatchVault with %v, want nil", err)
	}
}
