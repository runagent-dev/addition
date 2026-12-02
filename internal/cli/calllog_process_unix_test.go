//go:build unix

package cli

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/vault"
)

const helperEnv = "ADDITION_CALL_LOG_HELPER"

// TestCallLogHelperProcess is not a test: it is the addition process the tests below start and kill.
func TestCallLogHelperProcess(t *testing.T) {
	if os.Getenv(helperEnv) == "" {
		t.Skip("runs only as a helper process")
	}
	var args []string
	if err := json.Unmarshal([]byte(os.Getenv(helperEnv)), &args); err != nil {
		os.Exit(99)
	}
	pemData, err := os.ReadFile(os.Getenv("ADDITION_HELPER_CERT"))
	if err != nil {
		os.Exit(98)
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemData)
	d := deps{
		catalogFS:         os.DirFS(os.Getenv("ADDITION_HELPER_CATALOG")),
		env:               vault.OSEnv(),
		httpClient:        &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}, Timeout: time.Minute},
		loopbackProviders: true,
	}
	os.Exit(execute(args, os.Stdout, os.Stderr, d))
}

// helperProcess is an addition process running args against this harness's vault, catalog and fake API.
func (c *callHarness) helperProcess(args ...string) *exec.Cmd {
	c.t.Helper()
	dir := privateTempDir(c.t)
	catalogDir := filepath.Join(dir, "catalog")
	err := fs.WalkDir(c.deps.catalogFS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(c.deps.catalogFS, path)
		if err != nil {
			return err
		}
		target := filepath.Join(catalogDir, filepath.FromSlash(path))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600)
	})
	if err != nil {
		c.t.Fatal(err)
	}
	cert := filepath.Join(dir, "api.pem")
	pemData := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.api.srv.Certificate().Raw})
	if err := os.WriteFile(cert, pemData, 0o600); err != nil {
		c.t.Fatal(err)
	}
	encoded, _ := json.Marshal(args)
	cmd := exec.Command(os.Args[0], "-test.run=^TestCallLogHelperProcess$")
	cmd.Env = append(os.Environ(), helperEnv+"="+string(encoded), "ADDITION_HELPER_CATALOG="+catalogDir, "ADDITION_HELPER_CERT="+cert)
	return cmd
}

func TestAKilledCallLeavesOnlyStarted(t *testing.T) {
	c := newCallHarness(t)
	arrived := make(chan struct{}, 1)
	c.api.respond(func(_ int, _ http.ResponseWriter, r *http.Request) {
		arrived <- struct{}{}
		<-r.Context().Done()
	})
	cmd := c.helperProcess("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("the helper process never sent its request")
	}
	_ = cmd.Process.Kill()
	_ = cmd.Wait()

	_, events := eventsByCall(logRows(t, c.home))
	if len(events) != 1 {
		t.Fatalf("events = %v, want one call", events)
	}
	for _, e := range events {
		if strings.Join(e, ",") != "started" {
			t.Errorf("events = %v, want started only", e)
		}
	}
	if listed := c.logList(); len(listed) != 1 || listed[0].Outcome != "incomplete" {
		t.Errorf("log = %+v, want one incomplete call", listed)
	}
}

func TestCallsFromSeveralProcessesKeepOneValidChain(t *testing.T) {
	c := newCallHarness(t)
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := c.helperProcess("call", "gmail", "GET", "/gmail/v1/users/me/profile")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Errorf("helper: %v\n%s", err, out)
			}
		}()
	}
	wg.Wait()
	c.atTerminal()
	if v := decodeSummary(t, c.mustRun("log", "verify").stdout); v["ok"] != true || v["rows"] != float64(8) {
		t.Errorf("verify = %v, want 8 rows in a valid chain", v)
	}
}
