package service_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
	"github.com/runagent-dev/addition/shared"
)

const (
	testToken     = "pk_live_0123456789abcdef"
	testMasterKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"
)

// newTestService is an initialised vault and a token app whose API is a local TLS server.
func newTestService(t *testing.T) *service.Service {
	t.Helper()
	api := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/v1/me":
			fmt.Fprint(w, `{"id":4242,"login":"octo"}`)
		default:
			fmt.Fprint(w, `{"path":"`+r.URL.Path+`"}`)
		}
	}))
	t.Cleanup(api.Close)
	host := strings.TrimPrefix(api.URL, "https://")

	home := filepath.Join(t.TempDir(), "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	vars := map[string]string{"ADDITION_HOME": home, "ADDITION_MASTER_KEY": testMasterKey}
	env := vault.Env{
		LookupEnv: func(k string) (string, bool) { v, ok := vars[k]; return v, ok },
		Now:       func() time.Time { return time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC) },
	}
	s := service.New(service.Deps{
		CatalogFS:         withTokenApp(t, host),
		GuideFS:           shared.Guide,
		Env:               env,
		HTTPClient:        api.Client(),
		LoopbackProviders: true,
		Version:           "test",
	})
	if _, err := s.Init(context.Background(), vault.InitOptions{}); err != nil {
		t.Fatalf("init: %v", err)
	}
	return s
}

func withTokenApp(t *testing.T, host string) fs.FS {
	t.Helper()
	out := fstest.MapFS{}
	err := fs.WalkDir(shared.FS, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(shared.FS, path)
		out[path] = &fstest.MapFile{Data: data}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	out["providers/tokenapp.yaml"] = &fstest.MapFile{Data: []byte(fmt.Sprintf(`id: "tokenapp"
name: "Token App"
auth_type: "api_key"
api_key:
  create_url: "https://tokenapp.example/settings/tokens"
  token_prefix: "pk_"
  identity:
    path: "/v1/me"
    field: "login"
    subject_field: "id"
api:
  base_url: "https://%s"
  allowed_hosts:
    - %q
  auth_header: "Authorization"
  auth_prefix: "Bearer"
  probe_path: "/v1/me"
`, host, host))}
	return out
}

func connectToken(t *testing.T, s *service.Service) service.ConnectOutcome {
	t.Helper()
	out, err := s.Connect(context.Background(), service.ConnectOptions{
		App: "tokenapp", Alias: "me", Token: func(context.Context) (string, error) { return testToken, nil },
	})
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return out
}

func TestConnectWithATokenReturnsTheStoredAccount(t *testing.T) {
	s := newTestService(t)

	out := connectToken(t, s)

	if out.Pending != nil || out.Result == nil {
		t.Fatalf("outcome = %+v, want a connected result", out)
	}
	got := *out.Result
	if got.Provider != "tokenapp" || got.Alias != "me" || got.Identity != "octo" || got.Method != "api_key" || !got.Created {
		t.Errorf("result = %+v", got)
	}
}

func TestListAccountsReturnsTypedRows(t *testing.T) {
	s := newTestService(t)
	connectToken(t, s)

	rows, err := s.ListAccounts(context.Background())

	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Provider != "tokenapp" || rows[0].Alias != "me" || rows[0].Method != "api_key" || !rows[0].ScopesReady {
		t.Errorf("rows = %+v", rows)
	}
}

func TestCallWritesTheResponseBodyToTheWriter(t *testing.T) {
	s := newTestService(t)
	connectToken(t, s)
	var body bytes.Buffer

	saved, err := s.Call(context.Background(), service.CallOptions{App: "tokenapp", Account: "me", Method: "GET", Path: "/v1/things"}, &body)

	if err != nil {
		t.Fatal(err)
	}
	if saved != nil {
		t.Errorf("saved = %+v, want nil without an output file", saved)
	}
	if body.String() != `{"path":"/v1/things"}` {
		t.Errorf("body = %q", body.String())
	}
}

func TestAnUnknownAccountIsATypedError(t *testing.T) {
	s := newTestService(t)

	_, err := s.ShowAccount(context.Background(), "tokenapp:nobody")

	var typed *service.Error
	if !errors.As(err, &typed) || typed.Code != "not-connected" || typed.Exit != service.ExitNeedsConnect {
		t.Errorf("err = %#v, want a not-connected Error with exit 3", err)
	}
}

func TestNoReturnedValueCarriesTheToken(t *testing.T) {
	s := newTestService(t)
	ctx := context.Background()
	connected := connectToken(t, s)
	listed, err := s.ListAccounts(ctx)
	if err != nil {
		t.Fatal(err)
	}
	shown, err := s.ShowAccount(ctx, "tokenapp:me")
	if err != nil {
		t.Fatal(err)
	}
	checked, err := s.CheckAccounts(ctx, service.CheckOptions{Live: true})
	if err != nil {
		t.Fatal(err)
	}
	report, _ := s.Doctor(ctx, service.DoctorOptions{Live: true})

	for name, v := range map[string]any{"connect": connected, "list": listed, "show": shown, "check": checked, "doctor": report} {
		data, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), testToken) {
			t.Errorf("%s result carries the token: %s", name, data)
		}
	}
}

func TestCallReportsTheStatusBeforeTheBodyAndTakesTheBodyFromItsSource(t *testing.T) {
	s := newTestService(t)
	connectToken(t, s)
	var body bytes.Buffer
	status := 0
	asked := false

	_, err := s.Call(context.Background(), service.CallOptions{
		App: "tokenapp", Account: "me", Method: "POST", Path: "/v1/things",
		Body: func(context.Context, int64) ([]byte, error) { asked = true; return []byte(`{"a":1}`), nil },
		Status: func(code int) {
			if body.Len() != 0 {
				t.Error("the status came after body bytes")
			}
			status = code
		},
	}, &body)

	if err != nil {
		t.Fatal(err)
	}
	if !asked || status != 200 {
		t.Errorf("body source asked = %v, status = %d", asked, status)
	}
}

func TestReadTokenLineWithoutAReaderIsATypedError(t *testing.T) {
	_, err := service.ReadTokenLine(context.Background(), nil)
	if typed, ok := err.(*service.Error); !ok || typed.Code != "empty-token" {
		t.Errorf("err = %v, want empty-token", err)
	}
}

const desktopClientJSON = `{"installed":{"client_id":"svc.apps.googleusercontent.com","client_secret":"GOCSPX-svc-test"}}`

func TestAddClientTakesTheClientJSONAsBytes(t *testing.T) {
	s := newTestService(t)

	added, err := s.AddClient(context.Background(), "google", service.ClientFile{
		Name: "upload", Read: func() ([]byte, error) { return []byte(desktopClientJSON), nil },
	})

	if err != nil || added.ClientID != "svc.apps.googleusercontent.com" || added.Replaced {
		t.Fatalf("added = %+v, err = %v", added, err)
	}
}

// A caller with no browser launcher gets the authorize URL as a notice instead of a crash.
func TestOAuthConnectWithoutABrowserLauncherReportsTheURL(t *testing.T) {
	s := newTestService(t)
	if _, err := s.AddClient(context.Background(), "google", service.ClientFile{
		Name: "upload", Read: func() ([]byte, error) { return []byte(desktopClientJSON), nil },
	}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	notices := &cancelOnNotice{cancel: cancel}

	_, err := s.Connect(ctx, service.ConnectOptions{App: "gmail", Alias: "work", Notices: notices})

	if err == nil {
		t.Fatal("connect finished without a callback")
	}
	if !strings.Contains(notices.String(), `"authorize_url"`) {
		t.Errorf("notices = %q, want the authorize URL", notices.String())
	}
}

// cancelOnNotice ends the command once a notice is written, so the test waits for the notice, not a timer.
type cancelOnNotice struct {
	bytes.Buffer
	cancel context.CancelFunc
}

func (n *cancelOnNotice) Write(p []byte) (int, error) {
	defer n.cancel()
	return n.Buffer.Write(p)
}

func TestCallRefusesALocalOutputFileUnlessTheCallerMayWriteThem(t *testing.T) {
	s := newTestService(t)
	connectToken(t, s)
	out := filepath.Join(t.TempDir(), "out.json")

	_, err := s.Call(context.Background(), service.CallOptions{App: "tokenapp", Account: "me", Method: "GET", Path: "/v1/things", Output: out}, io.Discard)

	if typed, ok := err.(*service.Error); !ok || typed.Code != "bad-output" {
		t.Errorf("err = %v, want bad-output", err)
	}
	if _, statErr := os.Stat(out); !os.IsNotExist(statErr) {
		t.Error("the file was written")
	}
}

func TestReadBodyWithoutAReaderIsATypedError(t *testing.T) {
	_, err := service.ReadBody(context.Background(), nil, 10)
	if typed, ok := err.(*service.Error); !ok || typed.Code != "bad-data" {
		t.Errorf("err = %v, want bad-data", err)
	}
}
