package cli

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/brokerchan"
)

func TestAnUnconfirmedClientLearnsNoAccount(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	attacker, err := brokerchan.NewKeys(nil)
	if err != nil {
		t.Fatal(err)
	}

	b.pair(c, pairOptions{brokerAnswer: "no", meanwhile: func(code string) {
		invite, err := brokerchan.ParseInvite(code)
		if err != nil {
			t.Error(err)
			return
		}
		client, err := brokerchan.NewClient(invite.URL, brokerchan.ClientOptions{Now: b.clock.Now})
		if err != nil {
			t.Error(err)
			return
		}
		identity, err := client.Identity(context.Background())
		if err != nil {
			t.Error(err)
			return
		}
		request := brokerchan.NewPairRequest(invite.Fingerprint, invite.ID(), invite.MACKey(), attacker.Signing)
		if _, err := client.Pair(context.Background(), identity, request); err != nil {
			t.Error(err)
		}
		response, err := client.Do(context.Background(), identity, attacker.Signing, brokerchan.Request{Op: brokerchan.OpStatus})
		if err != nil || response.Error != nil {
			t.Errorf("status: %v %+v", err, response.Error)
		}
		if !strings.Contains(string(response.Stdout), `"state":"pending"`) || strings.Contains(string(response.Stdout), "gmail") {
			t.Errorf("an unconfirmed client's status = %s", response.Stdout)
		}
	}})
}

func TestForwardedArgumentsAreBounded(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	long := strings.Repeat("a", 40<<10)

	for _, args := range [][]string{
		{"call", "gmail", "GET", "/" + long},
		{"call", "gmail", "-a", long, "GET", profilePath},
		{"call", "gmail", "GET", profilePath, "--query", "q=" + long, "--query", "r=" + long, "--query", "s=" + long, "--query", "t=" + long},
		{"describe", long},
		{"search", long},
		{"accounts", "show", long},
		{"accounts", "check", long},
	} {
		b.wantError(c.run(args...), ExitUsage, "bad-request")
	}
	if len(b.api.requests()) != 0 {
		t.Error("an oversized call was sent")
	}
	if log := b.log(); len(log) > 16<<10 {
		t.Errorf("refused arguments filled %d bytes of the log", len(log))
	}
}

func TestStoppingServeWaitsForTheCallsInFlight(t *testing.T) {
	b := newBrokerHarness(t)
	b.shutdown()
	b.deps.httpClient = &http.Client{Transport: b.transport, Timeout: time.Minute}
	b.serve()
	c := b.unattendedClient()
	arrived, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	b.api.respond(func(int, http.ResponseWriter, *http.Request) {
		close(arrived)
		<-release
	})
	done := make(chan result, 1)
	go func() { done <- c.run("call", "gmail", "GET", profilePath) }()
	<-arrived

	b.shutdown()

	if log := b.log(); !strings.Contains(log, `"outcome":"failed"`) {
		t.Errorf("serve stopped before the call was settled: %s", log)
	}
	if r := <-done; r.code == ExitOK {
		t.Errorf("stdout = %s", r.stdout)
	}
}

func TestALogoutTheBrokerCouldNotDoKeepsTheLogin(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.newClient()
	if p := b.pair(c, pairOptions{}); p.login.code != ExitOK {
		t.Fatalf("login: %s", p.login.stderr)
	}
	rawExec(t, b.home, `CREATE TRIGGER keep_clients BEFORE DELETE ON broker_clients BEGIN SELECT RAISE(ABORT, 'no'); END`)

	r := c.run("remote", "logout")

	if r.code == ExitOK {
		t.Errorf("logout = %s", r.stdout)
	}
	c.mustRun("accounts", "list")
	out := decodeSummary(t, c.mustRun("remote", "logout", "--local").stdout)
	if out["broker_confirmed"] != false {
		t.Errorf("logout = %v", out)
	}
}

func TestLogoutLocalIsForAStoredLogin(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	b.shutdown()

	b.wantError(c.run("remote", "logout", "--local"), ExitUsage, "usage")
}

func TestServeNamesItsOwnFlags(t *testing.T) {
	b := newBrokerHarness(t)
	b.shutdown()
	for _, args := range [][]string{
		{"serve", "--listen", "0.0.0.0:8788", "--public-url", "https://box.example"},
		{"serve", "--listen", "100.64.0.5:8788", "--public-url", "https://box.example"},
		{"serve", "--listen", "box:8788"},
		{"serve", "--listen", "100.64.0.5:8788"},
		{"serve", "--public-url", "http://box.example"},
	} {
		env := b.wantError(b.admin(nil, args...), ExitUsage, "usage")
		if strings.Contains(env.Error.Message, "--host") || strings.Contains(env.Error.Message, "--port ") {
			t.Errorf("%v: %q names a flag serve lacks", args, env.Error.Message)
		}
	}
}

func TestAStorageFailureAfterACallIsNotARefusal(t *testing.T) {
	b := newBrokerHarness(t)
	c := b.unattendedClient()
	b.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		rawExec(t, b.home, `ALTER TABLE broker_clients RENAME TO broker_clients_gone`)
		jsonBody(`{"private":"data"}`)(n, w, r)
	})

	r := c.run("call", "gmail", "GET", profilePath)

	b.wantError(r, ExitUpstreamServer, "broker-error")
	if r.stdout != "" {
		t.Errorf("stdout = %q", r.stdout)
	}
}

func TestAnExpiredIdentityFreesItsName(t *testing.T) {
	b := newBrokerHarness(t)
	b.issue("--allow", "gmail:work", "--name", "ci")
	b.clock.Advance(16 * time.Minute)

	b.issue("--allow", "gmail:work", "--name", "ci")

	if rows := b.clientRows(); len(rows) != 1 || rows[0]["state"] != "active" {
		t.Errorf("clients = %v", rows)
	}
}

func TestOneServePerVault(t *testing.T) {
	b := newBrokerHarness(t)

	b.wantError(b.admin(nil, "serve", "--listen", "127.0.0.1:0"), ExitUsage, "serve-running")
}
