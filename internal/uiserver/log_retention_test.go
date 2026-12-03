package uiserver_test

import (
	"context"
	"testing"
	"time"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/uiserver"
	"github.com/runagent-dev/addition/internal/vault"
)

const day = 24 * time.Hour

func longSession(c *uiserver.Config) { c.IdleTimeout = 365 * day }

// rows counts the call_log events the vault holds, purge records aside.
func (l *logFixture) rows() int {
	l.t.Helper()
	st := l.store()
	defer st.Close()
	n := 0
	if err := st.CallEvents(context.Background(), vault.CallQuery{}, func(r vault.CallRecord) bool {
		if r.Event != vault.CallPurged {
			n++
		}
		return true
	}); err != nil {
		l.t.Fatal(err)
	}
	return n
}

func TestStartingTheServerAppliesTheLogRetention(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t, longSession)
	l.seedFilters()
	l.clock.Advance(200 * day)
	l.log(loggedCall{id: "fresh", account: l.account})

	l.serve(l.config(longSession), false)
	if n := l.rows(); n != 1 {
		t.Errorf("after the server started, %d rows are stored; want only the one inside the retention", n)
	}
}

func TestARunningServerShowsNoExpiredCall(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t, longSession)
	l.seedFilters()
	l.clock.Advance(200 * day)
	l.log(loggedCall{id: "fresh", account: l.account})
	before := l.rows()

	if got := callIDs(l.list("")); got != "fresh" {
		t.Errorf("calls = %s, want only fresh: the rest are past the retention", got)
	}
	if got := callIDs(l.list("?app=google-drive")); got != "" {
		t.Errorf("filtered calls = %s, want none", got)
	}
	wantAPIError(t, l.b.get("/api/v1/log/a"), 404, "unknown-call")
	if after := l.rows(); after != before {
		t.Errorf("reading removed rows: %d, was %d", after, before)
	}
}

func TestPagingKeepsACallWhoseStartWasPurgedBetweenPages(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t, longSession)
	l.log(loggedCall{id: "slow", account: l.account})
	l.clock.Advance(time.Hour)
	l.log(loggedCall{id: "b", account: l.account, closing: vault.CallFinished, status: 200})
	l.log(loggedCall{id: "c", account: l.account, closing: vault.CallFinished, status: 200})
	first := l.list("?limit=2")
	if got := callIDs(first); got != "c,b" || first.Next == nil {
		t.Fatalf("first page = %s, next %v", got, first.Next)
	}

	l.clock.Advance(48 * time.Hour)
	st := l.store()
	if _, err := st.PurgeCalls(context.Background(), time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	l.appendClosing(st, "slow")
	_ = st.Close()

	second := l.list("?limit=2&cursor=" + *first.Next)
	if got := callIDs(second); got != "slow" || !second.Calls[0].StartPurged || second.Next != nil {
		t.Errorf("second page = %s (next %v), want slow, marked as start purged, and no more", got, second.Next)
	}
}

func TestALateClosedCallTakesItsPlaceOnTheNextPageNotAnExtraOne(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t, longSession)
	l.log(loggedCall{id: "slow", account: l.account})
	l.clock.Advance(time.Hour)
	for _, id := range []string{"a0", "a1", "b", "c"} {
		l.log(loggedCall{id: id, account: l.account, closing: vault.CallFinished, status: 200})
	}
	first := l.list("?limit=2")
	if got := callIDs(first); got != "c,b" || first.Next == nil {
		t.Fatalf("first page = %s, next %v", got, first.Next)
	}

	l.clock.Advance(48 * time.Hour)
	st := l.store()
	if _, err := st.PurgeCalls(context.Background(), time.Date(2026, 11, 20, 9, 30, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	l.appendClosing(st, "slow")
	_ = st.Close()

	second := l.list("?limit=2&cursor=" + *first.Next)
	if got := callIDs(second); got != "slow,a1" || second.Next == nil {
		t.Fatalf("second page = %s (next %v), want slow,a1 and more", got, second.Next)
	}
	if got := callIDs(l.list("?limit=2&cursor=" + *second.Next)); got != "a0" {
		t.Errorf("third page = %s, want a0", got)
	}
}

func TestTheCursorSurvivesAStoredCredentialThatSpellsIt(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	l.seedFilters()
	cursor := *l.list("?limit=2").Next
	st := l.store()
	if err := st.PutOAuthClient(context.Background(), vault.OAuthClient{Provider: "github", ClientID: "gh", ClientSecret: cursor}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	if next := l.list("?limit=2").Next; next == nil || *next != cursor {
		t.Errorf("next = %v, want %q as the server wrote it", next, cursor)
	}
}

// appendClosing finishes a call as its process would, long after its start.
func (l *logFixture) appendClosing(st *vault.Store, id string) {
	l.t.Helper()
	l.appendRow(st, vault.CallRecord{CallID: id, Event: vault.CallFinished, AccountID: l.account, Provider: "gmail",
		Method: "GET", Host: "gmail.googleapis.com", Status: 200}, service.CallDetails{})
}
