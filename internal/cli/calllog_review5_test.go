package cli

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
)

// cancelOnWrite cancels the command once the first response bytes reach stdout.
type cancelOnWrite struct{ cancel context.CancelFunc }

func (w cancelOnWrite) Write(p []byte) (int, error) {
	w.cancel()
	return len(p), nil
}

func TestAnInterruptedReadKeepsItsDetails(t *testing.T) {
	c := newCallHarness(t)
	c.api.respond(func(_ int, w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"partial":"` + strings.Repeat("a", 8<<10)))
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	ctx, cancel := context.WithCancel(context.Background())
	var stderr bytes.Buffer
	executeContext(ctx, []string{"call", "gmail", "GET", "/gmail/v1/users/me/profile"}, cancelOnWrite{cancel}, &stderr, c.deps)
	rows := logRows(t, c.home)
	finished := c.logShow(rows[len(rows)-1].CallID).Events[1]
	if finished.Event != "finished" || finished.Details.Reason != "interrupted" || finished.Details.ResponseHeaders == nil {
		t.Errorf("closing = %+v, want finished with its headers and reason interrupted", finished)
	}
}

func TestTokensObtainedMidCallAreScrubbedEvenIfTheVaultLosesThem(t *testing.T) {
	c := newCallHarness(t)
	c.google.configure(func(g *fakeGoogle) { g.rotateRefresh = true })
	c.api.respond(func(n int, w http.ResponseWriter, r *http.Request) {
		if n == 1 {
			status(401, `{}`)(n, w, r)
			return
		}
		c.google.mu.Lock()
		rotated := c.google.currentRefresh
		c.google.mu.Unlock()
		rawExec(t, c.home, `DELETE FROM credentials`)
		status(200, `{}`, "Content-Type", "application/json", "X-Rotated", rotated)(n, w, r)
	})
	c.mustRun("call", "gmail", "GET", "/gmail/v1/users/me/profile")
	c.google.mu.Lock()
	rotated := c.google.currentRefresh
	c.google.mu.Unlock()
	if rotated == "" {
		t.Fatal("the refresh token never rotated")
	}
	c.wantNoneStored(rotated)
}
