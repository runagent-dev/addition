package uiserver_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/runagent-dev/addition/internal/service"
	"github.com/runagent-dev/addition/internal/vault"
)

// reveals decodes text as a reader could, through percent and \uXXXX escapes, and reports a token's start.
func reveals(text string) bool {
	for range 3 {
		if strings.Contains(text, testAccessToken[:10]) {
			return true
		}
		text = strings.NewReplacer(`\u002e`, ".", `\u002E`, ".", `\u002d`, "-", "%2E", ".", "%2e", ".", "%2D", "-", "%2d", "-", `\\`, `\`).Replace(text)
	}
	return false
}

func TestLogScrubsPartlyEncodedTokensInRowsAlreadyStored(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	percent := strings.Replace(testAccessToken, ".", "%2E", 1)
	twice := strings.Replace(testAccessToken, ".", "%252E", 1)
	escaped := strings.Replace(testAccessToken, ".", `\u002e`, 1)
	nested := strings.Replace(testAccessToken, ".", `\u00252E`, 1)
	st := l.store()
	l.appendRow(st, vault.CallRecord{CallID: "old", Event: vault.CallStarted, AccountID: l.account, Provider: "gmail", Method: "GET"},
		service.CallDetails{
			Path: "/gmail/v1/" + percent, Query: "key=" + percent + "&again=" + twice, Cwd: "/work/" + percent, Error: "refused " + escaped,
			RequestHeaders: http.Header{"X-Echo": {percent}, "X-" + strings.ToUpper(percent): {"v"}},
			RequestBody:    &service.RecordedBody{Text: "key=" + url.QueryEscape(percent) + "&j=" + nested, Bytes: 90},
		})
	l.appendRow(st, vault.CallRecord{CallID: "old", Event: vault.CallFailed, AccountID: l.account, Provider: "gmail", Method: "GET"},
		service.CallDetails{Reason: "network", Error: percent})
	_ = st.Close()

	for _, path := range []string{"/api/v1/log", "/api/v1/log/old"} {
		var answer any
		if raw := l.getJSON(path, &answer); reveals(raw) || reveals(strings.ToLower(raw)) {
			t.Errorf("GET %s returns a token once decoded: %s", path, raw)
		}
	}
}

func TestLogScrubsATokenCutInsideAJSONString(t *testing.T) {
	t.Parallel()
	l := newLogFixture(t)
	mixed := strings.Replace(strings.Replace(testAccessToken, ".", `\u002e`, 1), "-", "%2D", 1)
	for id, text := range map[string]string{
		"open":    `{"note":"` + mixed,
		"partway": `{"note":"` + mixed[:len(mixed)-6],
		"inside":  `{"note":"` + mixed[:len(mixed)-9] + `\u00`,
	} {
		l.log(loggedCall{id: id, account: l.account, closing: vault.CallFinished, status: 200,
			response: &service.RecordedBody{Text: text, Bytes: 400, Truncated: true}})
		var call callDetail
		l.getJSON("/api/v1/log/"+id, &call)
		got := call.Events[1].Details.ResponseBody.Text
		if reveals(got) || !strings.HasPrefix(got, `{"note":"`) {
			t.Errorf("%s: shown body = %q, want it without the token", id, got)
		}
	}
}
