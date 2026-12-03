package mailbox

import (
	"net/http"
	"net/url"
	"testing"
)

func TestPlainHTTPNeverGoesThroughAProxy(t *testing.T) {
	saved := environmentProxy
	t.Cleanup(func() { environmentProxy = saved })
	proxy, _ := url.Parse("http://proxy.example:3128")
	environmentProxy = func(*http.Request) (*url.URL, error) { return proxy, nil }
	for target, want := range map[string]*url.URL{"http://127.0.0.1:8789/v1": nil, "https://box.example/v1": proxy} {
		req, _ := http.NewRequest(http.MethodGet, target, nil)
		got, err := mailboxProxy(req)
		if err != nil || got != want {
			t.Errorf("%s goes through %v (%v), want %v", target, got, err, want)
		}
	}
}
