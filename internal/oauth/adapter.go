package oauth

import "net/http"

// adapter holds a provider's token-exchange quirks: request shaping and spotting errors inside
// a 2xx response, never token extraction. A non-2xx status is always an error.
type adapter interface {
	beforeTokenExchange(req *http.Request)
	isErrorBody(body map[string]any) bool
	errorCode(body map[string]any) string
	// revokeConfirmed reports whether a 2xx answer to a revocation says the token was revoked.
	revokeConfirmed(body map[string]any) bool
	// alreadyGone reports whether a refused revocation means the token is already invalid or revoked.
	alreadyGone(status int, body map[string]any) bool
}

// adapters is keyed by provider id; Google and unknown providers use the standard behaviour.
var adapters = map[string]adapter{"slack": slackAdapter{}}

func adapterFor(providerID string) adapter {
	if a, ok := adapters[providerID]; ok {
		return a
	}
	return defaultAdapter{}
}

type defaultAdapter struct{}

func (defaultAdapter) beforeTokenExchange(*http.Request) {}

func (defaultAdapter) isErrorBody(map[string]any) bool { return false }

func (defaultAdapter) errorCode(body map[string]any) string {
	code, _ := body["error"].(string)
	return code
}

func (defaultAdapter) revokeConfirmed(map[string]any) bool { return true }

// alreadyGone is RFC 7009's invalid_token on a 400, which Google answers for a token it no longer knows.
func (defaultAdapter) alreadyGone(status int, body map[string]any) bool {
	return status == http.StatusBadRequest && body["error"] == "invalid_token"
}

// slackAdapter reads Slack's Web API answers: HTTP 200 with "ok": false is a failure, and auth.revoke
// confirms a revocation with "revoked": true.
type slackAdapter struct{ defaultAdapter }

func (slackAdapter) isErrorBody(body map[string]any) bool { return body["ok"] != true }

func (slackAdapter) revokeConfirmed(body map[string]any) bool {
	return body["ok"] == true && body["revoked"] == true
}

// alreadyGone is Slack's answer for a token revoked or expired before: https://docs.slack.dev/reference/methods/auth.revoke
func (slackAdapter) alreadyGone(status int, body map[string]any) bool {
	return status == http.StatusOK && body["ok"] == false && (body["error"] == "token_revoked" || body["error"] == "token_expired")
}

func isSuccess(status int) bool { return status >= 200 && status < 300 }
