package cli

import "github.com/runagent-dev/addition/internal/service"

// Exit codes are part of the agent-facing contract (docs/cli-plan.md §2.5).
const (
	ExitOK             = service.ExitOK
	ExitInternal       = service.ExitInternal
	ExitUsage          = service.ExitUsage
	ExitNeedsConnect   = service.ExitNeedsConnect
	ExitUpstreamClient = service.ExitUpstreamClient
	ExitUpstreamServer = service.ExitUpstreamServer
	ExitPolicyDenied   = service.ExitPolicyDenied
)

// Error is a failure with a stable machine-readable code and exit status.
type Error = service.Error

func usageError(message string) *Error {
	return &Error{Code: "usage", Message: message, Exit: ExitUsage}
}
