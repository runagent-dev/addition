package cli

import (
	"os"
	"strconv"
	"strings"

	"github.com/runagent-dev/addition/internal/service"
)

// observeCaller reports who runs this command: the agent ADDITION_AGENT claims, and the working directory
// and parent process addition sees for itself.
func (d deps) observeCaller() service.Caller {
	agent, _ := d.lookupEnv("ADDITION_AGENT")
	cwd, _ := os.Getwd()
	parent := os.Getppid()
	return service.Caller{ClaimedAgent: agent, Cwd: cwd, ParentPID: parent, ParentProcess: processName(parent)}
}

// processName is the command name of a process where /proc has it (Linux), else empty.
func processName(pid int) string {
	comm, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(comm))
}
