package uiserver

import (
	"testing"

	"github.com/runagent-dev/addition/internal/service"
)

func TestTheUIServerNeverSyncsAroundItsRequests(t *testing.T) {
	cfg := Config{Service: service.Deps{Sync: true, LocalFiles: true}}.withDefaults()
	if cfg.Service.Sync || cfg.Service.LocalFiles {
		t.Error("the UI server's service would push to or pull from the sync mailbox")
	}
}
