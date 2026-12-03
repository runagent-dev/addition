package brokerchan

import (
	"testing"
	"time"
)

func TestTheClientOutwaitsTheBrokersDeadlines(t *testing.T) {
	// The headers, the request body, the operation and the answer each have their own deadline on the broker.
	broker := 10*time.Second + TransferTimeout + OperationTimeout + TransferTimeout
	if requestTimeout < broker+TransferTimeout {
		t.Errorf("the client waits %s, the broker may take %s", requestTimeout, broker)
	}
}
