package syncengine

import (
	"crypto/rand"
	"encoding/json"
	"io"

	"github.com/runagent-dev/addition/internal/syncrypto"
)

func randReader() io.Reader { return rand.Reader }

func jsonMarshal(v any) ([]byte, error) { return json.Marshal(v) }

// signOp re-signs an op blob as id's device, after a test changed its gossip.
func signOp(b OpBlob, id identity) []byte {
	return syncrypto.Sign(id.keys.Ed25519, opDomain, b.signedBytes())
}

// prevFor is a well-formed previous-op hash for a forged header at seq.
func prevFor(seq int64) string {
	if seq == 1 {
		return ""
	}
	return strings64("a")
}
