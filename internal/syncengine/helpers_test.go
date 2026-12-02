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
