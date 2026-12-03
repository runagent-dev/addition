package service

import (
	"context"
	"testing"

	"github.com/runagent-dev/addition/internal/syncengine"
	"github.com/runagent-dev/addition/internal/vault"
)

// retiredOps is a vault whose client ops left the log (a move retired them) while the client stays.
type retiredOps struct{ client vault.OAuthClient }

func (retiredOps) ClientOpIsCurrent(context.Context, string, int64) (bool, error) { return false, nil }
func (r retiredOps) GetOAuthClient(context.Context, string) (vault.OAuthClient, error) {
	return r.client, nil
}

func TestAClientItemIsJudgedOnItsSecretNotOnOpsThatLeftTheLog(t *testing.T) {
	client := vault.OAuthClient{Provider: "google", ClientID: "client-a", ClientSecret: "GOCSPX-the-same-secret"}
	it := rotationEntry{RotationItem: RotationItem{Client: "google", ClientID: "client-a"},
		Target: rotationTarget{ClientOps: []syncengine.OpRef{{Author: "00000000-0000-4000-8000-000000000001", Seq: 3}},
			ClientSecrets: []string{syncengine.ClientFingerprint("client-a", "GOCSPX-the-same-secret")}}}
	exposed, err := clientStillExposed(context.Background(), retiredOps{client: client}, it)
	if err != nil || !exposed {
		t.Fatalf("a client still on the exposed secret, its ops retired = %v, %v; want still exposed", exposed, err)
	}
	client.ClientSecret = "GOCSPX-rotated"
	if exposed, _ := clientStillExposed(context.Background(), retiredOps{client: client}, it); exposed {
		t.Fatal("a rotated client still counts as exposed")
	}
}
