package syncengine

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/runagent-dev/addition/internal/mailbox"
)

func TestBucketCredentialsOfTwoLocationsSavedAtOnceBothStay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	n := w.node("n")
	twin := n.twin()
	var wg sync.WaitGroup
	for i, store := range []*node{n, twin} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 25 {
				loc := fmt.Sprintf("s3://bucket-%d?region=us-east-1", i)
				creds := mailbox.S3Credentials{AccessKeyID: fmt.Sprintf("KEY%d", i), SecretAccessKey: fmt.Sprintf("secret-%d-%d", i, j)}
				if err := SaveMailboxCredentials(ctx, store.store, loc, creds); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	for i := range 2 {
		got, err := MailboxCredentials(ctx, n.store, fmt.Sprintf("s3://bucket-%d?region=us-east-1", i))
		if err != nil || got.SecretAccessKey != fmt.Sprintf("secret-%d-24", i) {
			t.Fatalf("location %d = %+v, %v; a concurrent save for another location clobbered it", i, got, err)
		}
	}
}
