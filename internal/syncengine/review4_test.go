package syncengine

import (
	"context"
	"testing"
	"time"
)

func TestAnInviteExpiresWhenItsCodeSaysNotLongAfterTheRequest(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	w := newWorld(t)
	a, b := w.node("a"), w.node("b")
	a.init()
	inv, err := a.eng.Invite(ctx)
	a.must(err)
	w.clock.advance(InviteLifetime - time.Minute) // a late joiner
	b.must(b.eng.RequestJoin(ctx, inv.Code, w.location()))
	w.clock.advance(2 * time.Minute)
	stale, err := b.eng.StaleJoin(ctx)
	if err != nil || !stale {
		t.Fatalf("a join whose invite expired a minute ago = %v, %v; want stale", stale, err)
	}
}
