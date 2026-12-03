package mailboxserve

import (
	"context"
	"strings"

	"github.com/runagent-dev/addition/internal/netserve"
)

// ListenOptions are where the server listens, by netserve's rules.
type ListenOptions = netserve.ListenOptions

// Listening is a running server's address.
type Listening = netserve.Listening

// Serve listens and serves until ctx ends; ready gets the address once the socket is open.
func Serve(ctx context.Context, srv *Server, o ListenOptions, ready func(Listening)) error {
	if err := o.Normalize(); err != nil {
		return err
	}
	srv.allowHost(o.Host)
	for _, h := range o.AllowHosts {
		srv.allowHost(strings.TrimSuffix(h, "."))
	}
	return netserve.Serve(ctx, srv, srv.cfg.Log, srv.cfg.Now, o, ready)
}
