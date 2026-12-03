package netserve

import (
	"io"
	"net"
	"testing"
)

type queuedListener struct {
	net.Listener
	queue []net.Conn
}

func (q *queuedListener) Accept() (net.Conn, error) {
	if len(q.queue) == 0 {
		return nil, io.EOF
	}
	next := q.queue[0]
	q.queue = q.queue[1:]
	return next, nil
}

type addressedConn struct {
	net.Conn
	ip string
}

func (c addressedConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.ParseIP(c.ip), Port: 1000}
}

func (addressedConn) Close() error { return nil }

func TestTheConnectionCapCountsAnIPv6Slash64AsOne(t *testing.T) {
	ln := newLimitListener(&queuedListener{queue: []net.Conn{
		addressedConn{ip: "2001:db8:1:2::1"}, addressedConn{ip: "2001:db8:1:2:ffff::2"}, addressedConn{ip: "2001:db8:1:3::1"},
	}}, 10, 1)
	var accepted []string
	for {
		conn, err := ln.Accept()
		if err != nil {
			break
		}
		accepted = append(accepted, conn.RemoteAddr().(*net.TCPAddr).IP.String())
	}
	if len(accepted) != 2 || accepted[0] != "2001:db8:1:2::1" || accepted[1] != "2001:db8:1:3::1" {
		t.Errorf("accepted %v", accepted)
	}
}
