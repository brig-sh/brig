package main

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/brig-sh/brig/internal/injector"
)

// This file serves brig.internal to a microVM or a container. The runtime
// answers brig.internal with an address of the sandbox's own gateway, and
// diverts that address on port 443 to the sandbox's divert socket (see
// divert.go). The broker terminates TLS there with the brig.internal
// certificate its CA signs, and hands the connection to the route handler.
// The handler sees the sandbox the socket belongs to in the request's remote
// address, and its arrival check refuses a token of another sandbox.
// docs/broker.md ("Transports") describes it.

// tlsHandshakeTimeout bounds the TLS handshake of a brig.internal
// connection.
const tlsHandshakeTimeout = 10 * time.Second

// divertArrival starts the remote address of a request that arrived on a
// divert socket: "divert:<sandbox>/<guest address>". A request on the
// loopback port has an IP address there, which never starts with it.
const divertArrival = "divert:"

// arrivalAddr is the remote address of a brig.internal or link-local
// connection. It names the sandbox whose divert socket the connection arrived
// on, which the arrival check compares with the sandbox the request names.
type arrivalAddr struct {
	// prefix is divertArrival, or linkLocalArrival for a connection in
	// clear text. Every arrival names it: the handler's clear-text check
	// reads it, so no transport is left to a default.
	prefix  string
	sandbox string
	src     netip.AddrPort
}

func (a arrivalAddr) Network() string { return "brig-divert" }

func (a arrivalAddr) String() string { return a.prefix + a.sandbox + "/" + a.src.String() }

// arrivedConn is a brig.internal connection as the route server sees it. It
// reports where it arrived, and closes done when the server is through with
// it, so the slot it holds goes back.
type arrivedConn struct {
	net.Conn
	remote arrivalAddr
	// from is the socket the connection arrived on. Its routes' context
	// ends the route requests served on the connection.
	from *divertSandbox
	once sync.Once
	done chan struct{}
}

func (c *arrivedConn) RemoteAddr() net.Addr { return c.remote }

func (c *arrivedConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { close(c.done) })
	return err
}

// guestConn is the connection to a guest under the broker's TLS. Once a write
// on it has failed, every later write fails at once.
//
// A write to a guest that stopped reading is cut by a write deadline, and the
// server then closes the connection. crypto/tls sends close_notify first, and
// moves the deadline 5 s on for it, so on a socket that is still full the
// close would block that long again, and hold what the request holds: its
// slot, and the grant a revoke waits for. The alert is of no use there. The
// failed write left part of a record, or none of it, and the guest can read
// nothing that follows.
type guestConn struct {
	net.Conn
	cut atomic.Bool
}

var errGuestCut = errors.New("an earlier write to the guest failed")

func (c *guestConn) Write(b []byte) (int, error) {
	if c.cut.Load() {
		return 0, errGuestCut
	}
	n, err := c.Conn.Write(b)
	if err != nil {
		c.cut.Store(true)
	}
	return n, err
}

// connListener is the listener of the brig.internal route server. Its
// connections come from the divert sockets, already through TLS.
type connListener struct {
	conns  chan net.Conn
	closed chan struct{}
	once   sync.Once
}

func newConnListener() *connListener {
	return &connListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *connListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// hand gives c to the server, and reports false when the listener is closed.
func (l *connListener) hand(c net.Conn) bool {
	select {
	case l.conns <- c:
		return true
	case <-l.closed:
		return false
	}
}

func (l *connListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func (l *connListener) Addr() net.Addr {
	return arrivalAddr{prefix: divertArrival, sandbox: "brig.internal"}
}

// arrival is the arrival check of the route handler, and names the sandbox
// whose divert socket the request arrived on. A request that arrived on a
// divert socket, over brig.internal or the link-local address, is served only
// for the sandbox the socket belongs to. A request on the address listener is
// served only for the sandbox registered with the IP its connection came from,
// and a peer no sandbox registered is served for none. A request on the
// loopback port is served only for a sandbox that reaches the broker there:
// one registered with a brig.internal address reaches it on its divert socket
// alone.
func (s *server) arrival(sandbox, remoteAddr string) (string, bool) {
	if peer, ok := peerAddr(remoteAddr); ok {
		s.mu.Lock()
		id := s.byAddr[peer]
		s.mu.Unlock()
		return id, id != "" && id == sandbox
	}
	// Both prefixes are checked here. A link-local address that fell through
	// to the loopback check would pass for any sandbox without brig.internal.
	for _, prefix := range []string{divertArrival, linkLocalArrival} {
		if rest, ok := strings.CutPrefix(remoteAddr, prefix); ok {
			id, _, _ := strings.Cut(rest, "/")
			return id, id == sandbox
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.diverts[sandbox]
	return "", l == nil || !l.internal.IsValid()
}

// serveInternal serves one connection the diverter handed over for the
// sandbox's brig.internal address. Only port 443 is served, with TLS. The
// connection's slot is held until the route server closes it.
func (l *divertSandbox) serveInternal(client net.Conn, pre preamble, a *divertAudit) {
	a.transport = injector.BrigInternal
	if pre.dst.Port() != injector.BrigInternalPort {
		a.check = "brig.internal.port"
		_ = client.Close()
		return
	}
	tc := tls.Server(&guestConn{Conn: client}, l.srv.ca.serverConfig())
	ctx, cancel := context.WithTimeout(l.ctx, tlsHandshakeTimeout)
	err := tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		a.check = "tls"
		_ = client.Close()
		return
	}
	conn := &arrivedConn{Conn: tc, remote: arrivalAddr{prefix: divertArrival, sandbox: l.id, src: pre.src},
		from: l, done: make(chan struct{})}
	if !l.srv.internal.hand(conn) {
		a.check = "stopping"
		_ = conn.Close()
		return
	}
	<-conn.done
}
