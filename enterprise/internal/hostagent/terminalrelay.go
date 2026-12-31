// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

const (
	// terminalRelayPath is where the relay takes a host, on the deployment's own
	// origin.
	terminalRelayPath = "/terminal-relay/host"
	// terminalSubprotocol is what the relay must select. A server that does not
	// is no relay, or one of another version.
	terminalSubprotocol = "brig-terminal.v1"
	// relayHandshakeLimit bounds a connection from the dial to the answer.
	relayHandshakeLimit = 10 * time.Second
)

// terminalRelay dials the relay of the deployment. The agent only ever dials
// it: nothing on this host listens for a terminal.
type terminalRelay struct {
	url      string
	audience string // the host name in the connect statement
	key      string // the agent key
	tr       *http.Transport
	// origin is the URL as the proxy setting is asked about it.
	origin *url.URL
}

// newTerminalRelay is the relay on the origin of deployment, reached the way hc,
// the client of the agent's other requests, reaches the deployment: with its
// trust store, its proxy and its dialer.
func newTerminalRelay(deployment, key string, hc *http.Client) (*terminalRelay, error) {
	u, err := url.Parse(strings.TrimSpace(deployment))
	if err != nil || u.Hostname() == "" {
		return nil, errors.New("the deployment has no host name to connect a terminal to")
	}
	scheme, ok := map[string]string{"https": "wss", "http": "ws"}[u.Scheme]
	if !ok {
		return nil, errors.New("the deployment is not an http(s) URL")
	}
	from := hc.Transport
	if from == nil {
		from = http.DefaultTransport
	}
	shared, ok := from.(*http.Transport)
	if !ok {
		return nil, errors.New("the agent's HTTP client has no transport that a terminal connection can share")
	}
	tr := shared.Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	// The client offers HTTP/2, which a WebSocket handshake does not speak.
	tr.TLSClientConfig.NextProtos = []string{"http/1.1"}
	return &terminalRelay{
		url:      (&url.URL{Scheme: scheme, Host: u.Host, Path: terminalRelayPath}).String(),
		audience: strings.ToLower(u.Hostname()),
		key:      strings.TrimSpace(key),
		tr:       tr,
		origin:   &url.URL{Scheme: u.Scheme, Host: u.Host, Path: terminalRelayPath},
	}, nil
}

// relayConn is one connection to the relay.
type relayConn struct {
	*websocket.Conn
	// raw is the connection below TLS. Closed there, a connection ends at once,
	// where the close of a TLS one waits seconds for a peer that does not read.
	raw net.Conn
}

// dial opens a connection. Its errors are fixed text: one from the dial can hold
// the URL of a proxy with its password. ctx ends the dial at any point of it.
func (r *terminalRelay) dial(ctx context.Context) (*relayConn, error) {
	ctx, cancel := context.WithTimeout(ctx, relayHandshakeLimit)
	defer cancel()
	var mu sync.Mutex
	var raw net.Conn
	// hold keeps the connection of a dial, for the end of ctx to close: the
	// library reads the answer of the server without looking at ctx.
	hold := func(dial dialFunc) dialFunc {
		return func(dctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			// An end that came just before found nothing to close.
			if err := ctx.Err(); err != nil {
				c.Close()
				return nil, err
			}
			raw = c
			return c, nil
		}
	}
	d, err := r.dialer(hold)
	if err != nil {
		return nil, err
	}
	defer context.AfterFunc(ctx, func() {
		mu.Lock()
		defer mu.Unlock()
		if raw != nil {
			raw.Close()
		}
	})()
	conn, resp, err := d.DialContext(ctx, r.url, http.Header{"Authorization": {"Bearer " + r.key}})
	switch {
	case errors.Is(err, websocket.ErrBadHandshake) && resp != nil:
		// A redirect too: the key goes to the deployment and nowhere else.
		return nil, fmt.Errorf("the relay answered with HTTP %d", resp.StatusCode)
	case err != nil:
		return nil, errors.New("the relay did not answer")
	}
	mu.Lock()
	defer mu.Unlock()
	switch {
	case conn.Subprotocol() != terminalSubprotocol:
		err = errors.New("the relay does not speak " + terminalSubprotocol)
	case resp.Header.Get("Sec-WebSocket-Extensions") != "":
		// None was offered. With compression, the length of a frame would say
		// something of what other frames hold.
		err = errors.New("the relay selected an extension that was not offered")
	}
	if err != nil {
		raw.Close()
		return nil, err
	}
	return &relayConn{Conn: conn, raw: raw}, nil
}

type dialFunc = func(ctx context.Context, network, addr string) (net.Conn, error)

// dialer is the library's dialer with the settings of the shared transport.
// hold wraps what dials, below any TLS that is made here.
func (r *terminalRelay) dialer(hold func(dialFunc) dialFunc) (*websocket.Dialer, error) {
	d := &websocket.Dialer{
		Subprotocols:     []string{terminalSubprotocol},
		TLSClientConfig:  r.tr.TLSClientConfig,
		NetDialContext:   r.tr.DialContext,
		HandshakeTimeout: relayHandshakeLimit,
	}
	if d.NetDialContext == nil {
		d.NetDialContext = (&net.Dialer{}).DialContext
	}
	d.NetDialContext = hold(d.NetDialContext)
	var proxy *url.URL
	if r.tr.Proxy != nil {
		p, err := r.tr.Proxy(&http.Request{Method: http.MethodGet, URL: r.origin, Header: http.Header{}})
		if err != nil {
			return nil, errors.New("the proxy setting is not valid")
		}
		proxy = p
	}
	if proxy == nil {
		// As the transport has it, this one is not asked for a proxy.
		if r.tr.DialTLSContext != nil {
			d.NetDialTLSContext = hold(r.tr.DialTLSContext)
		}
		return d, nil
	}
	// The two kinds of proxy that the transport knows and the library does not.
	p := *proxy
	switch p.Scheme {
	case "https":
		// The library speaks plain HTTP to its proxy, so the TLS to it is made
		// here.
		p.Scheme = "http"
		if p.Port() == "" {
			p.Host = net.JoinHostPort(p.Hostname(), "443")
		}
		cfg, dial := r.tr.TLSClientConfig.Clone(), d.NetDialContext
		cfg.ServerName = p.Hostname()
		d.NetDialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			c, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			tc := tls.Client(c, cfg)
			if err := tc.HandshakeContext(ctx); err != nil {
				c.Close()
				return nil, err
			}
			return tc, nil
		}
	case "socks5h":
		p.Scheme = "socks5"
	}
	d.Proxy = http.ProxyURL(&p)
	return d, nil
}

// connectStatement signs the first message of a connection. It has a fresh
// nonce, as the relay takes each one once.
func (r *terminalRelay) connectStatement(connector, session, boot string, now time.Time, signer hoststmt.Signer) (statement, signature []byte, err error) {
	nonce := make([]byte, 24)
	// It never returns an error: see newBootID.
	_, _ = rand.Read(nonce)
	return hoststmt.SignTerminalHostConnect(hoststmt.TerminalHostConnect{
		Connector: connector, Session: session, BootID: boot, Audience: r.audience, IssuedAt: now,
		Nonce: base64.RawURLEncoding.EncodeToString(nonce),
	}, signer)
}
