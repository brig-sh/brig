// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestTerminalRelayIsOnTheOriginOfTheDeployment(t *testing.T) {
	for _, c := range []struct{ deployment, url, audience string }{
		{"https://room.example", "wss://room.example/terminal-relay/host", "room.example"},
		{"https://Room.Example:8443/base/?q=1#f", "wss://Room.Example:8443/terminal-relay/host", "room.example"},
		{"https://user:pass@room.example/", "wss://room.example/terminal-relay/host", "room.example"},
		{"http://127.0.0.1:80", "ws://127.0.0.1:80/terminal-relay/host", "127.0.0.1"},
	} {
		r, err := newTerminalRelay(c.deployment, "key", &http.Client{})
		if err != nil || r.url != c.url || r.audience != c.audience {
			t.Errorf("%s: %+v, %v; want %s for %s", c.deployment, r, err, c.url, c.audience)
		}
	}
	for _, bad := range []string{"", "room.example", "ftp://room.example", "https://", "wss://room.example"} {
		if _, err := newTerminalRelay(bad, "key", &http.Client{}); err == nil {
			t.Errorf("%q was taken for a deployment", bad)
		}
	}
	// A client whose trust and proxy cannot be read is not guessed at.
	if _, err := newTerminalRelay("https://room.example", "key", &http.Client{Transport: contextTransport{}}); err == nil {
		t.Error("a client with another transport was taken")
	}
}

// upgrading is a server that takes any WebSocket for the terminal.
func upgrading(t *testing.T, change func(http.Header)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := http.Header{"Sec-Websocket-Protocol": {terminalSubprotocol}}
		change(h)
		up := websocket.Upgrader{}
		c, err := up.Upgrade(w, r, h)
		if err != nil {
			t.Logf("no upgrade: %v", err)
			return
		}
		c.Close()
	})
}

// acceptOf is what a server answers to the key of a handshake: RFC 6455, 4.2.2.
func acceptOf(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func dialed(t *testing.T, deployment string, hc *http.Client) error {
	t.Helper()
	r, err := newTerminalRelay(deployment, "key", hc)
	if err != nil {
		t.Fatal(err)
	}
	c, err := r.dial(t.Context())
	if err == nil {
		c.raw.Close()
	}
	return err
}

func TestTerminalRelayRefusesAnotherProtocol(t *testing.T) {
	for what, change := range map[string]func(http.Header){
		"no subprotocol":      func(h http.Header) { h.Del("Sec-Websocket-Protocol") },
		"another subprotocol": func(h http.Header) { h.Set("Sec-Websocket-Protocol", "brig-terminal.v2") },
	} {
		srv := httptest.NewServer(upgrading(t, change))
		if err := dialed(t, srv.URL, srv.Client()); err == nil || !strings.Contains(err.Error(), terminalSubprotocol) {
			t.Errorf("%s: %v", what, err)
		}
		srv.Close()
	}
	// Gorilla's server does not let a handler select an extension, so this
	// answer is written by hand.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		fmt.Fprintf(c, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n"+
			"Sec-WebSocket-Protocol: %s\r\nSec-WebSocket-Extensions: permessage-deflate; server_no_context_takeover; client_no_context_takeover\r\n\r\n",
			acceptOf(r.Header.Get("Sec-WebSocket-Key")), terminalSubprotocol)
	}))
	defer srv.Close()
	if err := dialed(t, srv.URL, srv.Client()); err == nil || !strings.Contains(err.Error(), "extension") {
		t.Errorf("with compression: %v", err)
	}
}

// The relay is held to the trust store of the agent's client, and is reached
// through its proxy.
func TestTerminalRelayIsReachedAsTheDeploymentIs(t *testing.T) {
	srv := httptest.NewTLSServer(upgrading(t, func(http.Header) {}))
	defer srv.Close()
	if err := dialed(t, srv.URL, srv.Client()); err != nil {
		t.Errorf("with the trust of the client: %v", err)
	}
	if err := dialed(t, srv.URL, &http.Client{Transport: &http.Transport{}}); err == nil {
		t.Error("a server that the client does not trust was taken")
	}

	var tunnels atomic.Int32
	tunnel := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Header.Get("Authorization") != "" {
			t.Errorf("the proxy was asked %s with %v", r.Method, r.Header)
		}
		if r.Header.Get("Proxy-Authorization") == "" {
			t.Error("the proxy was not given its password")
		}
		out, err := net.Dial("tcp", r.Host)
		if err != nil {
			t.Error(err)
			return
		}
		defer out.Close()
		w.WriteHeader(http.StatusOK)
		in, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer in.Close()
		tunnels.Add(1)
		go func() { _, _ = io.Copy(out, in); out.Close() }()
		_, _ = io.Copy(in, out)
	})
	plain, secure := httptest.NewServer(tunnel), httptest.NewTLSServer(tunnel)
	defer plain.Close()
	defer secure.Close()
	for i, proxy := range []*httptest.Server{plain, secure} {
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.Proxy = func(r *http.Request) (*url.URL, error) {
			// As the environment's proxy is chosen, by the scheme of a request.
			if r.URL.Scheme != "https" {
				t.Errorf("the proxy was looked up for %s", r.URL)
			}
			u, err := url.Parse(proxy.URL)
			u.User = url.UserPassword("a", "pr0xy-secret")
			return u, err
		}
		if err := dialed(t, srv.URL, &http.Client{Transport: tr}); err != nil || tunnels.Load() != int32(i+1) {
			t.Errorf("through %s: %v, with %d tunnels", proxy.URL, err, tunnels.Load())
		}
		proxy.Close()
		if err := dialed(t, srv.URL, &http.Client{Transport: tr}); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("through a proxy that is away: %v", err)
		}
	}
}

// The end of the context ends a dial that waits for an answer.
func TestTerminalRelayDialEndsWithItsContext(t *testing.T) {
	for _, secure := range []bool{false, true} {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		took := make(chan net.Conn, 1)
		go func() {
			c, err := ln.Accept()
			if err == nil {
				took <- c
			}
		}()
		scheme := map[bool]string{false: "http", true: "https"}[secure]
		r, err := newTerminalRelay(scheme+"://"+ln.Addr().String(), "key", &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{}}})
		if err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		done := make(chan error, 1)
		go func() { _, err := r.dial(ctx); done <- err }()
		c := <-took
		defer c.Close()
		began := time.Now()
		cancel()
		if err := <-done; err == nil || time.Since(began) > relayHandshakeLimit/2 {
			t.Errorf("%s: the dial ended with %v after %v", scheme, err, time.Since(began))
		}
	}
}
