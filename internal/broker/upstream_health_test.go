package broker

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

// stallProxy forwards TCP connections to target. stall makes every
// connection open now stop forwarding without closing it, as when the
// upstream's host vanishes; connections opened later are forwarded, as when
// the upstream answers again at another address.
type stallProxy struct {
	ln      net.Listener
	mu      sync.Mutex
	stalled bool
	conns   []*stallConn
}

type stallConn struct {
	mu   sync.Mutex
	dead bool
}

func (c *stallConn) isDead() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dead
}

func newStallProxy(t *testing.T, target string) *stallProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &stallProxy{ln: ln}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", target)
			if err != nil {
				_ = c.Close()
				continue
			}
			sc := &stallConn{}
			p.mu.Lock()
			p.conns = append(p.conns, sc)
			p.mu.Unlock()
			// Either side ending closes both, so no connection outlives
			// the listener's close at the end of the test.
			pipe := func(dst, src net.Conn) {
				defer func() { _ = dst.Close(); _ = src.Close() }()
				buf := make([]byte, 32<<10)
				for {
					n, err := src.Read(buf)
					if err != nil {
						return
					}
					if sc.isDead() {
						continue
					}
					if _, err := dst.Write(buf[:n]); err != nil {
						return
					}
				}
			}
			go pipe(u, c)
			go pipe(c, u)
		}
	}()
	return p
}

func (p *stallProxy) stall() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range p.conns {
		c.mu.Lock()
		c.dead = true
		c.mu.Unlock()
	}
}

// An HTTP/2 connection to an upstream that went silent is dropped, and the
// requests after it are served on a new connection instead of hanging on the
// dead one.
//
// It sets the package's ping times, so it must not run in parallel with a
// test that builds an upstream transport.
func TestASilentHTTP2UpstreamConnectionIsDropped(t *testing.T) {
	savedAfter, savedTimeout := upstreamPingAfter, upstreamPingTimeout
	t.Cleanup(func() { upstreamPingAfter, upstreamPingTimeout = savedAfter, savedTimeout })
	upstreamPingAfter, upstreamPingTimeout = 200*time.Millisecond, 200*time.Millisecond

	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	up.EnableHTTP2 = true
	up.StartTLS()
	t.Cleanup(up.Close)
	proxy := newStallProxy(t, up.Listener.Addr().String())

	tr := defaultHTTPTransport()
	tr.TLSClientConfig = &tls.Config{RootCAs: up.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs,
		ServerName: "example.com"}
	t.Cleanup(tr.CloseIdleConnections)
	url := "https://" + proxy.ln.Addr().String() + "/"
	get := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return err
		}
		resp, err := tr.RoundTrip(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.ProtoMajor != 2 {
			t.Fatalf("the upstream spoke %s, want HTTP/2", resp.Proto)
		}
		_, err = io.ReadAll(resp.Body)
		return err
	}
	if err := get(); err != nil {
		t.Fatalf("the first request: %v", err)
	}
	proxy.stall()
	// The request in flight on the dead connection may fail; a later one
	// must not.
	var err error
	for range 3 {
		if err = get(); err == nil {
			return
		}
	}
	t.Fatalf("every request after the upstream went silent failed; the last with %v", err)
}

// A route with inject.tls has a transport cloned from the base one, and
// keeps the health check.
func TestARouteTransportKeepsTheHealthCheck(t *testing.T) {
	tr := defaultHTTPTransport().Clone()
	if tr.HTTP2 == nil || tr.HTTP2.SendPingTimeout <= 0 || tr.HTTP2.PingTimeout <= 0 {
		t.Fatalf("a clone of the upstream transport has no HTTP/2 health check: %+v", tr.HTTP2)
	}
}
