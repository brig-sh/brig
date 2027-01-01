// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package controlroom

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type failingWriter struct{ err error }

func (w failingWriter) Write([]byte) (int, error) { return 0, w.err }

func TestCommandBundleReadsTheBytesAsTheyAreSent(t *testing.T) {
	const bundle = "the bytes of a bundle"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != Base+"/agent/commands/c1/bundle" || r.Header.Get(apiKeyHeader) != "the-key" {
			t.Errorf("%s %s with the key %q", r.Method, r.URL.Path, r.Header.Get(apiKeyHeader))
		}
		// Past the timeout of the client, which is for the other routes.
		_, _ = w.Write([]byte(bundle[:4]))
		w.(http.Flusher).Flush()
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte(bundle[4:]))
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "the-key", &http.Client{Timeout: 50 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if n, err := c.CommandBundle(t.Context(), "c1", &got, 100); err != nil || n != int64(len(bundle)) || got.String() != bundle {
		t.Errorf("read %d bytes %q (%v)", n, got.String(), err)
	}
	full := errors.New("the disk is full")
	if _, err := c.CommandBundle(t.Context(), "c1", failingWriter{full}, 100); !errors.Is(err, full) {
		t.Errorf("a write that fails is %v, want the writer's error", err)
	}
	if _, err := c.CommandBundle(t.Context(), "../x", &got, 100); !errors.Is(err, ErrCommandID) {
		t.Errorf("a bad id is %v", err)
	}
}

func TestCommandBundleIsBounded(t *testing.T) {
	big := strings.Repeat("x", 1<<20)
	for name, tc := range map[string]struct {
		serve      http.HandlerFunc
		size, read int64
	}{
		"a declared size": {func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1048576")
			_, _ = w.Write([]byte(big))
		}, 1 << 20, 0},
		"no declared size": {func(w http.ResponseWriter, _ *http.Request) {
			w.(http.Flusher).Flush()
			_, _ = w.Write([]byte(big))
		}, 11, 11},
		"a compressed answer": {func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				t.Error("the client asked for gzip")
			}
			w.Header().Set("Content-Encoding", "gzip")
			w.(http.Flusher).Flush()
			z := gzip.NewWriter(w)
			_, _ = z.Write([]byte(big))
			_ = z.Close()
		}, 11, 11},
	} {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(tc.serve)
			defer srv.Close()
			c, _ := NewClient(srv.URL, "the-key", nil)
			var got bytes.Buffer
			if n, err := c.CommandBundle(t.Context(), "c1", &got, 11); err != nil || n != tc.size || int64(got.Len()) != tc.read {
				t.Errorf("size %d with %d bytes written (%v), want %d with %d", n, got.Len(), err, tc.size, tc.read)
			}
			if strings.HasPrefix(name, "a compressed") && !bytes.HasPrefix(got.Bytes(), []byte{0x1f, 0x8b}) {
				t.Error("the answer was unpacked")
			}
		})
	}
}

// The key goes to the deployment alone, also when the client that the caller
// gave follows redirects.
func TestCommandBundleFollowsNoRedirect(t *testing.T) {
	asked := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked++ }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/secret-place", http.StatusFound)
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "the-key", &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }})
	var got bytes.Buffer
	_, err := c.CommandBundle(t.Context(), "c1", &got, 100)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusFound || strings.Contains(err.Error(), "secret-place") || got.Len() != 0 {
		t.Errorf("a redirect is %v, with %q written", err, got.String())
	}
	if asked != 0 {
		t.Error("the redirect was followed")
	}
}

// A refusal carries the wait that the deployment asked for, and none of its words.
func TestCommandBundleThatIsRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":{"message":"words of the server"}}`))
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "the-key", nil)
	var got bytes.Buffer
	_, err := c.CommandBundle(t.Context(), "c1", &got, 100)
	var se *StatusError
	if !errors.As(err, &se) || se.Status != http.StatusServiceUnavailable || se.RetryAfter != 7*time.Second || se.Message != "" || got.Len() != 0 {
		t.Errorf("the refusal is %#v, with %q written", err, got.String())
	}
}

func TestCommandBundleThatIsCutOff(t *testing.T) {
	stuck := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "50")
		_, _ = w.Write([]byte("half"))
		w.(http.Flusher).Flush()
		if strings.Contains(r.URL.Path, "stuck") {
			select {
			case <-stuck:
			case <-r.Context().Done():
			}
		}
	}))
	defer srv.Close()
	defer close(stuck)
	c, _ := NewClient(srv.URL, "the-key", nil)
	var got bytes.Buffer
	if _, err := c.CommandBundle(t.Context(), "c1", &got, 100); !errors.Is(err, ErrUnreachable) {
		t.Errorf("a connection that breaks is %v, want ErrUnreachable", err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.CommandBundle(ctx, "stuck", &got, 100); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("a body that stops is %v, want the end of the context", err)
	}
}
