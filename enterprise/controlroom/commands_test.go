package controlroom

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The poll goes as plain JSON with the wait, never sealed; a result goes sealed
// on the result route.
func TestCommandPollIsPlainAndAResultIsSealed(t *testing.T) {
	var got []sealedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		got = append(got, sealedRequest{r.Header.Get("Content-Type"), r.URL.Path, body})
		if r.URL.Path == Base+"/agent/commands/poll" {
			_, _ = io.WriteString(w, `{"commands":[{"id":"c1","statement":"c3Q=","signature":"c2c=","extra":1}],"other":true}`)
			return
		}
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBatcher{}
	c.UseBatcher(b)

	cmds, err := c.PollCommands(context.Background())
	if err != nil || len(cmds) != 1 || cmds[0] != (Command{ID: "c1", Statement: "c3Q=", Signature: "c2c="}) {
		t.Fatalf("commands = %+v, err = %v", cmds, err)
	}
	if err := c.PostCommandResult(context.Background(), "c1", map[string]any{"confirmed": true}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("%d requests", len(got))
	}
	if got[0].contentType != "application/json" || got[0].body["wait_s"] != float64(PollWait) {
		t.Errorf("poll = %+v, want plain JSON with wait_s", got[0])
	}
	if got[1].path != Base+"/agent/commands/c1/result" || got[1].body["route"] != "result" {
		t.Errorf("result = %+v, want a batch on the result route", got[1])
	}
	if len(b.routes) != 1 || b.routes[0] != "result" || b.accepts != 1 {
		t.Errorf("sealed routes %v, accepts %d", b.routes, b.accepts)
	}
}

// An id that could address another route is refused before any request.
func TestACommandResultWithABadIDSendsNothing(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "k3y", nil)
	for _, id := range []string{"", "..", "a/b", "../../agent/events", "a%2Fb", "a b", string(make([]byte, 129))} {
		if err := c.PostCommandResult(context.Background(), id, nil); !errors.Is(err, ErrCommandID) {
			t.Errorf("id %q: err = %v", id, err)
		}
	}
	for _, p := range []string{"/agent/commands/poll", "/agent/commands/a/b/result", "/agent/commands//result"} {
		if r := batchRoute(p); r != "" {
			t.Errorf("%s seals as %q", p, r)
		}
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests", hits.Load())
	}
}

// A refusal's code is read from either shape the deployment answers with.
func TestStatusErrorCarriesTheCode(t *testing.T) {
	for _, body := range []string{`{"error":{"code":"contain_not_granted","message":"no"}}`, `{"code":"contain_not_granted"}`} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, body)
		}))
		c, _ := NewClient(srv.URL, "k3y", nil)
		_, err := c.PollCommands(context.Background())
		srv.Close()
		var se *StatusError
		if !errors.As(err, &se) || se.Status != 403 || se.Code != "contain_not_granted" {
			t.Errorf("%s: err = %#v", body, err)
		}
	}
}

// orderBatcher fails the test when a Seal comes before the last one was
// accepted, the interleaving that would fork the chain.
type orderBatcher struct {
	t       *testing.T
	mu      sync.Mutex
	pending bool
}

func (b *orderBatcher) Seal(route string, payload []byte) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.pending {
		b.t.Error("a batch was sealed while another was in flight")
	}
	b.pending = true
	return payload, "application/vnd.brig.host-batch+json", nil
}

func (b *orderBatcher) Accept([]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pending = false
	return nil
}

func (b *orderBatcher) Resume(int64, string) error { return nil }

// Reports and results sent from two goroutines are sealed one at a time.
func TestSealedPostsFromTwoGoroutinesDoNotInterleave(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Millisecond)
		_, _ = io.WriteString(w, `{}`)
	}))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "k3y", nil)
	c.UseBatcher(&orderBatcher{t: t})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(2)
		go func() { defer wg.Done(); _, _ = c.IngestEvents(context.Background(), nil) }()
		go func() { defer wg.Done(); _ = c.PostCommandResult(context.Background(), "c1", nil) }()
	}
	wg.Wait()
}
