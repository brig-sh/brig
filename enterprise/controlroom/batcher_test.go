package controlroom

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

// fakeBatcher stands in for the signing hook: it wraps a payload in a plain
// envelope and counts what the Client does with each answer.
type fakeBatcher struct {
	mu       sync.Mutex
	seq      int64
	routes   []string
	payloads []string
	accepts  int
	resumed  []int64
}

func (b *fakeBatcher) Seal(route, _ string, payload []byte) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.seq++
	b.routes = append(b.routes, route)
	b.payloads = append(b.payloads, string(payload))
	env, err := json.Marshal(map[string]any{"seq": b.seq, "route": route, "payload": string(payload)})
	return env, "application/vnd.brig.host-batch+json", err
}

func (b *fakeBatcher) Accept([]byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.accepts++
	return nil
}

// Pending is never set: a fake batch is settled or forgotten by its post.
func (b *fakeBatcher) Pending() (string, []byte, string, bool) { return "", nil, "", false }

func (b *fakeBatcher) Discard() error { return nil }

func (b *fakeBatcher) Resume(seq int64, digest string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.resumed = append(b.resumed, seq)
	b.seq = seq
	return nil
}

// sealedRequest is what one request carried, read by a server that takes the
// envelope rather than plain JSON.
type sealedRequest struct {
	contentType string
	path        string
	body        map[string]any
}

func TestABatcherSealsEachAgentRequest(t *testing.T) {
	var got []sealedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var body map[string]any
		_ = json.Unmarshal(data, &body)
		got = append(got, sealedRequest{r.Header.Get("Content-Type"), r.URL.Path, body})
		_, _ = io.WriteString(w, `{"accepted":1}`)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBatcher{}
	c.UseBatcher(b)

	if err := c.ReportSandboxes(context.Background(), []Sandbox{{Sandbox: "brig-ubuntu", State: "running"}}); err != nil {
		t.Fatalf("ReportSandboxes: %v", err)
	}
	if _, err := c.IngestEvents(context.Background(), []Event{{Kind: "run_started", Sandbox: "brig-ubuntu"}}); err != nil {
		t.Fatalf("IngestEvents: %v", err)
	}

	if len(got) != 2 {
		t.Fatalf("server saw %d requests, want 2", len(got))
	}
	for _, g := range got {
		if g.contentType != "application/vnd.brig.host-batch+json" {
			t.Errorf("%s content type = %q, not the batch envelope", g.path, g.contentType)
		}
		if _, ok := g.body["payload"]; !ok {
			t.Errorf("%s body is not an envelope: %v", g.path, g.body)
		}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if want := []string{"sandboxes", "events"}; !equalStrings(b.routes, want) {
		t.Errorf("sealed routes = %v, want %v", b.routes, want)
	}
	if b.accepts != 2 {
		t.Errorf("accepts = %d, want one per 2xx", b.accepts)
	}
}

func TestAHeadMismatchResumesAndResendsOnce(t *testing.T) {
	var payloads []string
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		var env struct {
			Payload string `json:"payload"`
		}
		_ = json.Unmarshal(data, &env)
		payloads = append(payloads, env.Payload)
		calls++
		if calls == 1 {
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"code":"batch_head_mismatch","head":{"seq":5,"digest":"sha256:abc"}}`)
			return
		}
		_, _ = io.WriteString(w, `{"accepted":1}`)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBatcher{}
	c.UseBatcher(b)

	res, err := c.IngestEvents(context.Background(), []Event{{Kind: "run_started", Sandbox: "brig-ubuntu"}})
	if err != nil {
		t.Fatalf("IngestEvents after a resumable mismatch: %v", err)
	}
	if res.Accepted != 1 {
		t.Fatalf("accepted = %d, want the resend to land", res.Accepted)
	}
	if calls != 2 {
		t.Fatalf("server saw %d requests, want the first and one resend", calls)
	}
	if len(payloads) != 2 || payloads[0] != payloads[1] {
		t.Fatalf("payloads = %v, want the same body resent once", payloads)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.resumed) != 1 || b.resumed[0] != 5 {
		t.Fatalf("resumed = %v, want it to adopt the server's head seq 5", b.resumed)
	}
	if b.accepts != 1 {
		t.Fatalf("accepts = %d, want one after the resend was taken", b.accepts)
	}
}

// A 409 that is not a head mismatch is not retried: it is a status error like
// any other, and the chain does not resume when it names no head.
func TestAnotherConflictIsNotRetried(t *testing.T) {
	var calls int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.WriteHeader(http.StatusConflict)
		_, _ = io.WriteString(w, `{"code":"something_else"}`)
	}))
	defer srv.Close()

	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBatcher{}
	c.UseBatcher(b)

	var se *StatusError
	_, err = c.IngestEvents(context.Background(), nil)
	if !errors.As(err, &se) || se.Status != http.StatusConflict {
		t.Fatalf("err = %v, want a 409 status error", err)
	}
	if calls != 1 {
		t.Fatalf("server saw %d requests, want no resend", calls)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.resumed) != 0 || b.accepts != 0 {
		t.Fatalf("resumed %v accepts %d, want none on a non-mismatch conflict", b.resumed, b.accepts)
	}
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
