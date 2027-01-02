// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package controlroom

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// chainBatcher is a Batcher that keeps one pending batch and a head, as the
// host agent's chain does. A batch's body names its seq and the payload.
type chainBatcher struct {
	seq     int64
	pending string
	path    string
}

func (b *chainBatcher) Seal(_, path string, payload []byte) ([]byte, string, error) {
	if b.pending != "" {
		return nil, "", errors.New("a batch is pending")
	}
	b.path, b.pending = path, fmt.Sprintf("%d %s", b.seq+1, payload)
	return []byte(b.pending), "sealed", nil
}

func (b *chainBatcher) Pending() (string, []byte, string, bool) {
	return b.path, []byte(b.pending), "sealed", b.pending != ""
}

func (b *chainBatcher) Accept([]byte) error { b.seq++; b.pending = ""; return nil }
func (b *chainBatcher) Discard() error      { b.pending = ""; return nil }
func (b *chainBatcher) Resume(seq int64, _ string) error {
	b.seq, b.pending = seq, ""
	return nil
}

// room answers each post with the next of answers, or 200 once they are used
// up, and keeps what it was sent.
type room struct {
	answers []string // "status body"
	got     []string // "path body"
}

func (r *room) serve(t *testing.T) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		body, _ := io.ReadAll(req.Body)
		r.got = append(r.got, strings.TrimPrefix(req.URL.Path, Base)+" "+string(body))
		if len(r.answers) == 0 {
			_, _ = io.WriteString(w, `{}`)
			return
		}
		var status int
		var answer string
		_, _ = fmt.Sscanf(r.answers[0], "%d %s", &status, &answer)
		r.answers = r.answers[1:]
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	c, err := NewClient(srv.URL, "k", srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// A result the deployment took is not signed a second time when a poll that
// was answered before it was recorded delivers the command once more. One it
// did not take, one with other content and one past the window are sent.
func TestAResultTheDeploymentTookIsSentOnce(t *testing.T) {
	r := &room{}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{})
	now := time.Now()
	c.now = func() time.Time { return now }
	post := func(id, result string) {
		t.Helper()
		if err := c.PostCommandResult(context.Background(), id, result); err != nil {
			t.Fatal(err)
		}
	}
	post("c1", "done")
	post("c1", "done")
	if len(r.got) != 1 {
		t.Fatalf("sent %q, want the result once", r.got)
	}
	post("c2", "done")
	post("c1", "other")
	if len(r.got) != 3 {
		t.Fatalf("sent %q, want another command's and another result too", r.got)
	}
	now = now.Add(answeredFor)
	post("c1", "other")
	if len(r.got) != 4 {
		t.Fatalf("sent %q, want the result again once the window is over", r.got)
	}
	if len(c.answered) != 1 {
		t.Errorf("%d answers kept, want the old ones forgotten", len(c.answered))
	}
}

// A result that failed is sent again on the next delivery.
func TestAResultTheDeploymentDidNotTakeIsSentAgain(t *testing.T) {
	r := &room{answers: []string{`503 {}`}}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{})
	if err := c.PostCommandResult(context.Background(), "c1", "done"); err == nil {
		t.Fatal("a 503 was taken as an answer")
	}
	if err := c.PostCommandResult(context.Background(), "c1", "done"); err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 2 || r.got[0] != r.got[1] {
		t.Fatalf("sent %q, want the same batch again and no second one of the result", r.got)
	}
}

// A 409 that names the deployment's head settles the batch by it, whatever its
// code: the host signs its next batch after that head. The refused post is not
// signed again, since the refusal was of its content and not of its place.
func TestARefusalThatNamesTheHeadSettlesTheBatch(t *testing.T) {
	const refusal = `{"error":{"code":"invalid_state"},"head":{"seq":%d,"digest":"sha256:abc"}}`
	for name, tc := range map[string]struct {
		head int64
		next string
	}{
		"the deployment does not hold the batch": {head: 0, next: "1 "},
		"the deployment holds the batch":         {head: 1, next: "2 "},
		"the deployment is further":              {head: 7, next: "8 "},
	} {
		t.Run(name, func(t *testing.T) {
			r := &room{answers: []string{"409 " + fmt.Sprintf(refusal, tc.head)}}
			c := r.serve(t)
			c.UseBatcher(&chainBatcher{})
			var se *StatusError
			if err := c.PostCommandResult(context.Background(), "c1", "a"); !errors.As(err, &se) || se.Status != http.StatusConflict {
				t.Fatalf("got %v, want the 409", err)
			}
			if err := c.PostCommandResult(context.Background(), "c2", "b"); err != nil {
				t.Fatalf("the next post: %v", err)
			}
			if len(r.got) != 2 || !strings.HasPrefix(r.got[1], "/agent/commands/c2/result "+tc.next) {
				t.Errorf("sent %q, want the next batch right after, at %q", r.got, tc.next)
			}
		})
	}
}

// The same holds for a batch left pending from before a restart.
func TestAPendingBatchIsSettledByTheHeadARefusalNames(t *testing.T) {
	r := &room{answers: []string{`409 {"error":{"code":"invalid_state"},"head":{"seq":3,"digest":"sha256:abc"}}`}}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{seq: 3, path: "/agent/commands/old/result", pending: "4 old"})
	if err := c.PostCommandResult(context.Background(), "c1", "a"); err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 2 || !strings.HasSuffix(r.got[0], " 4 old") || !strings.Contains(r.got[1], "/c1/result 4 ") {
		t.Errorf("sent %q, want the pending batch, then a new one at its seq", r.got)
	}
}

// A result left pending and refused on its resend is not signed again by the
// post of the same result that resent it.
func TestARefusedResendOfTheSameResultIsNotSignedAgain(t *testing.T) {
	for name, refusal := range map[string]string{
		"a 409 that names the head": `409 {"error":{"code":"invalid_state"},"head":{"seq":0,"digest":""}}`,
		"a 422":                     `422 {"error":{"code":"result_not_applied"}}`,
	} {
		t.Run(name, func(t *testing.T) { refusedResend(t, refusal) })
	}
}

func refusedResend(t *testing.T, refusal string) {
	t.Helper()
	r := &room{answers: []string{`503 {}`, refusal}}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{})
	for range 2 {
		if err := c.PostCommandResult(context.Background(), "c1", "a"); err == nil {
			t.Fatal("a refusal was taken as an answer")
		}
	}
	if len(r.got) != 2 || r.got[0] != r.got[1] {
		t.Fatalf("sent %q, want the one batch twice", r.got)
	}
	if err := c.PostCommandResult(context.Background(), "c2", "b"); err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 3 || !strings.Contains(r.got[2], "/c2/result 1 ") {
		t.Errorf("sent %q, want the next result at the freed seq", r.got)
	}
}

// The head settles a refused batch on the retry after a head mismatch too.
func TestARefusalOfTheRetrySettlesTheBatch(t *testing.T) {
	r := &room{answers: []string{
		`409 {"code":"batch_head_mismatch","head":{"seq":5,"digest":"sha256:abc"}}`,
		`409 {"error":{"code":"invalid_state"},"head":{"seq":5,"digest":"sha256:abc"}}`,
	}}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{})
	if err := c.PostCommandResult(context.Background(), "c1", "a"); err == nil {
		t.Fatal("a 409 was taken as an answer")
	}
	if err := c.PostCommandResult(context.Background(), "c2", "b"); err != nil {
		t.Fatal(err)
	}
	if len(r.got) != 3 || !strings.Contains(r.got[2], "/c2/result 6 ") {
		t.Errorf("sent %q, want the next result right after the retry", r.got)
	}
}

// A 409 that names no head leaves the batch pending. The deployment may hold
// it, and a second statement for its seq would fork the chain.
func TestARefusalThatNamesNoHeadKeepsTheBatch(t *testing.T) {
	r := &room{answers: []string{`409 {"error":{"code":"invalid_state"}}`, `409 {"error":{"code":"invalid_state"}}`}}
	c := r.serve(t)
	c.UseBatcher(&chainBatcher{})
	for _, id := range []string{"c1", "c2"} {
		if err := c.PostCommandResult(context.Background(), id, id); err == nil {
			t.Fatal("a 409 was taken as an answer")
		}
	}
	if len(r.got) != 2 || r.got[0] != r.got[1] {
		t.Errorf("sent %q, want the first batch both times", r.got)
	}
}
