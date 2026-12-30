package controlroom

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// An append is a PUT of the bytes as they are, with the host key and unsealed,
// at the offset given, and its answer says where the stream stands.
func TestAppendCommandOutputSendsTheBytes(t *testing.T) {
	batch := []byte("one\n\x00\xfftwo\n")
	var answer string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if r.Method != http.MethodPut || r.URL.Path != Base+"/agent/commands/c1/output" || r.URL.RawQuery != "offset=7" {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/octet-stream" {
			t.Errorf("content type %q", ct)
		}
		if r.Header.Get(apiKeyHeader) != "k3y" {
			t.Error("the append carries no host key")
		}
		if !bytes.Equal(body, batch) {
			t.Errorf("body %q", body)
		}
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	c, err := NewClient(srv.URL, "k3y", nil)
	if err != nil {
		t.Fatal(err)
	}
	b := &fakeBatcher{}
	c.UseBatcher(b)
	for _, tc := range []struct {
		answer string
		want   OutputAnswer
	}{
		{`{"next_offset":17,"state":"open","cut_by":null,"redacted":false}`, OutputAnswer{17, OutputOpen, ""}},
		{`{"next_offset":17,"state":"open","redacted":2}`, OutputAnswer{17, OutputOpen, ""}},
		{`{"next_offset":17,"state":"ended","cut_by":""}`, OutputAnswer{17, OutputEnded, ""}},
		{`{"next_offset":7,"state":"cut","cut_by":"command_cap"}`, OutputAnswer{7, OutputCut, CutByCommandCap}},
		{`{"next_offset":7,"state":"cut","cut_by":"account_cap"}`, OutputAnswer{7, OutputCut, CutByAccountCap}},
	} {
		answer = tc.answer
		got, err := c.AppendCommandOutput(t.Context(), "c1", 7, batch)
		if err != nil || got != tc.want {
			t.Errorf("%s: %+v, %v, want %+v", tc.answer, got, err, tc.want)
		}
	}
	if len(b.routes) != 0 {
		t.Errorf("an append was sealed on %v", b.routes)
	}
}

// Each refusal can be told from the others, and no error holds a byte of the
// output, also when the answer repeats it.
func TestAppendCommandOutputErrorsHoldNoOutput(t *testing.T) {
	const output = "s3cr3t-output"
	for _, tc := range []struct {
		name   string
		status int
		header string
		body   string
		check  func(err error) bool
	}{
		{"mismatch", 409, "", `{"error":{"code":"offset_mismatch","message":"` + output + `"},"next_offset":42}`, func(err error) bool {
			var m *OffsetMismatchError
			return errors.As(err, &m) && m.NextOffset == 42
		}},
		{"mismatch, code at the top", 409, "", `{"code":"offset_mismatch","next_offset":0}`, func(err error) bool {
			var m *OffsetMismatchError
			return errors.As(err, &m) && m.NextOffset == 0
		}},
		{"mismatch with no offset", 409, "", `{"code":"offset_mismatch"}`, isStatus(409, "offset_mismatch", 0)},
		{"mismatch with a negative offset", 409, "", `{"code":"offset_mismatch","next_offset":-1}`, isStatus(409, "offset_mismatch", 0)},
		{"too large", 413, "", `{"error":{"code":"batch_too_large","message":"` + output + `"}}`, isStatus(413, "batch_too_large", 0)},
		{"rate limited", 429, "2", `{"error":{"code":"rate_limited","message":"` + output + `"}}`, isStatus(429, "rate_limited", 2*time.Second)},
		{"unavailable", 503, "", `{"error":{"code":"unavailable"}}`, isStatus(503, "unavailable", 0)},
		{"invalid", 400, "", `{"error":{"code":"invalid_request"}}`, isStatus(400, "invalid_request", 0)},
		{"not found", 404, "", `{"error":{"code":"not_found"}}`, isStatus(404, "not_found", 0)},
		{"flat mismatch", 409, "", `{"error":"offset_mismatch","next_offset":42}`, func(err error) bool {
			var m *OffsetMismatchError
			return errors.As(err, &m) && m.NextOffset == 42
		}},
		{"flat mismatch with no offset", 409, "", `{"error":"offset_mismatch"}`, isStatus(409, "offset_mismatch", 0)},
		{"flat mismatch with a negative offset", 409, "", `{"error":"offset_mismatch","next_offset":-1}`, isStatus(409, "offset_mismatch", 0)},
		{"flat too large", 413, "", `{"error":"batch_too_large"}`, isStatus(413, "batch_too_large", 0)},
		{"flat rate limited", 429, "2", `{"error":"rate_limited"}`, isStatus(429, "rate_limited", 2*time.Second)},
		{"flat unavailable", 503, "", `{"error":"unavailable"}`, isStatus(503, "unavailable", 0)},
		{"a flat code that repeats the request", 400, "", `{"error":"` + output + `"}`, isStatus(400, "", 0)},
		{"a page that repeats the request", 502, "", "bad gateway: " + output, isStatus(502, "", 0)},
		{"a code that repeats the request", 400, "", `{"code":"` + output + `"}`, isStatus(400, "", 0)},
		{"not JSON", 200, "", output, func(err error) bool { return errors.Is(err, ErrOutputAnswer) }},
		{"another state", 200, "", `{"next_offset":1,"state":"` + output + `"}`, func(err error) bool { return errors.Is(err, ErrOutputAnswer) }},
		{"no offset", 200, "", `{"state":"open"}`, func(err error) bool { return errors.Is(err, ErrOutputAnswer) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if tc.header != "" {
					w.Header().Set("Retry-After", tc.header)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			c, _ := NewClient(srv.URL, "k3y", nil)
			_, err := c.AppendCommandOutput(t.Context(), "c1", 0, []byte(output))
			if err == nil || !tc.check(err) {
				t.Fatalf("err = %#v", err)
			}
			if strings.Contains(err.Error(), output) {
				t.Errorf("the error holds the output: %v", err)
			}
		})
	}
	t.Run("no answer", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		srv.Close()
		c, _ := NewClient(srv.URL, "k3y", nil)
		if _, err := c.AppendCommandOutput(t.Context(), "c1", 0, []byte(output)); !errors.Is(err, ErrUnreachable) || strings.Contains(err.Error(), output) {
			t.Errorf("err = %v", err)
		}
	})
}

func isStatus(status int, code string, retry time.Duration) func(error) bool {
	return func(err error) bool {
		var se *StatusError
		return errors.As(err, &se) && se.Status == status && se.Code == code && se.RetryAfter == retry
	}
}

// An append that no deployment would take sends nothing.
func TestAppendCommandOutputRefusesABadBatch(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer srv.Close()
	c, _ := NewClient(srv.URL, "k3y", nil)
	if _, err := c.AppendCommandOutput(context.Background(), "../x", 0, nil); !errors.Is(err, ErrCommandID) {
		t.Errorf("a bad id: %v", err)
	}
	if _, err := c.AppendCommandOutput(context.Background(), "c1", -1, nil); !errors.Is(err, ErrOutputBatch) {
		t.Errorf("a negative offset: %v", err)
	}
	if _, err := c.AppendCommandOutput(context.Background(), "c1", 0, make([]byte, MaxOutputBatch+1)); !errors.Is(err, ErrOutputBatch) {
		t.Errorf("a batch over the cap: %v", err)
	}
	if hits.Load() != 0 {
		t.Errorf("%d requests", hits.Load())
	}
}
