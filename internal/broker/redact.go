package broker

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
)

// redacted replaces a credential in a response body.
const redacted = "[redacted]"

// redactResponse removes the credential from a response before the guest gets
// it. An upstream that reflects request headers, in a header, a cookie or the
// body, would otherwise hand the guest the value the route keeps from it.
//
// It drops every Set-Cookie, and every header whose value holds one of the
// injected strings. It replaces those strings in the body, as it streams, and
// drops the trailers that hold one. It matches the exact strings that went
// upstream. A credential the upstream sends back encoded another way, such as
// URL-escaped, is not found.
//
// The match needs a plain body. The transport undoes the gzip it asked for
// and drops Content-Encoding. A body still encoded is refused with
// errEncoded, which the guest gets as a 502.
func (u *upstreamTrip) redactResponse(ctx context.Context, resp *http.Response) error {
	if encoded(resp) {
		return errEncoded
	}
	secrets := slices.Clone(u.secrets)
	resp.Header.Del("Set-Cookie")
	for name, values := range resp.Header {
		if slices.ContainsFunc(values, func(v string) bool { return holdsAny(v, secrets) }) {
			delete(resp.Header, name)
		}
	}
	// Read before the length is dropped: see cutBody for why it matters.
	declared := resp.ContentLength >= 0 || unzippedOfADeclaredLength(resp)
	// The length changes with each replacement.
	resp.Header.Del("Content-Length")
	resp.ContentLength = -1
	if !declared {
		resp.Body = &cutBody{ReadCloser: resp.Body, ctx: ctx}
	}
	resp.Body = newRedactor(resp, secrets)
	return nil
}

// cutBody is the body of an upstream answer to a request that ctx can end. It
// ends cleanly only while ctx is live.
//
// Ending the request closes its upstream connection, and closing a TLS
// connection sends close_notify before it closes the socket. An upstream that
// ends its answer when it sees the client go can get the last chunk back in
// between, to a read that is still waiting. That read reports io.EOF, as for
// an answer that is complete, and the guest would take the part it has for
// the whole. For an answer with no declared length, chunked or ended by the
// close of its connection, the two cannot be told apart once ctx is done, so
// the answer counts as cut.
//
// An answer that declared its length is not wrapped. The transport holds its
// body to that length and reports a short one as io.ErrUnexpectedEOF, so its
// io.EOF says that every byte arrived, also when ctx ended after the last one.
// See unzippedOfADeclaredLength for an answer whose gzip the transport undid.
type cutBody struct {
	io.ReadCloser
	ctx context.Context
}

func (b *cutBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF && b.ctx.Err() != nil {
		err = b.ctx.Err()
	}
	return n, err
}

// unzippedOfADeclaredLength reports whether resp is an answer that declared
// its length and whose gzip the transport undid.
//
// The transport drops the length of such an answer, since the length was of
// the compressed body, so ContentLength no longer says that there was one.
// What is left to tell is how HTTP/1.1 frames a body: by a length, in chunks,
// or by the close of the connection. An answer that is neither chunked nor
// ended by the close had a length. Its body is still held to that length
// under the gzip reader, and a short one is still io.ErrUnexpectedEOF.
//
// An answer with a length that also closes its connection is not told from
// one the close ends, and HTTP/2 has no such mark. Both count as answers
// with no declared length, which cuts a complete one at most.
func unzippedOfADeclaredLength(resp *http.Response) bool {
	return resp.Uncompressed && resp.ProtoMajor == 1 && len(resp.TransferEncoding) == 0 && !resp.Close
}

// errEncoded is a response body in a content coding the broker cannot read.
var errEncoded = errors.New("the response body has a content coding")

// encoded reports whether resp has a body in a coding other than identity.
func encoded(resp *http.Response) bool {
	if resp.Body == nil || resp.Body == http.NoBody {
		return false
	}
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, coding := range strings.Split(v, ",") {
			if c := strings.TrimSpace(coding); c != "" && !strings.EqualFold(c, "identity") {
				return true
			}
		}
	}
	return false
}

func holdsAny(s string, secrets []string) bool {
	return slices.ContainsFunc(secrets, func(x string) bool { return strings.Contains(s, x) })
}

// redactor replaces the secrets in a body as it streams.
//
// A secret can span two reads. The redactor holds back the longest end of
// what it read that is the start of a secret, and sends everything before
// it. A secret is a header value and holds no line break, so the end of an
// event in an event stream is never held, and each event reaches the guest
// when the upstream sends it.
type redactor struct {
	rc      io.ReadCloser
	resp    *http.Response
	secrets [][]byte
	buf     []byte
	// held is the end of the last read that could start a secret, and out
	// is what is ready to send.
	held, out []byte
	err       error
}

func newRedactor(resp *http.Response, secrets []string) *redactor {
	r := &redactor{rc: resp.Body, resp: resp, buf: make([]byte, 32<<10)}
	for _, s := range secrets {
		if s != "" {
			r.secrets = append(r.secrets, []byte(s))
		}
	}
	// The longest first, so a secret that holds a shorter one is replaced
	// whole.
	slices.SortFunc(r.secrets, func(a, b []byte) int { return len(b) - len(a) })
	return r
}

func (r *redactor) Read(p []byte) (int, error) {
	for len(r.out) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		n, err := r.rc.Read(r.buf)
		data := append(r.held, r.buf[:n]...)
		r.held = nil
		for _, s := range r.secrets {
			data = bytes.ReplaceAll(data, s, []byte(redacted))
		}
		if err != nil {
			r.out, r.err = data, err
			break
		}
		keep := r.startOfSecret(data)
		r.out = data[:len(data)-keep]
		r.held = bytes.Clone(data[len(data)-keep:])
	}
	n := copy(p, r.out)
	r.out = r.out[n:]
	return n, nil
}

// startOfSecret returns the length of the longest end of data that is a
// proper prefix of a secret.
func (r *redactor) startOfSecret(data []byte) int {
	longest := 0
	for _, s := range r.secrets {
		for k := min(len(s)-1, len(data)); k > longest; k-- {
			if bytes.HasPrefix(s, data[len(data)-k:]) {
				longest = k
				break
			}
		}
	}
	return longest
}

// Close closes the body and drops the trailers that hold a secret.
// ReverseProxy copies the trailers after it closes the body.
func (r *redactor) Close() error {
	err := r.rc.Close()
	var secrets []string
	for _, s := range r.secrets {
		secrets = append(secrets, string(s))
	}
	for name, values := range r.resp.Trailer {
		if slices.ContainsFunc(values, func(v string) bool { return holdsAny(v, secrets) }) {
			delete(r.resp.Trailer, name)
		}
	}
	return err
}
