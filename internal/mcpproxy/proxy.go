package mcpproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/textproto"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/pointerkind"
	"github.com/brig-sh/brig/internal/secret"
)

// MaxRequest bounds the body of a guest request. The proxy holds the whole
// message to judge it, so without a bound a guest could make the broker
// buffer without limit.
const MaxRequest = 1 << 20

// Outcomes recorded on the audit line that Decide does not produce.
const (
	// RefuseServerRequest is a server-to-client request dropped from a
	// response.
	RefuseServerRequest Verdict = "refused:server-request"
	// RefuseEncoding is a response with a Content-Encoding the filter
	// cannot read.
	RefuseEncoding Verdict = "refused:encoding"
	// RefuseTooLarge is a response message over the bound the filter holds,
	// answered with a JSON-RPC error in its place.
	RefuseTooLarge Verdict = "refused:too-large"
	// VerdictError is a request that failed: no credential, an upstream
	// that could not be reached, or a response the filter could not judge.
	VerdictError Verdict = "error"
)

// maxRecordField bounds Method and Tool on a Record. Both are strings the
// guest chose, and an audit line must not grow with them.
const maxRecordField = 64

// Record is the audit line of one exchange. It never carries arguments,
// results, header values or the credential. Method and Tool come from the
// guest and are not quoted here; whoever prints the line does that.
type Record struct {
	Sandbox, Server, Method, Tool string
	Verdict                       Verdict
	Status                        int // HTTP status the guest received
	Duration                      time.Duration
	// Grant is the id of the grant whose credential the exchange used, or
	// "". It is the name its placer gave it, never the value.
	Grant string
}

// Proxy forwards the MCP requests of a guest to the upstream server, with
// the credential injected on the host.
type Proxy struct {
	// Credentials resolves the secret a server names.
	Credentials secret.Broker
	// SourceTokens gets the token of a target with a Source. A target with
	// a Source never reads a secret.
	SourceTokens SourceTokens
	// Transport reaches the upstream. Nil means DefaultTransport.
	Transport http.RoundTripper
	// Audit, if set, receives one Record per exchange, and one per server
	// request dropped from a response.
	Audit func(Record)
	// Log, if set, receives what the guest is not told: why an upstream
	// could not be reached, or why a credential could not be resolved. The
	// error can name host addresses, a host secret or the store's own error,
	// such as a path.
	Log func(server string, err error)

	once      sync.Once
	transport http.RoundTripper
}

// Target is the server a request is for, and the sandbox that sent it.
type Target struct {
	Sandbox secret.Workload
	Server  v1alpha1.MCPServer // expanded: a preset already applied
	// Source, if set, is where the token comes from, and its URL is where
	// the request goes, in place of the server's credential and url. The
	// broker sets it on a preset server alone.
	Source *Source
	// SendSandboxName, if set, sends Sandbox.Sandbox upstream in
	// SandboxHeader, which says who can set it.
	SendSandboxName bool
	// Grant is the credential of a server with credential.grant: required,
	// placed with the broker while it runs. Such a server reads no secret
	// and takes no Source: without a Grant its call fails.
	Grant *Grant
}

// Grant is a granted credential, as one exchange uses it.
type Grant struct {
	// ID names the grant on the audit line.
	ID string
	// Value is the credential, sent as one header value.
	Value []byte
	// Transport reaches the upstream for this grant, so that its owner can
	// close every connection the credential was sent on. Nil is the
	// Proxy's own.
	Transport http.RoundTripper
}

// SandboxHeader carries the name of the sandbox that made a call, for a
// preset whose upstream records it. The upstream may match the name to the
// sandboxes the host reports, so a name that a policy or the guest chose
// would put a call on another sandbox. Two rules follow. The value is the
// name the host gives the sandbox, never one the guest sent, so the proxy
// owns the header on every server. And only a preset turns it on: the broker
// sets Target.SendSandboxName from the server's preset alone, so no policy
// can have a server of its own told which sandbox calls it.
const SandboxHeader = "Brig-Sandbox"

// forwardedRequestHeaders are the guest headers the upstream sees. Anything
// else, the guest's Authorization first, is dropped: a header the policy did
// not name could carry what the guest should not send, or steer the upstream.
// Content-Type is set by the proxy, not copied: the guest's charset could make
// the upstream decode the body other than as Decide read it.
var forwardedRequestHeaders = []string{"Accept", "Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID"}

// returnedResponseHeaders are the upstream headers the guest sees. Set-Cookie
// would give the guest upstream state the broker does not track, and
// WWW-Authenticate would send the agent into an OAuth flow for a credential
// the broker holds.
var returnedResponseHeaders = []string{"Content-Type", "Mcp-Session-Id", "MCP-Protocol-Version"}

// proxyOwnsHeader reports whether the upstream gets name only from the
// proxy, never from the guest, whatever inject.headers.allow says: the
// credential, the body's type and encoding, the name of the sandbox, and the
// headers a route drops as telling a server where the request came from.
func proxyOwnsHeader(name string) bool {
	f := strings.ToLower(name)
	switch f {
	case "authorization", "content-type", "content-length", "accept-encoding", "host", "forwarded", "via", "x-real-ip",
		"brig-sandbox":
		return true
	}
	return strings.HasPrefix(f, "x-forwarded-") || strings.HasPrefix(f, "x-brig-") || strings.HasPrefix(f, "proxy-")
}

// DefaultTransport returns a new clone of http.DefaultTransport that requires
// TLS 1.2, uses no proxy and never decompresses. A caller that sets more on
// it, a timeout, changes its own copy alone.
func DefaultTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	// The credential goes to the upstream only, as on a route, not through
	// a proxy the host environment names.
	t.Proxy = nil
	t.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	// The filter reads plain bytes; Accept-Encoding: identity is set on
	// each request.
	t.DisableCompression = true
	return t
}

func (p *Proxy) roundTripper() http.RoundTripper {
	p.once.Do(func() {
		if p.Transport != nil {
			p.transport = p.Transport
			return
		}
		p.transport = DefaultTransport()
	})
	return p.transport
}

// exchange is the state of one Serve call.
type exchange struct {
	p     *Proxy
	w     http.ResponseWriter
	t     Target
	start time.Time
	rec   Record
	id    json.RawMessage // the guest request's JSON-RPC id; nil if it has none
}

// Serve answers one guest request for t. The caller has already checked
// where the request came from and the guest's token; Serve drops the guest's
// Authorization and sends the credential t names instead.
func (p *Proxy) Serve(w http.ResponseWriter, r *http.Request, t Target) {
	x := &exchange{p: p, w: w, t: t, start: time.Now(),
		rec: Record{Sandbox: t.Sandbox.Sandbox, Server: t.Server.Name}}
	if t.Grant != nil {
		x.rec.Grant = t.Grant.ID
	}
	// Deferred, so that a stream aborted by panic is still recorded.
	defer func() { x.emit(x.rec) }()

	switch r.Method {
	case http.MethodPost:
		x.post(r)
	case http.MethodDelete:
		// Ends the MCP session upstream. There is no message to judge.
		x.rec.Verdict = Forward
		x.forward(r, http.MethodDelete, nil, "")
	default:
		// A GET opens a stream on which the server sends requests of its
		// own, which the guest cannot answer for the policy. It also
		// resumes a stream, which is not offered: the filter passes no
		// event id, so a client never tries.
		w.Header().Set("Allow", "POST, DELETE")
		x.fail(RefuseMethod, http.StatusMethodNotAllowed, "method not allowed")
	}
}

func (x *exchange) post(r *http.Request) {
	if !jsonRequest(r.Header) {
		x.rec.Verdict = RefuseParse
		x.refuse(Decision{Verdict: RefuseParse})
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, MaxRequest+1))
	if err != nil {
		x.fail(VerdictError, http.StatusBadRequest, "could not read the request")
		return
	}
	if len(body) > MaxRequest {
		x.fail(RefuseParse, http.StatusRequestEntityTooLarge, "request body too large")
		return
	}
	d := Decide(body, x.t.Server.Tools.Allows)
	x.rec.Verdict, x.rec.Method, x.rec.Tool = d.Verdict, clip(d.Method), clip(d.Tool)
	if d.Verdict != Forward {
		x.refuse(d)
		return
	}
	x.id = d.ID
	x.forward(r, http.MethodPost, d.Body, d.Method)
}

// jsonRequest reports whether h declares the body as JSON in UTF-8, the
// encoding Decide reads it in: one Content-Type of application/json, with no
// charset or charset=utf-8. Under another charset, UTF-7 for one, the same
// bytes can name another tool to an upstream that decodes by the declared
// charset.
func jsonRequest(h http.Header) bool {
	vs := h.Values("Content-Type")
	if len(vs) != 1 {
		return false
	}
	mt, params, err := mime.ParseMediaType(vs[0])
	if err != nil || mt != "application/json" {
		return false
	}
	cs, ok := params["charset"]
	return !ok || strings.EqualFold(cs, "utf-8")
}

// refuse answers a refused message without asking the upstream.
func (x *exchange) refuse(d Decision) {
	// A notification takes no response. A JSON-RPC body with a null id
	// would answer a request the guest never sent. A message refused as
	// unreadable or invalid has no id to answer, and is answered with null.
	notification := len(d.ID) == 0 && d.Verdict != RefuseParse && d.Verdict != RefuseBatch && d.Verdict != RefuseInvalid
	if notification {
		x.rec.Status = http.StatusAccepted
		x.w.WriteHeader(http.StatusAccepted)
		return
	}
	x.rec.Status = http.StatusOK
	x.w.Header().Set("Content-Type", "application/json")
	x.w.WriteHeader(http.StatusOK)
	x.w.Write(ErrorBody(d))
}

// forward sends the request upstream and relays the filtered answer.
func (x *exchange) forward(r *http.Request, method string, body []byte, rpcMethod string) {
	value, ok := x.credentialOrFail(r, nil, rpcMethod, body)
	if !ok {
		return
	}
	resp, ok := x.send(r, method, body, value)
	if !ok {
		return
	}
	// A supplied token can be revoked or expire before the cache drops it.
	// One fresh token is tried once; a second 401 is relayed, so a token
	// the server keeps refusing does not loop. The refused token is passed
	// on, so calls refused together share one fresh token. A secret is not
	// re-read: the store holds the same value.
	if resp.StatusCode == http.StatusUnauthorized && x.t.Source != nil && !x.granted() {
		io.Copy(io.Discard, io.LimitReader(resp.Body, MaxRequest))
		resp.Body.Close()
		if value, ok = x.credentialOrFail(r, value, rpcMethod, body); !ok {
			return
		}
		if resp, ok = x.send(r, method, body, value); !ok {
			return
		}
	}
	defer resp.Body.Close()
	x.relay(resp, rpcMethod, value)
}

// credentialOrFail returns the credential of the request, or answers the
// guest and reports false. rejected is a supplied token the server refused,
// or nil. rpcMethod and body are the guest's request, which the answer to an
// *ActionError depends on.
func (x *exchange) credentialOrFail(r *http.Request, rejected []byte, rpcMethod string, body []byte) ([]byte, bool) {
	srv := x.t.Server
	value, err := x.credential(r, rejected)
	var action *ActionError
	if errors.As(err, &action) {
		x.needsAction(action, rpcMethod, body)
		return nil, false
	}
	if err != nil {
		// The reason names a host secret and may hold the store's error,
		// such as a path, so it goes to the broker's log and not the guest.
		if x.p.Log != nil {
			x.p.Log(srv.Name, fmt.Errorf("the credential could not be resolved: %w", err))
		}
		x.fail(VerdictError, http.StatusBadGateway,
			fmt.Sprintf("the credential of mcp server %q could not be resolved; see the broker log", srv.Name))
		return nil, false
	}
	return value, true
}

// send makes one round trip upstream with value as the credential, or
// answers the guest and reports false. body is in memory, so a retry sends
// it again.
func (x *exchange) send(r *http.Request, method string, body []byte, value []byte) (*http.Response, bool) {
	srv := x.t.Server
	target := srv.URL
	// A granted credential goes to the server's own url, as the secret it
	// stands for would.
	if x.t.Source != nil && !x.granted() {
		target = x.t.Source.URL
	}
	up, err := http.NewRequestWithContext(r.Context(), method, target, bytes.NewReader(body))
	if err != nil {
		x.fail(VerdictError, http.StatusBadGateway, fmt.Sprintf("mcp server %q has an unusable url", srv.Name))
		return nil, false
	}
	names := forwardedRequestHeaders
	// A guest header that inject.headers.allow names is forwarded too, and
	// injectHeaders keeps only the values it lists, as on a route. Dropped
	// here, the allow entry would do nothing.
	if srv.Inject != nil && srv.Inject.Headers != nil {
		for _, a := range srv.Inject.Headers.Allow {
			if !proxyOwnsHeader(a.Name) {
				names = append(slices.Clip(names), a.Name)
			}
		}
	}
	for _, name := range names {
		if vs := r.Header.Values(name); len(vs) > 0 {
			up.Header[http.CanonicalHeaderKey(name)] = vs
		}
	}
	if err := injectHeaders(srv.Inject, up.Header, value); err != nil {
		x.fail(VerdictError, http.StatusBadGateway, fmt.Sprintf("mcp server %q: %v", srv.Name, err))
		return nil, false
	}
	// After injectHeaders, so that no allow or set entry changes the type
	// the upstream decodes the body under.
	if body != nil {
		up.Header.Set("Content-Type", "application/json")
	}
	// After injectHeaders too, so that a set entry cannot name a sandbox.
	// See SandboxHeader.
	up.Header.Del(SandboxHeader)
	if x.t.SendSandboxName {
		up.Header.Set(SandboxHeader, x.t.Sandbox.Sandbox)
	}
	// Last, so that no set header can ask for an encoding the filter cannot
	// read.
	up.Header.Set("Accept-Encoding", "identity")

	tr := x.p.roundTripper()
	if g := x.t.Grant; g != nil && g.Transport != nil {
		tr = g.Transport
	}
	resp, err := tr.RoundTrip(up)
	if err != nil {
		if x.p.Log != nil {
			x.p.Log(srv.Name, fmt.Errorf("unreachable: %w", err))
		}
		x.fail(VerdictError, http.StatusBadGateway, fmt.Sprintf("mcp server %q is unreachable", srv.Name))
		return nil, false
	}
	// Only an answer with no declared length: see cutBody.
	if resp.ContentLength < 0 {
		resp.Body = &cutBody{ReadCloser: resp.Body, ctx: up.Context()}
	}
	return resp, true
}

// cutBody is the body of an upstream answer to a call that ctx can end. It
// ends cleanly only while ctx is live.
//
// Ending the call closes its upstream connection, and closing a TLS
// connection sends close_notify before it closes the socket. A server that
// ends its answer when it sees the client go can get the last chunk back in
// between, to a read that is still waiting. That read reports io.EOF, as for
// an answer that is complete, and the guest would take the events it has for
// the whole answer. For an answer with no declared length, chunked or ended
// by the close of its connection, the two cannot be told apart once ctx is
// done, so the answer counts as cut.
//
// An answer that declared its length is not wrapped. The transport holds its
// body to that length and reports a short one as io.ErrUnexpectedEOF, so its
// io.EOF says that every byte arrived. The broker's proxy has the same rule.
//
// A guest that closes its connection ends the call too, since ctx derives from
// the guest's request. A stream whose end is read after the guest went is
// therefore recorded as an error, also when the guest had read all of it: the
// broker cannot tell that the guest did.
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

// credential returns the supplied token when the target has a Source, and
// otherwise resolves the secret the server names, or returns nil when it
// names none. rejected is a supplied token the server refused, or nil. The error names the
// secret, never its value, and is for the broker's log, except an
// *ActionError, which is for the guest.
func (x *exchange) credential(r *http.Request, rejected []byte) ([]byte, error) {
	// A granted credential comes from the grant and from nowhere else, and
	// this is checked before the Source and the store. A server whose
	// credential is granted names no secret, and a Source or a secret read
	// in its place would put a credential nobody granted on the call.
	if x.granted() {
		if x.t.Grant == nil {
			return nil, fmt.Errorf("mcp server %q takes a credential granted at run time, and none is granted to it",
				x.t.Server.Name)
		}
		return headerValue(x.t.Grant.Value, fmt.Sprintf("the credential granted to mcp server %q", x.t.Server.Name))
	}
	if x.t.Source != nil {
		return x.sourceToken(r.Context(), rejected)
	}
	c := x.t.Server.Credential
	if c == nil {
		return nil, nil
	}
	name := c.SecretRef.Name
	// The field of a document-shaped secret is not read here yet. Sending
	// the whole document instead would hand the upstream every other token
	// in it.
	if c.Field != "" {
		return nil, fmt.Errorf("credential.field is not supported on mcp server %q yet", x.t.Server.Name)
	}
	if x.p.Credentials == nil {
		return nil, fmt.Errorf("secret %q cannot be read: no credential store", name)
	}
	v, err := x.p.Credentials.Resolve(r.Context(), name, x.t.Sandbox)
	if errors.Is(err, secret.ErrNotFound) {
		return nil, fmt.Errorf("secret %q not found; create it with brig secret create %s", name, name)
	}
	if err != nil {
		return nil, fmt.Errorf("secret %q cannot be read: %w", name, err)
	}
	// A JSON object is never a header value, as on a route: an OAuth pair
	// or a pointer would hand the upstream every token in it. One cut short
	// is refused too, since it may still hold them. Trim reads past the
	// bytes an editor adds, which the route's check reads past as well.
	if t := pointerkind.Trim(v); len(t) > 0 && t[0] == '{' {
		if !json.Valid(t) {
			return nil, fmt.Errorf("secret %q is not valid JSON and not a header value", name)
		}
		return nil, fmt.Errorf("secret %q is a JSON document, not a header value", name)
	}
	return headerValue(v, fmt.Sprintf("secret %q", name))
}

// granted reports whether the target's credential is a granted one: the
// policy asks for a grant, or the broker handed one over.
func (x *exchange) granted() bool {
	return x.t.Grant != nil || x.t.Server.Credential.Granted()
}

// headerValue returns v as the upstream receives it in a header, or an error
// naming what when v cannot be one.
func headerValue(v []byte, what string) ([]byte, error) {
	// net/http trims this white space from the edges of a header value it
	// writes, so the upstream receives, and may echo, the trimmed value.
	// Redacting the stored one would miss that echo. A secret saved from a
	// file usually ends in a newline too.
	v = textproto.TrimBytes(v)
	if len(v) == 0 {
		return nil, fmt.Errorf("%s is empty", what)
	}
	// A line break would end the header and start one of the secret's
	// choosing; any other control byte breaks the header.
	for _, c := range v {
		if c < ' ' || c == 0x7f {
			return nil, fmt.Errorf("%s is not a header value", what)
		}
	}
	return v, nil
}

// injectHeaders applies inject.headers to h: Remove, then Allow, then Set
// with value in place of {value}, as on a route.
func injectHeaders(in *v1alpha1.Inject, h http.Header, value []byte) error {
	if in == nil || in.Headers == nil {
		return nil
	}
	hi := in.Headers
	for _, name := range hi.Remove {
		h.Del(name)
	}
	for _, a := range hi.Allow {
		var keep []string
		for _, v := range h.Values(a.Name) {
			for _, item := range strings.Split(v, ",") {
				if item = strings.TrimSpace(item); item != "" && slices.Contains(a.Values, item) {
					keep = append(keep, item)
				}
			}
		}
		h.Del(a.Name)
		if len(keep) > 0 {
			h.Set(a.Name, strings.Join(keep, ","))
		}
	}
	for _, s := range hi.Set {
		v := s.Value
		if strings.Contains(v, v1alpha1.PlaceholderValue) {
			if value == nil {
				return fmt.Errorf("header %s needs a credential and the server names none", s.Name)
			}
			v = strings.Replace(v, v1alpha1.PlaceholderValue, string(value), 1)
		}
		h.Set(s.Name, v)
	}
	return nil
}

// relay writes the upstream response to the guest: the allowed headers, and
// the body filtered and with the credential redacted.
func (x *exchange) relay(resp *http.Response, rpcMethod string, value []byte) {
	if ce := strings.TrimSpace(resp.Header.Get("Content-Encoding")); ce != "" && !strings.EqualFold(ce, "identity") {
		x.fail(RefuseEncoding, http.StatusBadGateway, "the mcp server answered with an encoded body")
		return
	}
	h := x.w.Header()
	for _, name := range returnedResponseHeaders {
		if vs := resp.Header.Values(name); len(vs) > 0 {
			h[http.CanonicalHeaderKey(name)] = vs
		}
	}
	if value != nil {
		redactHeader(h, value)
	}

	// An empty body, as for an accepted notification or an ended session,
	// has nothing to judge. Any other error, a reset before the first byte,
	// is a failed answer and not an empty one.
	br := bufio.NewReader(resp.Body)
	if _, err := br.Peek(1); err == io.EOF {
		h.Del("Content-Type")
		x.writeHeader(resp.StatusCode)
		return
	} else if err != nil {
		h.Del("Content-Type")
		h.Del("Mcp-Session-Id")
		h.Del("MCP-Protocol-Version")
		x.fail(VerdictError, http.StatusBadGateway, "the mcp server's response could not be read")
		return
	}
	src := struct {
		io.Reader
		io.Closer
	}{br, resp.Body}
	onDrop := func(d Dropped) {
		r := x.rec
		r.Verdict, r.Method, r.Tool, r.Status = RefuseServerRequest, clip(d.Method), "", resp.StatusCode
		x.emit(r)
	}
	filtered, mt, err := FilterResponse(resp.Header.Get("Content-Type"), src, rpcMethod, x.t.Server.Tools.Allows, onDrop)
	if err != nil {
		if resp.StatusCode >= 300 {
			// An error status carries its meaning without the body, which
			// the filter could not judge. A body that the end of the call
			// cut was not read, which is a failed answer: the guest gets
			// the same status, and the record says error.
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				x.rec.Verdict = VerdictError
			}
			h.Del("Content-Type")
			x.writeHeader(resp.StatusCode)
			return
		}
		verdict := VerdictError
		if errors.Is(err, errTooLarge) {
			verdict = RefuseTooLarge
			// The client waits on an answer for its id; a 502 would
			// leave the call without one.
			if len(x.id) > 0 {
				x.rec.Verdict = verdict
				h.Set("Content-Type", "application/json")
				x.writeHeader(http.StatusOK)
				x.w.Write(ErrorBody(Decision{Verdict: RefuseTooLarge, ID: x.id}))
				return
			}
		}
		h.Del("Content-Type")
		h.Del("Mcp-Session-Id")
		h.Del("MCP-Protocol-Version")
		x.fail(verdict, http.StatusBadGateway, "the mcp server's response could not be judged")
		return
	}
	defer filtered.Close()
	// The guest gets the bare media type the filter judged. The upstream's
	// value, a charset or a second Content-Type in it, could make a client
	// decode the body other than as the filter read it.
	h.Set("Content-Type", mt)
	var out io.Reader = filtered
	if value != nil {
		out = redact(filtered, value)
	}
	var final []byte
	if mt == "text/event-stream" && len(x.id) > 0 {
		final = append(append([]byte("data: "), ErrorBody(Decision{Verdict: RefuseTooLarge, ID: x.id})...), "\n\n"...)
	}
	x.stream(resp.StatusCode, out, final)
}

// stream copies body to the guest, flushing as each read arrives, since an
// agent waits on progress events. A read that fails before anything is
// written is a 502. One that fails after the headers are out aborts the
// response, so that the guest sees a broken stream and not a clean end.
// A message over the bound instead ends the stream with tooLarge, if set:
// the error answering the request, so the client is not left waiting on it.
func (x *exchange) stream(status int, body io.Reader, tooLarge []byte) {
	buf := make([]byte, 32<<10)
	flusher, _ := x.w.(http.Flusher)
	wrote := false
	for {
		n, err := body.Read(buf)
		if n > 0 {
			if !wrote {
				x.writeHeader(status)
				wrote = true
			}
			if _, werr := x.w.Write(buf[:n]); werr != nil {
				return // the guest went away
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if err == io.EOF {
			if !wrote {
				x.writeHeader(status)
			}
			return
		}
		if err != nil {
			verdict := VerdictError
			if errors.Is(err, errTooLarge) {
				verdict = RefuseTooLarge
				if tooLarge != nil {
					x.rec.Verdict = verdict
					if !wrote {
						x.writeHeader(status)
					}
					x.w.Write(tooLarge)
					if flusher != nil {
						flusher.Flush()
					}
					return
				}
			}
			if !wrote {
				h := x.w.Header()
				h.Del("Content-Type")
				h.Del("Mcp-Session-Id")
				h.Del("MCP-Protocol-Version")
				x.fail(verdict, http.StatusBadGateway, "the mcp server's response could not be judged")
				return
			}
			x.rec.Verdict = verdict
			// The deferred record in Serve runs as this unwinds, and
			// net/http drops the connection without logging.
			panic(http.ErrAbortHandler)
		}
	}
}

func (x *exchange) writeHeader(status int) {
	x.rec.Status = status
	x.w.WriteHeader(status)
}

// fail answers with a plain-text error and records verdict.
func (x *exchange) fail(verdict Verdict, status int, msg string) {
	x.rec.Verdict = verdict
	x.rec.Status = status
	http.Error(x.w, msg, status)
}

// emit sends one audit line.
func (x *exchange) emit(r Record) {
	if x.p.Audit == nil {
		return
	}
	r.Duration = time.Since(x.start)
	x.p.Audit(r)
}

// clip cuts s to maxRecordField bytes, at a rune boundary.
func clip(s string) string {
	if len(s) <= maxRecordField {
		return s
	}
	i := maxRecordField
	for i > 0 && !utf8.RuneStart(s[i]) {
		i--
	}
	return s[:i]
}
