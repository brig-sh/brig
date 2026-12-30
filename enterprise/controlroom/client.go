package controlroom

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Base is the Control Room API prefix.
const Base = "/api/v2/control-room"

// The router's CSRF double-submit check and the agent's credential.
const (
	csrfCookie   = "CSRF-TOKEN"
	csrfHeader   = "X-CSRFToken"
	apiKeyHeader = "X-API-Key"
)

// maxResponseBytes bounds what is read of an answer.
const maxResponseBytes = 1 << 20

// ErrUnreachable is a request that got no answer.
var ErrUnreachable = errors.New("controlroom: the Control Room did not answer")

// StatusError is a non-2xx answer.
type StatusError struct {
	Status  int
	Message string
	// Code is the deployment's error code, as in {"error":{"code":...}} or
	// {"code":...}, or "".
	Code string
	// RetryAfter is the wait a 429 or 503 asked for in Retry-After, or 0.
	RetryAfter time.Duration
}

func (e *StatusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("controlroom: HTTP %d", e.Status)
	}
	return fmt.Sprintf("controlroom: HTTP %d: %s", e.Status, e.Message)
}

// A Batcher signs each agent request as one statement of a chain and reads the
// deployment's answer to it. controlroom defines the interface and calls it;
// the reporting agent (enterprise/internal/hostagent) implements it with
// internal/hoststmt. The signing lives there and not here, so this package
// keeps to the standard library and the warden still links it without linking
// brig (see arch_test.go).
//
// The Client calls a Batcher for one sealed post at a time: Seal builds the
// next statement, and the Client settles it with Accept, Resume or Discard
// before the next Seal, even when the reports and the command results are sent
// from two goroutines. A batch that got no answer, a 5xx, a 408 or a 429 is not
// settled: the deployment may hold it, so the Client resends its exact bytes
// before it seals anything new, and the Batcher never signs a second statement
// for its seq.
type Batcher interface {
	// Seal wraps payload, the JSON body of a post to path on route
	// ("sandboxes", "events" or "result"), into the signed request body and its
	// content type, which the Client sends in place of the plain JSON. It keeps
	// the batch pending until it is settled, and refuses while one is.
	Seal(route, path string, payload []byte) (body []byte, contentType string, err error)
	// Pending is the batch Seal signed that is not yet settled, if one stands,
	// with the path and the exact bytes and content type it was sent with,
	// including one kept from before a restart.
	Pending() (path string, body []byte, contentType string, ok bool)
	// Accept advances the chain once the deployment accepted the sealed batch, and
	// is given the answer body so the Batcher can keep the receipt the deployment
	// signed for the batch. The bytes are the response as read, or empty.
	Accept(response []byte) error
	// Resume adopts the head the deployment named in a 409 and drops the
	// pending batch, so the next Seal follows the server's record.
	Resume(seq int64, digest string) error
	// Discard drops the pending batch after a 4xx other than 408, 409 and 429,
	// which the deployment writes nothing for, so the next Seal signs a new
	// batch at the same seq.
	Discard() error
}

// Client posts to the agent routes of one Control Room deployment.
type Client struct {
	base  string
	key   string
	hc    *http.Client
	batch Batcher
	// sealMu holds one sealed post from Seal until the batch is settled or left
	// pending. The chain's next batch is built from a head that moves only on
	// Accept, so two posts sealed at once would carry the same sequence number
	// and the deployment would refuse the second as a fork.
	sealMu sync.Mutex
	// answered is when the deployment took each command result, by resultKey,
	// for answeredFor. sealedResult is the key of the result last sealed, whose
	// batch may be pending, or "" when the last batch was no result. sealMu
	// guards both.
	answered     map[string]time.Time
	sealedResult string
	// now is the clock, time.Now but in tests.
	now func() time.Time
}

// answeredFor is how long a command result the deployment took is remembered,
// so that it is not signed again. A command is delivered on each poll until it
// has an answer, so a poll answered just before the result was recorded still
// lists it. The window is longer than such a poll can wait behind other
// commands, and it ends, so a command the deployment still delivers after it
// is answered once more.
const answeredFor = 10 * time.Minute

// resultKey names one result of one command: the path and the payload.
func resultKey(path string, payload []byte) string {
	sum := sha256.Sum256(payload)
	return path + " " + string(sum[:])
}

// tookResult remembers the result last sealed as taken, and forgets the ones
// taken answeredFor ago. The caller holds sealMu.
func (c *Client) tookResult() {
	if c.sealedResult == "" {
		return
	}
	now := c.now()
	maps.DeleteFunc(c.answered, func(_ string, at time.Time) bool { return now.Sub(at) >= answeredFor })
	if c.answered == nil {
		c.answered = map[string]time.Time{}
	}
	c.answered[c.sealedResult] = now
	c.sealedResult = ""
}

// hasTaken reports whether the deployment took the result key names within
// answeredFor. The caller holds sealMu.
func (c *Client) hasTaken(key string) bool {
	at, ok := c.answered[key]
	return ok && c.now().Sub(at) < answeredFor
}

// UseBatcher sets the hook that signs each agent request as a chained batch. A
// nil Batcher, the default, sends plain JSON. It is set once, before the client
// is used.
func (c *Client) UseBatcher(b Batcher) { c.batch = b }

// ValidCommandID reports whether id can name a command in a path: letters,
// digits, '-', '_' and '.', at most 128 of them, and not a dot segment. An id
// with a '/' or a '%' could address another route under the same key.
func ValidCommandID(id string) bool {
	if id == "" || len(id) > 128 || id == "." || id == ".." {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return false
		}
	}
	return true
}

// NewClient returns a client for the deployment at base (scheme and host,
// e.g. https://my.nofire.ai) that authenticates with an agent key.
func NewClient(base, key string, hc *http.Client) (*Client, error) {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if !strings.HasPrefix(base, "https://") && !strings.HasPrefix(base, "http://") {
		return nil, fmt.Errorf("controlroom: %q is not an http(s) URL", base)
	}
	key = strings.TrimSpace(key)
	if key == "" {
		return nil, errors.New("controlroom: no agent key")
	}
	var cp http.Client
	if hc != nil {
		cp = *hc
	} else {
		cp.Timeout = 30 * time.Second
	}
	if cp.CheckRedirect == nil {
		// An agent key goes to the deployment it was minted for and nowhere
		// a redirect points. A caller's client is copied, so its own
		// redirect policy, if it has one, is left as it is.
		cp.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return &Client{base: base, key: key, hc: &cp, now: time.Now}, nil
}

// URL is the deployment the client talks to.
func (c *Client) URL() string { return c.base }

// postJSON posts in to path and decodes the answer into out. route is the
// batch route the post is sealed on when a Batcher is set: "sandboxes",
// "events" or "result". It is "" for a post that is never sealed, as the
// command poll is; the caller names it, so no path is read for it.
func (c *Client) postJSON(ctx context.Context, path, route string, in, out any) error {
	payload, err := json.Marshal(in)
	if err != nil {
		return fmt.Errorf("controlroom: encode %s: %w", path, err)
	}
	sealed := c.batch != nil && route != ""
	result := ""
	if sealed && route == routeResult {
		result = resultKey(path, payload)
	}
	if sealed {
		c.sealMu.Lock()
		defer c.sealMu.Unlock()
		// A batch left pending by an earlier post, or by a run before a
		// restart, goes first, as it was signed: the deployment may already
		// hold it, and only these bytes are not a fork for its seq. Nothing new
		// is sealed until it is settled.
		if err := c.resendPending(ctx, result); err != nil {
			return err
		}
		// Checked after the pending batch, which may have been this result.
		if result != "" && c.hasTaken(result) {
			return nil
		}
	}
	// A sealed batch that the server says follows the wrong head is resent once,
	// after the chain resumes from the head the server named. One retry is
	// enough: the second batch follows the server's own record, so a second
	// mismatch would be the server disagreeing with itself.
	for attempt := 0; ; attempt++ {
		body, contentType := payload, "application/json"
		if sealed {
			b, ct, err := c.batch.Seal(route, path, payload)
			if err != nil {
				return fmt.Errorf("controlroom: seal %s: %w", path, err)
			}
			body, contentType = b, ct
			c.sealedResult = result
		}
		resp, data, err := c.send(ctx, path, body, contentType)
		if err != nil {
			return err
		}
		if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
			if sealed {
				if err := c.batch.Accept(data); err != nil {
					return fmt.Errorf("controlroom: record %s batch: %w", path, err)
				}
				c.tookResult()
			}
			if a, ok := out.(*reportAnswer); ok {
				a.read(data)
			} else if out != nil && len(data) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("controlroom: decode %s: %w", path, err)
				}
			}
			return nil
		}
		if sealed {
			if seq, digest, ok := namedHead(resp.StatusCode, data); ok {
				if err := c.batch.Resume(seq, digest); err != nil {
					return fmt.Errorf("controlroom: resume %s chain: %w", path, err)
				}
				if attempt == 0 && errorCode(data) == codeHeadMismatch {
					continue
				}
				// Refused for what it says and not for its place in the
				// chain, or misplaced twice: signing it again would be
				// refused again.
				return statusError(resp, data)
			}
		}
		if sealed && discards(resp.StatusCode) {
			if err := c.batch.Discard(); err != nil {
				return fmt.Errorf("controlroom: discard %s batch: %w", path, err)
			}
		}
		return statusError(resp, data)
	}
}

// resendPending sends the Batcher's pending batch, if one stands, to its own
// path with its exact bytes, and settles it by the answer: a 2xx accepts it, a
// 409 that names a head resumes from that head, and a 4xx the
// deployment writes nothing for discards it. Anything else leaves it pending
// and is returned. The deployment answers a resend of its head with its first
// answer and counts events it already has as duplicates, so a resend stores
// nothing twice; the answer is for the earlier post and is not decoded here.
//
// result is the resultKey of the post that waits, or "". When the pending batch
// is that same result and is refused for what it says, the refusal is returned:
// signing the result again would only be refused again.
func (c *Client) resendPending(ctx context.Context, result string) error {
	path, body, contentType, ok := c.batch.Pending()
	if !ok {
		return nil
	}
	same := result != "" && result == c.sealedResult
	resp, data, err := c.send(ctx, path, body, contentType)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 200 && resp.StatusCode <= 299 {
		if err := c.batch.Accept(data); err != nil {
			return fmt.Errorf("controlroom: record %s batch: %w", path, err)
		}
		c.tookResult()
		return nil
	}
	if seq, digest, ok := namedHead(resp.StatusCode, data); ok {
		if err := c.batch.Resume(seq, digest); err != nil {
			return fmt.Errorf("controlroom: resume %s chain: %w", path, err)
		}
		if same && errorCode(data) != codeHeadMismatch {
			return statusError(resp, data)
		}
		return nil
	}
	if discards(resp.StatusCode) {
		if err := c.batch.Discard(); err != nil {
			return fmt.Errorf("controlroom: discard %s batch: %w", path, err)
		}
		if same {
			return statusError(resp, data)
		}
		return nil
	}
	return statusError(resp, data)
}

// discards reports whether a status settles a sealed batch as refused: a 4xx
// other than 408, 409 and 429. The deployment writes nothing for these, so a
// new statement for the seq is not a fork. A 408 or a 429 may come after the
// batch was taken, and a 409 that names no head does not say whether it was,
// so each of those keeps the batch to resend.
func discards(status int) bool {
	switch status {
	case http.StatusRequestTimeout, http.StatusConflict, http.StatusTooManyRequests:
		return false
	}
	return status >= 400 && status <= 499
}

// statusError is the StatusError of a non-2xx answer.
func statusError(resp *http.Response, data []byte) *StatusError {
	se := &StatusError{Status: resp.StatusCode, Message: errorText(data), Code: errorCode(data)}
	if se.Status == http.StatusTooManyRequests || se.Status == http.StatusServiceUnavailable {
		se.RetryAfter = retryAfter(resp.Header.Get("Retry-After"), time.Now())
	}
	return se
}

// send posts one request and reads its answer: see do.
func (c *Client) send(ctx context.Context, path string, body []byte, contentType string) (*http.Response, []byte, error) {
	return c.do(ctx, http.MethodPost, path, body, contentType)
}

// do sends one request and reads its answer. The response is returned with
// its body already read and closed, so the caller reads headers and the bytes
// without holding the connection.
func (c *Client) do(ctx context.Context, method, path string, body []byte, contentType string) (*http.Response, []byte, error) {
	req, err := c.newRequest(ctx, method, path, bytes.NewReader(body))
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Content-Type", contentType)
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, nil, fmt.Errorf("controlroom: csrf token: %w", err)
	}
	tok := hex.EncodeToString(b[:])
	req.AddCookie(&http.Cookie{Name: csrfCookie, Value: tok})
	req.Header.Set(csrfHeader, tok)

	resp, err := c.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, ctx.Err()
		}
		return nil, nil, ErrUnreachable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
	if err != nil {
		return nil, nil, ErrUnreachable
	}
	return resp, data, nil
}

// newRequest is a request to path of the agent routes, with the agent key.
func (c *Client) newRequest(ctx context.Context, method, path string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+Base+path, body)
	if err != nil {
		return nil, fmt.Errorf("controlroom: build %s: %w", path, err)
	}
	req.Header.Set(apiKeyHeader, c.key)
	return req, nil
}

// codeHeadMismatch is the code of a 409 for a batch that does not follow the
// deployment's head. The code may sit at the top level or under an error
// object, as the deployment's other answers do (see errorCode).
const codeHeadMismatch = "batch_head_mismatch"

// namedHead reads the head a 409 names as the last batch the deployment holds.
// It settles a pending batch whatever the 409 is for: a head before the batch
// says that the deployment did not take it, the batch itself that it did, and
// a later one that the chain went on.
func namedHead(status int, data []byte) (seq int64, digest string, ok bool) {
	if status != http.StatusConflict {
		return 0, "", false
	}
	var m struct {
		Head *struct {
			Seq    int64  `json:"seq"`
			Digest string `json:"digest"`
		} `json:"head"`
	}
	if json.Unmarshal(data, &m) != nil || m.Head == nil {
		return 0, "", false
	}
	return m.Head.Seq, m.Head.Digest, true
}

// retryAfter reads a Retry-After header, in seconds or as an HTTP date.
func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil {
		if n < 0 {
			return 0
		}
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil && t.After(now) {
		return t.Sub(now)
	}
	return 0
}

// errorText reads the Control Room's {"error":{"code","message"}} or a short
// plain body.
func errorText(data []byte) string {
	var e struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && (e.Error.Code != "" || e.Error.Message != "") {
		return strings.TrimSpace(e.Error.Code + " " + e.Error.Message)
	}
	s := strings.TrimSpace(string(data))
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

// errorCode reads the code of an error answer, under an error object or at the
// top level.
func errorCode(data []byte) string {
	var e struct {
		Code  string `json:"code"`
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	if json.Unmarshal(data, &e) != nil {
		return ""
	}
	if e.Error.Code != "" {
		return e.Error.Code
	}
	return e.Code
}

// Sandbox is one sandbox as R20 takes it.
type Sandbox struct {
	Sandbox string `json:"sandbox"`
	Ref     string `json:"ref"`
	Agent   string `json:"agent"`
	Label   string `json:"label"`
	State   string `json:"state"`
	Runtime string `json:"runtime"`
	// BootReported is the reporter's signal that it holds a boot record for the
	// sandbox and so the three fields below carry meaning. It is omitted when
	// false so the node reporter, which fills none of these, sends the same
	// bytes it sent before this field existed.
	BootReported bool `json:"boot_reported,omitempty"`
	// ImageDigest is the digest of the image the sandbox booted. The server
	// keeps it only when it is "sha256:" plus 64 lowercase hex and drops any
	// other value, so a reporter that cannot vouch for the shape still sends it
	// and the server decides.
	ImageDigest string `json:"image_digest,omitempty"`
	// ImageVerificationOutcome is Brig's word for what the image signature check
	// found: verified, not-ours, no-tooling, unresolved, mismatch, failed or
	// unchecked.
	ImageVerificationOutcome string `json:"image_verification_outcome,omitempty"`
	// ImageVerificationMode is the mode the check ran under: off, warn or
	// require.
	ImageVerificationMode string `json:"image_verification_mode,omitempty"`
	// Terminal is the interactive program of the sandbox's current boot. A
	// control plane that has not announced CapabilitySandboxTerminal refuses the
	// key, so only a Reporter that has seen it announced sends it.
	Terminal *SandboxTerminal `json:"terminal,omitempty"`
}

// The words of SandboxTerminal's State and ExitKind.
const (
	TerminalStarting = "starting"
	TerminalRunning  = "running"
	TerminalExited   = "exited"
	TerminalLost     = "lost"

	TerminalByExit     = "exited"
	TerminalBySignal   = "signalled"
	TerminalNotStarted = "not_started"
)

// The words of SandboxTerminal's SignIn.
const (
	SignInSignedOut = "signed_out"
	SignInSignedIn  = "signed_in"
	SignInExpired   = "expired"
	SignInUnknown   = "unknown"
)

// SandboxTerminal is where the interactive program of one boot stands. It holds
// nothing that was typed or printed there.
type SandboxTerminal struct {
	Session    string `json:"session"`
	BootID     string `json:"boot_id"`
	Generation int64  `json:"generation"`
	State      string `json:"state"`
	// ExitKind is set in state exited alone, and ExitCode is nil unless the
	// program ran: a lost program has neither, as nobody knows how it ended.
	ExitKind string `json:"exit_kind,omitempty"`
	ExitCode *int   `json:"exit_code,omitempty"`
	// SignIn is whether a person is signed in to a program that was started
	// with auth native, and is left out for any other. A control plane that
	// does not know the key refuses the report, so only a host that announces
	// CapabilityNativeAuthV1 sets it.
	SignIn string `json:"sign_in,omitempty"`
}

// ReportSandboxes is R20 without a snapshot: it adds or updates the sandboxes
// given and leaves the host's others alone, so it can run beside brainctl's
// agent, which reports full snapshots.
func (c *Client) ReportSandboxes(ctx context.Context, sb []Sandbox) error {
	return c.postJSON(ctx, "/agent/sandboxes", "sandboxes", struct {
		Snapshot  bool      `json:"snapshot"`
		Sandboxes []Sandbox `json:"sandboxes"`
	}{false, sb}, nil)
}

// ReportSnapshot is R20 with a snapshot: sb is every sandbox the host runs,
// each with its state. The Control Room reads a sandbox left out of two
// snapshots at least 10 s apart as gone, so a caller sends one only when it
// read the whole list.
func (c *Client) ReportSnapshot(ctx context.Context, sb []Sandbox) error {
	_, err := c.reportHostSnapshot(ctx, sb, nil)
	return err
}

// CapabilityHostFacts is the capability the control plane announces in its
// answer to a sandbox report: it accepts a host_facts block in one.
const CapabilityHostFacts = "host_facts"

// CapabilitySandboxTerminal is the capability the control plane announces in
// its answer to a sandbox report: it accepts the terminal key of a sandbox.
const CapabilitySandboxTerminal = "sandbox_terminal"

// HostFacts describes the host machine itself, for the control plane to list
// its hosts by. It names no person, path, address or machine identifier. A
// field that could not be read is left out, never sent as zero.
type HostFacts struct {
	BrigVersion string       `json:"brig_version,omitempty"`
	OS          string       `json:"os,omitempty"`
	Arch        string       `json:"arch,omitempty"`
	OSVersion   string       `json:"os_version,omitempty"`
	CPUs        int          `json:"cpus,omitempty"`
	MemoryMB    uint64       `json:"memory_mb,omitempty"`
	Runtime     *HostRuntime `json:"runtime,omitempty"`
}

// HostRuntime is the sandbox runtime a host uses. It does not carry the path
// of its binary, which can name a user's home.
type HostRuntime struct {
	Kind    string `json:"kind,omitempty"`
	Version string `json:"version,omitempty"`
}

// reportAnswer is what a sandbox report's answer announces. Reading it never
// fails the report: the control plane took the batch whatever the body says,
// and an older one announces nothing.
type reportAnswer struct{ hostFacts, terminal bool }

func (a *reportAnswer) read(data []byte) {
	var body struct {
		Capabilities []string `json:"capabilities"`
	}
	ok := json.Unmarshal(data, &body) == nil
	a.hostFacts = ok && slices.Contains(body.Capabilities, CapabilityHostFacts)
	a.terminal = ok && slices.Contains(body.Capabilities, CapabilitySandboxTerminal)
}

// reportHostSnapshot is ReportSnapshot with the host's facts, when host is not
// nil, and returns what the answer announced. The control plane refuses a field
// it does not know, so a caller passes host, or a sandbox with a Terminal, only
// once an answer has announced it.
func (c *Client) reportHostSnapshot(ctx context.Context, sb []Sandbox, host *HostFacts) (reportAnswer, error) {
	if sb == nil {
		sb = []Sandbox{}
	}
	var out reportAnswer
	err := c.postJSON(ctx, "/agent/sandboxes", "sandboxes", struct {
		Snapshot  bool       `json:"snapshot"`
		Sandboxes []Sandbox  `json:"sandboxes"`
		HostFacts *HostFacts `json:"host_facts,omitempty"`
	}{true, sb, host}, &out)
	return out, err
}

// Event is one event as R21 takes it.
type Event struct {
	Kind    string         `json:"kind"`
	Sandbox string         `json:"sandbox"`
	File    string         `json:"file"`
	Offset  int64          `json:"offset"`
	Line    string         `json:"line"`
	Parsed  map[string]any `json:"parsed,omitempty"`
	// NewForm is a line of a form that a deployment older than the form
	// rejects though it takes the kind. Rejected as a probe, it says nothing
	// of the kind, so the kind goes on and the line is let go: the older
	// deployment could never store it, and held, it would hold every line
	// of the kind behind it. It is not sent.
	NewForm bool `json:"-"`
}

// EventsResult is R21's answer.
type EventsResult struct {
	Accepted   int `json:"accepted"`
	Duplicates int `json:"duplicates"`
	Rejected   int `json:"rejected"`
}

// IngestEvents is R21.
func (c *Client) IngestEvents(ctx context.Context, evs []Event) (EventsResult, error) {
	var out EventsResult
	err := c.postJSON(ctx, "/agent/events", "events", struct {
		Events []Event `json:"events"`
	}{evs}, &out)
	return out, err
}

// PollWait is how long a command poll asks the deployment to hold the request
// open when it has no command. It is under the agent's 30 s request timeout, so
// an answer at the end of the wait still arrives.
const PollWait = 25

// Command is one command as the poll delivers it: an id and a statement and
// signature, each standard base64, as sent. Nothing in it is trusted until the
// agent has verified the signature.
//
// Env is the run's variables, present only in the one answer that hands them
// over; a later poll of the same command carries none. Env is not under the
// signature: it travels beside the statement, so a valid signature says
// nothing about it. A statement that delivers Env must name each variable
// with a keyed digest of its value, and an agent must use no value until
// every name the statement lists has a value whose digest matches, and Env
// holds no other name. Only a managed host's exec names any. When reached
// through exported fields, its type keeps the values out of every fmt verb and
// slog's text output, and a JSON encoder, slog's JSON handler included, gets an
// error instead of the values. omitempty keeps a Command with no values
// encodable, as test servers do.
type Command struct {
	ID        string `json:"id"`
	Statement string `json:"statement"`
	Signature string `json:"signature"`
	// Env is redacted only when reached through exported fields: see EnvValues.
	Env EnvValues `json:"env,omitempty"`
}

// CapabilitySandboxPolicy is the capability a managed host agent announces:
// it can load a sandbox policy.
const CapabilitySandboxPolicy = "sandbox_policy"

// CapabilityTerminalV1 is the capability a managed host agent announces when it
// can serve the version 1 interactive sandbox: its create, terminal_start and
// terminal_end.
const CapabilityTerminalV1 = "terminal_v1"

// CapabilityTerminalTransportV1 is the capability a managed host agent announces
// when it also connects its terminals to the relay of the deployment, so that a
// browser can attach to them.
const CapabilityTerminalTransportV1 = "terminal_transport_v1"

// CapabilityNativeAuthV1 is the capability a managed host agent announces beside
// CapabilityTerminalV1 when it can serve a terminal_start with auth native. Such
// a host then reports SandboxTerminal.SignIn for the program.
const CapabilityNativeAuthV1 = "native_auth_v1"

// CapabilityWorkspaceV1 is the capability a managed host agent announces beside
// CapabilityTerminalV1 when it can take a workspace_prepare and answer a request
// for the diff of that workspace. The deployment reads it as both.
const CapabilityWorkspaceV1 = "workspace_v1"

// MaxCapabilities is the most capabilities the deployment takes on a poll.
const MaxCapabilities = 16

// ErrTooManyCapabilities is a poll that would announce more than
// MaxCapabilities. It is refused before any request, as the deployment would
// refuse it anyway and the agent would poll in a loop for nothing.
var ErrTooManyCapabilities = errors.New("controlroom: too many capabilities to announce")

// PollCommands asks the deployment for the commands it holds for this host,
// waiting up to PollWait seconds for one. It is plain JSON, authenticated as the
// other agent routes are; the commands themselves are signed. It announces no
// capabilities, so the body stays exactly what the laptop agent always sent.
func (c *Client) PollCommands(ctx context.Context) ([]Command, error) {
	return c.PollCommandsWith(ctx, nil)
}

// PollCommandsWith is PollCommands that also announces what this agent can
// load. The deployment replaces its record of a host's capabilities on every
// poll, so an agent must announce the same list each time; one that announces
// none clears the record. An empty list sends no capabilities key at all.
func (c *Client) PollCommandsWith(ctx context.Context, capabilities []string) ([]Command, error) {
	if len(capabilities) > MaxCapabilities {
		return nil, ErrTooManyCapabilities
	}
	var out pollAnswer
	err := c.postJSON(ctx, "/agent/commands/poll", "", struct {
		WaitS        int      `json:"wait_s"`
		Capabilities []string `json:"capabilities,omitempty"`
	}{PollWait, capabilities}, &out)
	return out.commands, err
}

// ErrPollMalformed is a poll answer that is not an object with at most one
// commands key.
var ErrPollMalformed = errors.New("controlroom: the poll answer is malformed")

// pollAnswer is the body of a poll answer.
type pollAnswer struct {
	commands []Command
}

// UnmarshalJSON refuses an answer that repeats the commands key, in any case.
// encoding/json matches keys without regard to case and decodes a repeated
// array over the elements of the first, so a command in the second would keep
// the env of the command it replaced. The keys are read one by one because a
// map would hide an exact repeat. No error of its own names a value.
func (a *pollAnswer) UnmarshalJSON(data []byte) error {
	if bytes.Equal(bytes.TrimSpace(data), []byte("null")) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return fmt.Errorf("%w: not an object", ErrPollMalformed)
	}
	var raw json.RawMessage
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return ErrPollMalformed
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return ErrPollMalformed
		}
		if name, _ := tok.(string); !strings.EqualFold(name, "commands") {
			continue
		}
		if raw != nil {
			return fmt.Errorf("%w: the commands key appears more than once", ErrPollMalformed)
		}
		raw = value
	}
	if raw == nil {
		return nil
	}
	var commands []Command
	if err := json.Unmarshal(raw, &commands); err != nil {
		return err
	}
	a.commands = commands
	return nil
}

// ErrCommandID is a command id that cannot name a command in a path.
var ErrCommandID = errors.New("controlroom: the command id is not valid")

// routeResult is the batch route of a command result.
const routeResult = "result"

// PostCommandResult sends the result of command id as a batch on the result
// route, on the same chain as the reports. A result the deployment took within
// answeredFor is not sent again.
func (c *Client) PostCommandResult(ctx context.Context, id string, result any) error {
	if !ValidCommandID(id) {
		return ErrCommandID
	}
	return c.postJSON(ctx, "/agent/commands/"+url.PathEscape(id)+"/result", routeResult, result, nil)
}

// CommandBundle writes the bundle of command id to w, and returns its size. It
// reads at most limit bytes, so a size of limit says that there may be more. When
// the answer declares more than limit, that is the size returned, and nothing is
// read. ctx alone bounds the time, since a bundle takes longer than any other
// answer.
//
// A read that breaks off is ErrUnreachable, and a write that fails is the error
// of w. A refusal is a *StatusError with no message: what else the answer says is
// not for a log.
func (c *Client) CommandBundle(ctx context.Context, id string, w io.Writer, limit int64) (int64, error) {
	if !ValidCommandID(id) {
		return 0, ErrCommandID
	}
	req, err := c.newRequest(ctx, http.MethodGet, "/agent/commands/"+url.PathEscape(id)+"/bundle", nil)
	if err != nil {
		return 0, err
	}
	// Named, so that the transport does not ask for gzip and unpack it: the size
	// and the digest are of the bytes as they are sent.
	req.Header.Set("Accept-Encoding", "identity")
	hc := *c.hc
	hc.Timeout = 0
	// Whatever a caller's client does with a redirect, the key goes nowhere else.
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, ErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, &StatusError{Status: resp.StatusCode}
	}
	if resp.ContentLength > limit {
		return resp.ContentLength, nil
	}
	n, err := io.Copy(w, io.LimitReader(bundleBody{resp.Body}, limit))
	if err != nil && ctx.Err() != nil {
		err = ctx.Err()
	}
	return n, err
}

// bundleBody reads a body, and tells an error of the connection from one of the
// writer that the body goes to.
type bundleBody struct{ r io.Reader }

func (b bundleBody) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if err != nil && err != io.EOF {
		err = ErrUnreachable
	}
	return n, err
}

// MaxOutputBatch is the most bytes of output the deployment takes in one
// append.
const MaxOutputBatch = 1 << 20

// The states of a command's output stream, as an append is answered. Once a
// stream ended or was cut, the deployment stores no more of it.
const (
	OutputOpen  = "open"
	OutputEnded = "ended"
	OutputCut   = "cut"
)

// The caps that cut a stream, in OutputAnswer.CutBy.
const (
	CutByCommandCap = "command_cap"
	CutByAccountCap = "account_cap"
)

// OutputAnswer is the deployment's answer to an append it took.
type OutputAnswer struct {
	// NextOffset is the count of the host's bytes the deployment has taken,
	// and the offset of the next append.
	NextOffset int64
	// State is OutputOpen, OutputEnded or OutputCut.
	State string
	// CutBy is the cap that cut the stream, or "".
	CutBy string
}

// OffsetMismatchError is an append at another offset than the count of bytes
// the deployment holds. The host goes on from NextOffset.
type OffsetMismatchError struct{ NextOffset int64 }

func (e *OffsetMismatchError) Error() string {
	return fmt.Sprintf("controlroom: the deployment holds the output up to byte %d", e.NextOffset)
}

var (
	// ErrOutputBatch is an append that is over MaxOutputBatch or at a negative
	// offset. It is refused before any request.
	ErrOutputBatch = errors.New("controlroom: the output batch is not valid")
	// ErrOutputAnswer is a 2xx answer to an append that does not say where the
	// stream stands.
	ErrOutputAnswer = errors.New("controlroom: the answer to an output append is malformed")
)

// outputCodes are the error codes of the output route. Any other is dropped:
// see AppendCommandOutput.
var outputCodes = map[string]bool{
	"offset_mismatch": true, "batch_too_large": true, "rate_limited": true,
	"unavailable": true, "invalid_request": true, "not_found": true,
}

// flatErrorCode reads the code of an {"error":"<code>"} body, the shape the
// output route gives its own refusals. errorCode does not read it, and a
// mismatch without its code would be retried at the same offset for good.
func flatErrorCode(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) != nil {
		return ""
	}
	return e.Error
}

// AppendCommandOutput sends batch, the bytes of the output of command id from
// offset on. offset is the count of bytes sent before it. An empty batch keeps
// the stream open and stores nothing. The batch goes as it is, with the host's
// key and unsealed: it is not a statement of the chain, and the signed result
// is what settles the command.
//
// A 409 offset_mismatch is an *OffsetMismatchError, and any other refusal a
// *StatusError. No error holds a byte of the batch. An answer can repeat what
// was sent, as a proxy's error page does, so its message is left out, and its
// code too unless it is one of the route's own.
func (c *Client) AppendCommandOutput(ctx context.Context, id string, offset int64, batch []byte) (OutputAnswer, error) {
	if !ValidCommandID(id) {
		return OutputAnswer{}, ErrCommandID
	}
	if offset < 0 || len(batch) > MaxOutputBatch {
		return OutputAnswer{}, ErrOutputBatch
	}
	path := "/agent/commands/" + url.PathEscape(id) + "/output?offset=" + strconv.FormatInt(offset, 10)
	resp, data, err := c.do(ctx, http.MethodPut, path, batch, "application/octet-stream")
	if err != nil {
		return OutputAnswer{}, err
	}
	var a struct {
		NextOffset *int64 `json:"next_offset"`
		State      string `json:"state"`
		CutBy      string `json:"cut_by"`
	}
	known := json.Unmarshal(data, &a) == nil && a.NextOffset != nil && *a.NextOffset >= 0
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		se := statusError(resp, data)
		if se.Code == "" {
			se.Code = flatErrorCode(data)
		}
		if !outputCodes[se.Code] {
			se.Code = ""
		}
		if known && se.Status == http.StatusConflict && se.Code == "offset_mismatch" {
			return OutputAnswer{}, &OffsetMismatchError{NextOffset: *a.NextOffset}
		}
		se.Message = se.Code
		return OutputAnswer{}, se
	}
	switch a.State {
	case OutputOpen, OutputEnded, OutputCut:
	default:
		known = false
	}
	if !known {
		return OutputAnswer{}, ErrOutputAnswer
	}
	if a.CutBy != CutByCommandCap && a.CutBy != CutByAccountCap {
		a.CutBy = ""
	}
	return OutputAnswer{NextOffset: *a.NextOffset, State: a.State, CutBy: a.CutBy}, nil
}
