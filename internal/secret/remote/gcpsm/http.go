package gcpsm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/secret/remote"
)

// request is one call to the API.
type request struct {
	method string
	// path follows the project's URL, already escaped.
	path  string
	query url.Values
	// body is encoded as JSON, or sent as nothing when nil.
	body any
	// value is the secret value body carries, or nil. An error of this
	// request never holds the API's message, which could quote it.
	value []byte
	// date, when not nil, is set to the service's time of a 2xx answer, and
	// left alone when the answer has no Date that parses.
	date *time.Time
}

// apiError is a non-2xx answer from the API.
type apiError struct {
	code int
	// status is the API's error.status, such as NOT_FOUND, or empty.
	status string
	// message is a short, printable cut of the API's error.message, or empty
	// when it was withheld.
	message string
}

func (e *apiError) Error() string {
	s := fmt.Sprintf("Secret Manager answered %d", e.code)
	if e.status != "" {
		s += " " + e.status
	}
	if e.message != "" {
		s += ": " + e.message
	}
	return s
}

// Is makes a 404 remote.ErrNotFound and a 409 remote.ErrExists, so the
// adapter returns its own sentinels for them.
func (e *apiError) Is(target error) bool {
	return (e.code == http.StatusNotFound && target == remote.ErrNotFound) ||
		(e.code == http.StatusConflict && target == remote.ErrExists)
}

// PermissionError is a 401 or 403: the machine's identity may not use
// Secret Manager in the project, as far as the API says.
type PermissionError struct {
	project string
	api     *apiError
}

// Error names the permissions the driver uses rather than a predefined role.
// The role that holds them all, roles/secretmanager.admin, also holds
// secretmanager.secrets.setIamPolicy, and a VM granted it would let whoever
// acts as its service account give anyone access to every secret in the
// project.
func (e *PermissionError) Error() string {
	return fmt.Sprintf("the machine's identity may not use Secret Manager in project %s: its service account needs "+
		"a role on the project, such as a custom one, with %s, "+
		"the VM needs the cloud-platform access scope, and the project needs the Secret Manager API enabled (%v)",
		e.project, strings.Join(permissions, ", "), e.api)
}

// permissions are the IAM permissions the driver uses, and all it uses.
// versions.list and versions.destroy serve only the cleanup of an update,
// which succeeds without them and leaves superseded versions readable.
var permissions = []string{
	"secretmanager.secrets.create",
	"secretmanager.secrets.get",
	"secretmanager.secrets.update",
	"secretmanager.secrets.list",
	"secretmanager.secrets.delete",
	"secretmanager.versions.add",
	"secretmanager.versions.access",
	"secretmanager.versions.list",
	"secretmanager.versions.destroy",
}

// do sends r with the machine's token, and decodes a 2xx answer into out when
// out is not nil.
//
// A 429 is sent again, at most throttleTries times, after the wait its
// Retry-After asks for, or throttleWait when it asks for none. Secret Manager
// answers 429 when the project's request quota runs out for the minute, and
// the broker reads a credential on every request it proxies: without a
// retry, a burst answered the sandbox 502. A 429 has done nothing, so sending
// a create or an add again is safe. A wait over maxThrottleWait is not
// waited for: the 429 is returned at once, as the caller's own deadline would
// end most such waits anyway.
func (d *Driver) do(ctx context.Context, r request, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var body []byte
	if r.body != nil {
		b, err := json.Marshal(r.body)
		if err != nil {
			return fmt.Errorf("encoding the request: %w", err)
		}
		body = b
	}
	for try := 0; ; try++ {
		wait, err := d.send(ctx, r, body, out)
		if wait < 0 || try == throttleTries {
			return err
		}
		if perr := d.pause(ctx, wait); perr != nil {
			return perr
		}
	}
}

// pause waits for wait, or until ctx ends, when it returns ctx's error.
func (d *Driver) pause(ctx context.Context, wait time.Duration) error {
	if d.sleep != nil {
		return d.sleep(ctx, wait)
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// send makes one request of do. wait is how long to wait before sending it
// again after a 429 that may be sent again, and negative otherwise.
func (d *Driver) send(ctx context.Context, r request, body []byte, out any) (wait time.Duration, err error) {
	tok, err := d.Token(ctx)
	if err != nil {
		return -1, err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	u := d.projectURL(r.path)
	if len(r.query) > 0 {
		// A space, as in a filter, goes as %20, which every server reads as
		// one; a + is read as a space only by a server that decodes a form.
		// Encode writes a literal + as %2B, so every + it writes is a space.
		u += "?" + strings.ReplaceAll(r.query.Encode(), "+", "%20")
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, rd)
	if err != nil {
		return -1, fmt.Errorf("building the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := d.client.Do(req)
	if err != nil {
		// The transport's error names the method, the URL and the cause. The
		// URL holds the project, the id and, for List, the page token, and
		// never the token or the value.
		if errors.Is(err, errRedirect) {
			return -1, fmt.Errorf("%s %s: %s", r.method, u, transportMessage(err))
		}
		return -1, err
	}
	defer drain(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := readAPIError(resp, tok, r.value)
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			d.forget(tok)
			return -1, &PermissionError{project: d.project, api: e}
		case http.StatusForbidden:
			return -1, &PermissionError{project: d.project, api: e}
		case http.StatusTooManyRequests:
			return d.retryAfter(resp.Header.Get("Retry-After")), e
		}
		return -1, e
	}
	if r.date != nil {
		if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			*r.date = t
		}
	}
	if out == nil {
		return -1, nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return -1, fmt.Errorf("reading the answer: %w", err)
	}
	if len(b) > maxResponse {
		return -1, fmt.Errorf("the answer is over %d bytes, which no answer to this call is", maxResponse)
	}
	if err := json.Unmarshal(b, out); err != nil {
		// The decoder's message can quote the answer, which for an access is
		// the value, so only its kind is kept.
		return -1, fmt.Errorf("the answer was not the JSON document the API sends (%T)", err)
	}
	return -1, nil
}

// retryAfter is the wait a 429's Retry-After asks for: seconds, or a date.
// It is throttleWait when the header is absent or does not parse, and
// negative, so not waited for, when it is over maxThrottleWait.
func (d *Driver) retryAfter(h string) time.Duration {
	wait := throttleWait
	if n, err := strconv.Atoi(strings.TrimSpace(h)); err == nil && n >= 0 {
		wait = time.Duration(n) * time.Second
	} else if t, err := http.ParseTime(h); err == nil {
		wait = max(t.Sub(d.now()), 0)
	}
	if wait > maxThrottleWait {
		return -1
	}
	return wait
}

// readAPIError reads the status, error.status and error.message of a failed
// answer, and nothing else from it.
func readAPIError(resp *http.Response, tok string, value []byte) *apiError {
	e := &apiError{code: resp.StatusCode}
	var doc struct {
		Error struct {
			Status  string `json:"status"`
			Message string `json:"message"`
		} `json:"error"`
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, maxErrorBody))
	if json.Unmarshal(b, &doc) != nil {
		return e
	}
	e.status = statusWord(doc.Error.Status)
	if value == nil {
		e.message = safeMessage(doc.Error.Message, tok)
	}
	return e
}

// statusWord keeps an error.status that reads as one, such as
// PERMISSION_DENIED, and drops anything else.
func statusWord(s string) string {
	if s == "" || len(s) > 40 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		if (s[i] < 'A' || s[i] > 'Z') && s[i] != '_' {
			return ""
		}
	}
	return s
}

// safeMessage returns a printable cut of msg, or nothing when msg holds the
// token in a form a server would echo it in.
func safeMessage(msg, tok string) string {
	for _, form := range []string{tok, base64.StdEncoding.EncodeToString([]byte(tok)), url.QueryEscape(tok)} {
		if strings.Contains(msg, form) {
			return ""
		}
	}
	var b strings.Builder
	for _, r := range msg {
		if b.Len() >= maxMessage {
			b.WriteString("...")
			break
		}
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r >= ' ' && r <= '~':
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}
