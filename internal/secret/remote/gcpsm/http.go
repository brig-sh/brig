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
func (d *Driver) do(ctx context.Context, r request, out any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	tok, err := d.Token(ctx)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	var body io.Reader
	if r.body != nil {
		b, err := json.Marshal(r.body)
		if err != nil {
			return fmt.Errorf("encoding the request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	u := d.projectURL(r.path)
	if len(r.query) > 0 {
		// A space, as in a filter, goes as %20, which every server reads as
		// one; a + is read as a space only by a server that decodes a form.
		// Encode writes a literal + as %2B, so every + it writes is a space.
		u += "?" + strings.ReplaceAll(r.query.Encode(), "+", "%20")
	}
	req, err := http.NewRequestWithContext(ctx, r.method, u, body)
	if err != nil {
		return fmt.Errorf("building the request: %w", err)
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
			return fmt.Errorf("%s %s: %s", r.method, u, transportMessage(err))
		}
		return err
	}
	defer drain(resp.Body)
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := readAPIError(resp, tok, r.value)
		if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
			if resp.StatusCode == http.StatusUnauthorized {
				d.forget(tok)
			}
			return &PermissionError{project: d.project, api: e}
		}
		return e
	}
	if r.date != nil {
		if t, err := http.ParseTime(resp.Header.Get("Date")); err == nil {
			*r.date = t
		}
	}
	if out == nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxResponse+1))
	if err != nil {
		return fmt.Errorf("reading the answer: %w", err)
	}
	if len(b) > maxResponse {
		return fmt.Errorf("the answer is over %d bytes, which no answer to this call is", maxResponse)
	}
	if err := json.Unmarshal(b, out); err != nil {
		// The decoder's message can quote the answer, which for an access is
		// the value, so only its kind is kept.
		return fmt.Errorf("the answer was not the JSON document the API sends (%T)", err)
	}
	return nil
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
