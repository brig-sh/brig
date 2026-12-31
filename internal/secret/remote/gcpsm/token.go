package gcpsm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// tokenPath is the metadata server's token of the default service account.
const tokenPath = "/instance/service-accounts/default/token"

// IdentityError is a failure to get the machine's identity from the metadata
// server. It never holds a token.
type IdentityError struct {
	msg string
	err error
}

func (e *IdentityError) Error() string {
	return "cannot get the machine's identity from the metadata server: " + e.msg +
		". The gcp-secret-manager store runs as the service account of the Google Cloud VM brig runs on"
}

// Unwrap returns the transport's error, which holds no token, so a caller can
// match the context's.
func (e *IdentityError) Unwrap() error { return e.err }

// Token returns the machine's access token, from memory while it is fresh and
// from the metadata server otherwise. Open calls it once, so a host that has
// no identity learns so when the store opens.
func (d *Driver) Token(ctx context.Context) (string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.token != "" && d.now().Before(d.expires) {
		return d.token, nil
	}
	d.token = ""
	tok, ttl, err := d.fetchToken(ctx)
	if err != nil {
		return "", err
	}
	// A token whose life is shorter than the margin is used for this call
	// and not kept, so the next call asks again rather than sending a token
	// about to lapse.
	if ttl > refreshMargin {
		d.token, d.expires = tok, d.now().Add(ttl-refreshMargin)
	}
	return tok, nil
}

// forget drops the cached token, after the API refused it: a token revoked
// before its expiry would otherwise be sent until then.
func (d *Driver) forget(tok string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.token == tok {
		d.token = ""
	}
}

func (d *Driver) fetchToken(ctx context.Context) (string, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, metadataTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, d.metadataBase+tokenPath, nil)
	if err != nil {
		return "", 0, &IdentityError{msg: err.Error()}
	}
	req.Header.Set("Metadata-Flavor", "Google")
	resp, err := d.client.Do(req)
	if err != nil {
		return "", 0, &IdentityError{msg: transportMessage(err), err: err}
	}
	defer drain(resp.Body)
	// The header is checked before the status and the body: an answer
	// without it did not come from the metadata server, and nothing in it is
	// read, not even as a message.
	if resp.Header.Get("Metadata-Flavor") != "Google" {
		return "", 0, &IdentityError{msg: fmt.Sprintf("the answer from %s did not carry the header Metadata-Flavor: Google, "+
			"so it did not come from the metadata server, and brig refused it", d.metadataBase)}
	}
	if resp.StatusCode != http.StatusOK {
		// The body is not quoted: a token endpoint's error body is not
		// brig's to print.
		return "", 0, &IdentityError{msg: fmt.Sprintf("it answered %s for the token of the default service account; "+
			"a VM with no service account has none", resp.Status)}
	}
	var body struct {
		AccessToken string `json:"access_token"`
		ExpiresIn   int64  `json:"expires_in"`
		TokenType   string `json:"token_type"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxErrorBody)).Decode(&body); err != nil {
		// The decoder's message can quote the body, which holds the token.
		return "", 0, &IdentityError{msg: "its answer for the token was not the JSON document it sends"}
	}
	switch {
	case !strings.EqualFold(body.TokenType, "Bearer"):
		return "", 0, &IdentityError{msg: "its answer was not a bearer token"}
	case !headerSafe(body.AccessToken):
		return "", 0, &IdentityError{msg: "its answer held no usable access token"}
	case body.ExpiresIn <= 0:
		return "", 0, &IdentityError{msg: "its answer gave the token no lifetime"}
	}
	return body.AccessToken, time.Duration(body.ExpiresIn) * time.Second, nil
}

// headerSafe reports whether tok is a non-empty run of visible ASCII, which
// can go into an Authorization header as it is.
func headerSafe(tok string) bool {
	if tok == "" || len(tok) > 8<<10 {
		return false
	}
	for i := 0; i < len(tok); i++ {
		if tok[i] <= ' ' || tok[i] > '~' {
			return false
		}
	}
	return true
}

// transportMessage is the message of a failed round trip, which names the URL
// and the cause and holds no header. A refused redirect says so plainly.
func transportMessage(err error) string {
	if errors.Is(err, errRedirect) {
		return "the server answered with a redirect, and brig follows none"
	}
	return err.Error()
}

// drain reads what is left of a body, within a bound, and closes it, so the
// connection can be used again.
func drain(body io.ReadCloser) {
	_, _ = io.Copy(io.Discard, io.LimitReader(body, maxErrorBody))
	_ = body.Close()
}
