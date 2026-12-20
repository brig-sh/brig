// Package gcpsm is the remote.Driver for Google Cloud Secret Manager, reached
// with the identity of the machine brig runs on.
//
// It speaks the Secret Manager REST API v1 with net/http and encoding/json.
// The surface is small (create a secret, add a version, access the latest
// version, get, patch the annotations, delete, list, and list, get and
// destroy versions), and a cloud SDK would
// be the largest dependency brig links, for a tool that handles credentials.
//
// # Identity
//
// The access token comes from the metadata server of the Compute Engine VM
// brig runs on, for the VM's default service account, and is kept in memory
// until a minute before it expires. There is no other way in: no key file, no
// variable that holds a credential, no gcloud. An answer from the metadata
// address that does not carry the header `Metadata-Flavor: Google` is
// refused, as the metadata protocol requires, so a proxy or a captive portal
// on that name cannot hand brig a token of its choosing. No request goes
// through an HTTP proxy, whatever the environment says, and no request
// follows a redirect: a redirect would take the bearer token, or the value,
// to another host. Google's certificates are verified against the roots Go
// loads, which on Linux include SSL_CERT_FILE and SSL_CERT_DIR: whoever sets
// either for a brig process can read the token and every value in transit
// (see open).
//
// # Mapping
//
// A remote id is a Secret Manager secret id. The value is the payload of the
// secret's latest version, and remote.Meta is kept in the secret's
// annotations, not its labels: a label value takes only lower-case letters,
// digits, `_` and `-`, at most 63 of them, and a source such as
// `keychain:Some Item` does not fit.
//
//   - Put create-only creates the secret, with automatic replication and the
//     annotations, then adds its first version. If that version fails, the
//     empty secret is deleted again, so a failed create leaves nothing behind.
//     If that delete fails too, or the process stops between the two
//     requests, the secret is left with no version: Get reports it damaged,
//     a create still finds it there, an update heals it and a delete
//     removes it.
//     A 409 on the create is remote.ErrExists. The create is the provider's
//     own conditional: one request, which Secret Manager refuses with 409
//     for an id that exists, and nothing is read before it. So it is atomic,
//     and the driver can serve renewal, which takes a create-only write as
//     its lock across processes (see remote.CreateOnly).
//   - Put update-only gets the secret (404 is remote.ErrNotFound), adds a
//     version, replaces brig's annotations, then lists the secret's versions
//     and destroys every older one that is not already destroyed.
//     Once the version is added the update has succeeded: the annotations
//     and the destroy are cleanup, and their failure is not returned. The
//     next update patches the annotations again and lists the versions
//     again, so it does what this one could not. The patch and each destroy
//     carry the etag that was read, and a version created after the new one
//     is never destroyed, so the cleanup cannot reach a secret deleted and
//     created again under the same id meanwhile. A patch refused as stale,
//     because an overlapping update patched first, is sent once more with a
//     fresh etag while the new version is still the newest, so the
//     annotations stay those of the value a read returns.
//   - Get reads the secret's annotations and accesses its latest version.
//     Read, which the store's Read uses, only accesses the version, and gets
//     the secret only after a 404, as below. A secret whose latest version
//     is disabled is remote.ErrNotFound: there is no value to give. A
//     secret with no version is remote.ErrDamaged, as the keyring backends
//     report a half-made item, once its createTime is two minutes old; a
//     younger one is another process's create still under way, and is
//     remote.ErrNotFound. The API answers 404 for it as
//     for a missing secret, so a get of the secret tells the two apart.
//   - Delete deletes the secret, every version with it. Secret Manager deletes
//     at once and keeps nothing to purge, so there is no soft-delete case: a
//     create of the same id right after works.
//   - List pages through the secrets whose name contains the prefix, and
//     keeps those whose id begins with it: the server's filter is a substring
//     match without regard to case, and may match the project's own name. It
//     reads no value.
//
// An update destroys the versions it supersedes, and does not disable them: a
// disabled version can be enabled and read again. The broker writes every
// renewed credential back through an update, and before this a credential
// renewed hourly kept hundreds of superseded tokens readable to anyone who
// may access the secret's versions. A create leaves one version, and a
// delete removes them all.
//
// A secret has a createTime and no update time, so List would need one
// request per secret to learn when a value changed. Instead every Put writes
// the time in RFC 3339 to the annotation `brig-modified`, and List reports
// that. A secret written by something other than brig has none, and its
// modification time reads as absent, as the keyring backends report a date
// they do not have.
//
// # Errors
//
// A 429 is sent again, at most twice, after the wait its Retry-After asks for
// when that is at most five seconds (see do). A 404 is remote.ErrNotFound and
// a 409 remote.ErrExists. A 401 or 403 is one error that names the project
// and the permissions the machine's service account needs, and never the
// token. Any other failure carries the HTTP status, the
// API's error.status, and at most a short, printable cut of error.message. The
// message is left out of the error of a request that carried a value, because
// a server that quotes its request would quote the value, and a cut could
// still hold part of it; and it is left out of any error it would put the
// access token in. A response is read through a limit, and every request is
// bound to the caller's context and to a timeout of its own.
package gcpsm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/internal/secret/internal/keyring"
	"github.com/brig-sh/brig/internal/secret/remote"
)

// The two endpoints. They are constants, and no setting changes them: a
// setting that moved the metadata address would let whoever sets it serve
// brig an identity, and one that moved the API would send that identity's
// token, and every value, to another host. A test points a Driver's fields at
// its own servers.
const (
	metadataBase = "http://metadata.google.internal/computeMetadata/v1"
	apiBase      = "https://secretmanager.googleapis.com/v1"
)

// Kind is the provider's name, the value of BRIG_SECRET_STORE that picks it.
const Kind = keyring.StoreGCP

// Bounds. Each request gets its own timeout under the caller's context, so a
// List of many pages is bounded per page and by the caller as a whole.
const (
	metadataTimeout = 10 * time.Second
	requestTimeout  = 20 * time.Second
	// refreshMargin is how long before its expiry a token is fetched again,
	// so a token is not sent in its last seconds and refused on arrival.
	refreshMargin = time.Minute
	// maxResponse bounds a successful answer: a page of secrets with their
	// annotations, or a version whose payload is at most 64 KiB in base64.
	maxResponse = 4 << 20
	// maxErrorBody bounds an error answer, of which a few fields are read.
	maxErrorBody = 64 << 10
	// maxMessage bounds how much of the API's error.message an error keeps.
	maxMessage = 200
	// pageSize is the secrets asked for per page of List.
	pageSize = 100
	// maxPages stops a List whose server keeps returning a next page.
	maxPages = 1000
	// throttleTries bounds how often one call is sent again after a 429,
	// and throttleWait is the wait before each when the answer names none.
	// maxThrottleWait is the longest wait a Retry-After gets: a call waits
	// at most throttleTries times that, under its caller's own deadline.
	throttleTries   = 2
	throttleWait    = time.Second
	maxThrottleWait = 5 * time.Second
)

// Driver is the Secret Manager driver for one project. Its zero value is not
// usable: New returns one.
type Driver struct {
	project string
	// metadataBase and apiBase are the endpoints, the constants above except
	// in a test.
	metadataBase string
	apiBase      string
	client       *http.Client
	now          func() time.Time
	// sleep, when not nil, is the wait before a call is sent again after a
	// 429, in place of a timer: a test's, which records the waits.
	sleep func(ctx context.Context, d time.Duration) error

	// mu guards the cached token. It is held across a fetch, so callers that
	// find the token expired at once fetch it once.
	mu      sync.Mutex
	token   string
	expires time.Time
}

var _ remote.Driver = (*Driver)(nil)

// New returns the driver for project, which must be a project id as Google
// Cloud issues them. It makes no request.
func New(project string) (*Driver, error) {
	if err := validProject(project); err != nil {
		return nil, err
	}
	d := &Driver{project: project, metadataBase: metadataBase, apiBase: apiBase, now: time.Now}
	t := http.DefaultTransport.(*http.Transport).Clone()
	// No proxy, for either endpoint. The metadata server is on the machine's
	// own link and refuses a proxied request, and a proxy that answered for
	// it would choose the identity brig runs as. The API gets the machine's
	// bearer token and every value, and a proxy taken from the environment,
	// with no one asked, would see which secrets are read and when, and
	// everything if it also holds a trusted root.
	t.Proxy = nil
	d.client = &http.Client{
		Transport: t,
		// The backstop behind the per-request timeouts.
		Timeout: 2 * requestTimeout,
		// No redirect is followed. Secret Manager and the metadata server
		// answer these calls without one, so a redirect is something in the
		// way, and following it would carry the token or the value along.
		CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect },
	}
	return d, nil
}

// errRedirect is the error a refused redirect returns.
var errRedirect = errors.New("refused to follow a redirect")

// Kind names the provider and the project, for reporting.
func (d *Driver) Kind() string { return Kind + " (project " + d.project + ")" }

// validProject checks the project id grammar Google Cloud documents: 6 to 30
// characters of lower-case letters, digits and `-`, starting with a letter
// and not ending with `-`. The id goes into every URL, so nothing else is
// let through, and it is path-escaped as well. A legacy domain-scoped id
// (`example.com:project`) is refused.
func validProject(p string) error {
	bad := func() error {
		return fmt.Errorf("%q is not a Google Cloud project id: an id is 6 to 30 lower-case letters, digits and -, "+
			"starts with a letter and does not end with -", p)
	}
	if len(p) < 6 || len(p) > 30 || strings.HasSuffix(p, "-") {
		return bad()
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c >= 'a' && c <= 'z':
		case (c >= '0' && c <= '9' || c == '-') && i > 0:
		default:
			return bad()
		}
	}
	return nil
}

// projectURL is the API's URL of the project, with path appended.
func (d *Driver) projectURL(path string) string {
	return d.apiBase + "/projects/" + url.PathEscape(d.project) + path
}

// secretPath is the path of one secret under the project.
func secretPath(id string) string { return "/secrets/" + url.PathEscape(id) }
