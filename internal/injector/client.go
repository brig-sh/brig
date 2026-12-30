package injector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// callTimeout bounds one control call. The broker answers from memory, and a
// call that takes longer than this is not coming back.
//
// A variable so a test can shorten it.
var callTimeout = 10 * time.Second

// addTimeout bounds add-sandbox before the routes that vend: what the broker
// does from memory, with room for a slow host.
//
// vendTimeout is what each route that vends adds. The broker checks those
// routes one after another before it answers, and a slow SSO refresh must
// come back as the broker's credential refusal, not as "the broker did not
// answer". One fixed bound would cut off a run with two aws routes. The
// longest check is a scoped route: up to three get-scoped-credentials calls
// (the retry without a duration, and the full request again when the
// parent session was renewed in between) and the region read, at 30s each.
// The injector cannot tell a scoped secret from another, so every route
// that vends gets that bound, and a check that ends early ends the wait.
//
// mintTimeout is what each gcp route (one with services) adds. For a gcloud
// pointer the broker runs gcloud (bounded at 30s) and tokeninfo (10s) before
// it answers. The injector cannot tell a pointer from a raw token, and giving
// a raw-token route the same time only lengthens a wait that ends early.
//
// Variables so a test can shorten them.
var (
	addTimeout  = 30 * time.Second
	vendTimeout = 130 * time.Second
	mintTimeout = 45 * time.Second
)

// addTimeoutFor is the bound of add-sandbox for s, never below callTimeout.
func addTimeoutFor(s Sandbox) time.Duration {
	d := addTimeout
	for _, r := range s.Routes {
		if r.Route.Vends() {
			d += vendTimeout
		}
		if len(r.Route.Services) > 0 {
			d += mintTimeout
		}
	}
	return max(d, callTimeout)
}

// maxReply bounds a control answer. The largest is a status listing every
// sandbox on the host.
const maxReply = 1 << 20

// Client calls the control socket of a running broker.
type Client struct {
	// Socket is the path of the control socket.
	Socket string
}

// ownedByMe reports whether the file info belongs to the user brig runs as.
func ownedByMe(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// call sends one request and decodes the answer into out, when out is not
// nil. A broker that is not listening is ErrNotRunning. A refusal carries the
// broker's own words.
func (c Client) call(method, path string, body, out any) error {
	return c.callWithin(callTimeout, method, path, body, out)
}

// callWithin is call with its own bound on the answer.
func (c Client) callWithin(timeout time.Duration, method, path string, body, out any) error {
	return c.callHeader(timeout, method, path, nil, body, out)
}

// callHeader is callWithin with headers of its own on the request.
func (c Client) callHeader(timeout time.Duration, method, path string, header http.Header, body, out any) error {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", c.Socket)
		},
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: timeout}
	var payload io.Reader
	if body != nil {
		blob, err := json.Marshal(body)
		if err != nil {
			return err
		}
		payload = bytes.NewReader(blob)
	}
	req, err := http.NewRequest(method, "http://broker"+path, payload)
	if err != nil {
		return err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED) {
			return ErrNotRunning
		}
		return fmt.Errorf("the credential broker at %s did not answer: %w", c.Socket, err)
	}
	defer func() { _ = resp.Body.Close() }()
	blob, err := io.ReadAll(io.LimitReader(resp.Body, maxReply))
	if err != nil {
		return err
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(string(blob))
		if msg == "" {
			msg = resp.Status
		}
		ref := &RefusedError{Status: resp.StatusCode, Message: msg}
		switch resp.Header.Get(RefusalHeader) {
		case RefusalCredential:
			ref.Kind = RefusalCredential
		case RefusalRevoked:
			ref.Kind = RefusalRevoked
		case RefusalStore:
			ref.Kind = RefusalStore
		case RefusalMCPSource:
			ref.Kind = RefusalMCPSource
		case RefusalRouteEnded:
			ref.Kind = RefusalRouteEnded
		case RefusalNoRoute:
			ref.Kind = RefusalNoRoute
		}
		return ref
	}
	// A broker older than the answer to add-sandbox sends none.
	if out == nil || len(blob) == 0 {
		return nil
	}
	return json.Unmarshal(blob, out)
}

// RefusedError is a control call the broker answered with an error.
type RefusedError struct {
	Status  int
	Message string
	// Kind is "credential" for a refusal the user fixes by fixing a
	// credential on the host, such as an expired AWS login, "revoked" for a
	// sandbox whose broker access is revoked, "mcp-source" for an MCP
	// registration that may not keep the credential source the broker holds,
	// "route-ended" for a mint for a route that has ended, and "no-route" for
	// the end of a route the sandbox is not registered with.
	Kind string
}

// RefusalHeader marks the kind of a refusal. The status alone cannot: a 424
// from a proxy in between, or from a broker of another version, would read
// as a credential to fix.
const RefusalHeader = "X-Brig-Refusal"

// RefusalCredential is the RefusalHeader value of a credential refusal.
const RefusalCredential = "credential"

// RefusalRevoked is the RefusalHeader value of a registration refused
// because the sandbox's broker access is revoked.
const RefusalRevoked = "revoked"

// RefusalStore is the RefusalHeader value of a registration refused because
// it carried secret store settings that select another store than the
// broker's (see SecretStoreMismatch). The message is that function's.
const RefusalStore = "store"

// RefusalMCPSource is the RefusalHeader value of an MCP registration refused
// because it would keep a credential source that is not its own: it names a
// supplied set for a server and carries no source, and the source the broker
// holds for that server was registered for a server of the person's or for
// another deployment. See MCPServer.Supplied.
const RefusalMCPSource = "mcp-source"

// RefusalRouteEnded is the RefusalHeader value of a mint refused because the
// route reached its NotAfter or was ended by EndRoutes.
const RefusalRouteEnded = "route-ended"

// RefusalNoRoute is the RefusalHeader value of the 404 to EndRoutes for a
// route that a registered sandbox does not have. The status alone does not say
// it: a sandbox that is not registered gets a 404 too, and may register again
// with the route.
const RefusalNoRoute = "no-route"

func (e *RefusedError) Error() string { return "the credential broker refused: " + e.Message }

// StoppingMessage is the refusal of a broker on its way out, with 503. The
// caller waits for it to exit and starts another.
const StoppingMessage = "the credential broker is stopping"

// NoServiceMessage and NotRegisteredMessage are the broker's 404 refusals of
// the removal of one service kind of a sandbox. They are what ForgetService
// takes as nothing to revoke: any other 404 is a path the broker does not
// serve, which revokes nothing.
func NoServiceMessage(kind string) string { return "this broker serves no " + kind }

// NotRegisteredMessage: see NoServiceMessage.
func NotRegisteredMessage(kind, id string) string {
	return "sandbox " + id + " is not registered for " + kind
}

func stopping(err error) bool {
	var r *RefusedError
	return errors.As(err, &r) && r.Status == http.StatusServiceUnavailable
}

// AddSandbox registers s, or replaces the sandbox registered under s.ID.
// Registering the same routes again keeps the sandbox's key, so the tokens of
// an agent already running stay valid.
func (c Client) AddSandbox(s Sandbox) error {
	_, err := c.Add(s)
	return err
}

// Add is AddSandbox, and returns the broker's answer.
func (c Client) Add(s Sandbox) (AddResponse, error) {
	var out AddResponse
	err := c.callWithin(addTimeoutFor(s), http.MethodPost, "/sandboxes", s, &out)
	return out, err
}

// add is Add with header on the request: storeHeader, which the broker
// refuses when its settings select another store than its own.
func (c Client) add(s Sandbox, header http.Header) (AddResponse, error) {
	var out AddResponse
	err := c.callHeader(addTimeoutFor(s), http.MethodPost, "/sandboxes", header, s, &out)
	return out, err
}

// storeHeader is the header that carries the secret store settings store,
// all three of them, an unset one empty.
func storeHeader(store map[string]string) http.Header {
	return http.Header{http.CanonicalHeaderKey(SecretStoreHeader): {EncodeSecretStore(store)}}
}

// RemoveSandbox stops serving the sandbox id. Its tokens are refused from
// the next request on.
func (c Client) RemoveSandbox(id string) (RemoveResponse, error) {
	var out RemoveResponse
	err := c.call(http.MethodDelete, "/sandboxes/"+id, nil, &out)
	return out, err
}

// Revoke removes the sandbox id, as RemoveSandbox does, and refuses every
// registration of it until Reinstate. The revocation outlives the broker.
func (c Client) Revoke(id string, r RevokeRequest) (RevokeResponse, error) {
	var out RevokeResponse
	err := c.call(http.MethodPost, "/sandboxes/"+id+"/revoke", r, &out)
	return out, err
}

// EndRoutes ends the named routes of the registered sandbox id now. Its other
// routes and their tokens keep working. A route that is not registered, or
// that has no NotAfter, is an error, and then none is ended. A broker without
// the call answers 404.
func (c Client) EndRoutes(id string, r EndRoutesRequest) (EndRoutesResponse, error) {
	var out EndRoutesResponse
	err := c.call(http.MethodPost, "/sandboxes/"+id+"/routes/end", r, &out)
	return out, err
}

// Reinstate lifts the revocation of the sandbox id. Its next run registers
// it again.
func (c Client) Reinstate(id string) (ReinstateResponse, error) {
	var out ReinstateResponse
	err := c.call(http.MethodDelete, "/revocations/"+id, nil, &out)
	return out, err
}

// ReinstateBoot lifts the revocation of the sandbox id only when it is
// scoped to a boot, and leaves a lasting one in place. It is its own path,
// not a query on Reinstate's: a broker older than the scope would ignore the
// query and lift the lasting revocation an operator recorded. That broker
// answers this path 404.
//
// before is when the old boot ended: when brig stopped or removed it, or
// when the run saw the old guest gone if that is earlier. The broker lifts
// only a revocation recorded at or before it: one recorded later is for a
// boot another run made since, and stays.
func (c Client) ReinstateBoot(id string, before time.Time) (ReinstateResponse, error) {
	var out ReinstateResponse
	q := url.Values{BootLiftBefore: {before.UTC().Format(time.RFC3339Nano)}}
	err := c.call(http.MethodDelete, "/revocations/"+id+"/boot?"+q.Encode(), nil, &out)
	return out, err
}

// RemoveServices stops serving the sandbox id on every guest service. Its
// service tokens are refused from the next request on. Remaining counts
// routes and services together. A broker without services answers 404.
func (c Client) RemoveServices(id string) (RemoveResponse, error) {
	var out RemoveResponse
	err := c.call(http.MethodDelete, "/services/sandboxes/"+id, nil, &out)
	return out, err
}

// RemoveService stops serving the sandbox id on the guest service of kind.
// Its tokens for kind are refused from the next request on, and its other
// kinds stay. Remaining counts routes and services together. A kind that is
// not one path segment, or an id the broker would refuse, is refused here,
// so the request names no other path.
func (c Client) RemoveService(kind, id string) (RemoveResponse, error) {
	if kind == "" || strings.ContainsAny(kind, "/?#%") {
		return RemoveResponse{}, fmt.Errorf("guest service kind %q is not one path segment", kind)
	}
	if err := validID(id); err != nil {
		return RemoveResponse{}, err
	}
	var out RemoveResponse
	err := c.call(http.MethodDelete, "/services/"+kind+"/sandboxes/"+id, nil, &out)
	return out, err
}

// validID is broker.ValidID, which this package does not import: the broker
// package would bring its credential stores into brig.
func validID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > 255 || strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.')
	}) {
		return fmt.Errorf("sandbox id %q is not 1 to 255 letters, digits, dots, dashes and underscores", id)
	}
	return nil
}

// Mint returns a session token for one route of a registered sandbox.
func (c Client) Mint(r MintRequest) (string, error) {
	var out MintResponse
	if err := c.call(http.MethodPost, "/tokens", r, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("the credential broker minted an empty token")
	}
	return out.Token, nil
}

// AddMCP registers the MCP servers of s.ID, apart from its routes. The same
// servers again keep the sandbox's MCP key, so the token of an agent already
// running stays valid. ForgetService(dir, "mcp", id) removes them.
//
// A broker an older brig started has no MCP endpoint, and its mux answers a
// bare 404 that names no cause. That refusal is returned with the cause and
// the fix, still wrapping the broker's answer.
func (c Client) AddMCP(s MCPSandbox) (AddResponse, error) {
	return c.addMCP(s, nil)
}

// addMCP is AddMCP with header on the request, as add.
func (c Client) addMCP(s MCPSandbox, header http.Header) (AddResponse, error) {
	var out AddResponse
	err := c.callHeader(callTimeout, http.MethodPost, "/mcp/sandboxes", header, s, &out)
	var ref *RefusedError
	if errors.As(err, &ref) && ref.Status == http.StatusNotFound && ref.Message == unroutedMessage {
		return out, fmt.Errorf("the credential broker running now does not serve MCP servers, since an older brig "+
			"started it; stop the broker with `brig stop` on every sandbox and run again: %w", err)
	}
	return out, err
}

// MintMCP returns an MCP token for a sandbox registered for MCP servers.
func (c Client) MintMCP(r MCPMintRequest) (string, error) {
	var out MintResponse
	if err := c.call(http.MethodPost, "/mcp/tokens", r, &out); err != nil {
		return "", err
	}
	if out.Token == "" {
		return "", errors.New("the credential broker minted an empty mcp token")
	}
	return out.Token, nil
}

// GrantRoute places g as the credential of route of the registered sandbox
// id, in the broker's memory alone. The route's policy must set
// credential.grant: required. A grant already placed for the route is
// replaced in one step.
func (c Client) GrantRoute(id, route string, g GrantRequest) (GrantResponse, error) {
	return c.grant("/sandboxes/", id, route, g)
}

// GrantMCP places g as the credential of the MCP server of the sandbox id,
// as GrantRoute does for a route.
func (c Client) GrantMCP(id, server string, g GrantRequest) (GrantResponse, error) {
	return c.grant("/mcp/sandboxes/", id, server, g)
}

// grant sends one grant. The sandbox, the target and the grant id are
// checked here as the broker checks them, so the request names no other
// path and a mistake is refused before the value leaves this process.
func (c Client) grant(prefix, id, target string, g GrantRequest) (GrantResponse, error) {
	var out GrantResponse
	if err := validID(id); err != nil {
		return out, err
	}
	if target == "" || strings.ContainsAny(target, "/?#%") {
		return out, fmt.Errorf("the target %q of a grant is not one route or mcp server name", target)
	}
	if err := ValidGrantID(g.GrantID); err != nil {
		return out, err
	}
	err := c.call(http.MethodPut, prefix+id+"/grants/"+target, g, &out)
	return out, err
}

// Ungrant revokes the grant grantID of the sandbox id, whichever target it
// was placed for. The broker answers once the requests that used it have
// ended and its upstream connections are closed.
func (c Client) Ungrant(id, grantID string) (UngrantResponse, error) {
	var out UngrantResponse
	if err := validID(id); err != nil {
		return out, err
	}
	if err := ValidGrantID(grantID); err != nil {
		return out, err
	}
	err := c.call(http.MethodDelete, "/sandboxes/"+id+"/grants/"+grantID, nil, &out)
	return out, err
}

// Status asks the broker what it serves.
func (c Client) Status() (Status, error) {
	var out Status
	err := c.call(http.MethodGet, "/status", nil, &out)
	return out, err
}

// Stop asks the broker to exit. With ifIdle it exits only when no sandbox is
// registered.
func (c Client) Stop(ifIdle bool) (bool, error) {
	var out StopResponse
	err := c.call(http.MethodPost, "/stop", StopRequest{IfIdle: ifIdle}, &out)
	return out.Stopping, err
}
