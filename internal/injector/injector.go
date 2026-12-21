// Package injector is brig's side of the credential broker: it starts and
// stops brig-broker, the process that serves the routes of every sandbox on
// the host, registers a sandbox's routes with it, has it mint the session
// tokens of one exec, and says how the guest reaches a route.
//
// brig-broker is a binary of its own because it refreshes credentials. A
// refresh rotates a pair the host may share, and no package on the run path
// links the refresher (internal/hostsrc/arch_test.go). This package is on the
// run path, so it talks to brig-broker over a unix socket and never links
// internal/renew or internal/broker. The host key that signs the tokens and
// the credentials the routes inject stay in brig-broker's memory.
//
// docs/broker.md has the control protocol, the files in the broker directory
// and the lifecycle.
package injector

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/runtime"
)

// The files in the broker directory. Every one is the broker's.
const (
	// SocketName is the control socket.
	SocketName = "control.sock"
	// PIDName holds the pid of the running broker and its start time.
	PIDName = "broker.pid"
	// LockName is held by the running broker for its whole life, so a
	// second one started beside it exits.
	LockName = "broker.lock"
	// StartLockName is held by brig while it checks for a broker and starts
	// one, so two runs started at once start one broker.
	StartLockName = "start.lock"
	// PortName holds the loopback port the broker listens on. The broker
	// writes it once, and binds the same port at every later start.
	PortName = "port"
	// LogName is the broker's own output.
	LogName = "broker.log"
	// AuditName is the audit log: one line per request, never a value.
	AuditName = "audit.log"
	// HostKeyName is the host key, 32 random bytes the tokens are signed
	// with. Only the broker reads it.
	HostKeyName = "hostkey"
	// MCPKeyName is the MCP key, 32 random bytes the MCP tokens are signed
	// with. It is separate from the host key, so the MCP servers can move to
	// their own process with no other key. Only the broker reads it.
	MCPKeyName = "mcpkey"
	// CACertName and CAKeyName are the brig CA, which signs only
	// brig.internal. Only the broker reads the key.
	CACertName = "ca.pem"
	CAKeyName  = "ca.key"
	// RevokedName holds the sandboxes whose broker access is revoked. It
	// outlives the broker, so a revocation holds until it is reinstated.
	RevokedName = "revoked.json"
	// RouteEndsName holds when the routes that end do so, or did. It outlives
	// the broker, so a registration with the next one gets no route back.
	RouteEndsName = "routeends.json"
)

// TokenTTL is the lifetime of a session token minted for one exec.
const TokenTTL = 12 * time.Hour

// Dir returns the broker directory: broker under ~/.brig/host, or under
// BRIG_STATE_DIR/host.
func Dir() (string, error) {
	host, err := runtime.HostDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(host, runtime.HostBrokerDir), nil
}

// CheckDir refuses a broker directory that is a link, not a directory, not
// yours, or open to your group or to others, and one whose host or state
// directory above it is a link. Every file in it is a secret or controls one,
// so a directory anyone else can enter or redirect is not one to trust.
func CheckDir(dir string) error {
	if err := runtime.CheckHostDirLinks(filepath.Dir(dir)); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing the broker directory %s: it is a link. Remove it, and brig creates a "+
			"directory there", dir)
	}
	if !info.IsDir() {
		return fmt.Errorf("refusing the broker directory %s: it is not a directory", dir)
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("refusing the broker directory %s: its mode is %#o, and it holds the broker's "+
			"keys. Run chmod 700 %s", dir, info.Mode().Perm(), dir)
	}
	if !ownedByMe(info) {
		return fmt.Errorf("refusing the broker directory %s: it belongs to another user", dir)
	}
	return nil
}

// PortHeldMessage starts the error of a broker that could not bind the port
// recorded in its directory, because another process holds it.
const PortHeldMessage = "another process holds the credential broker's port"

// ErrNotRunning is what a call to a broker that is not running returns.
var ErrNotRunning = errors.New("the credential broker is not running")

// Route is one route of a sandbox, as the control socket carries it.
type Route struct {
	// Policy is the name of the policy that declares the route.
	Policy string `json:"policy"`
	// Route is the route as policy.Routes expanded it. The broker expands
	// it again, so a lifecycle comes only from a preset.
	Route v1alpha1.Route `json:"route"`
	// NotAfter is when the route ends, or nil for a route with no deadline.
	// From then on the broker refuses its requests and mints no token for
	// it, whether or not a brig is running. The broker records it, and a
	// later registration of the route that carries none is held to it, also
	// after the sandbox was removed, until 8 hours past NotAfter. One more
	// than 8 hours ahead is refused with 400. A broker older than the field
	// refuses the registration with 400, and never serves the route without
	// its end.
	NotAfter *time.Time `json:"notAfter,omitempty"`
}

// Sandbox is a sandbox and its routes, the body of add-sandbox.
type Sandbox struct {
	ID      string  `json:"id"`
	Profile string  `json:"profile"`
	Routes  []Route `json:"routes"`
	// BrigInternal is the address the sandbox's guest resolves brig.internal
	// to, or "" for a sandbox that reaches the broker over loopback. The
	// runtime diverts that address on BrigInternalPort to the sandbox's
	// divert socket, and the broker serves brig.internal there, with TLS. A
	// sandbox registered with it is refused over loopback.
	BrigInternal string `json:"brigInternal,omitempty"`
	// Address is the sandbox's own IP, which a Kubernetes shim knows from
	// the pod, or "" for a sandbox that reaches the broker some other way.
	// It is only for a broker started with --listen. The broker binds each
	// request that arrives on that listener to the sandbox registered with
	// the IP the connection came from, and refuses a token of another
	// sandbox the way a divert socket does. Two sandboxes may not share one,
	// and it cannot be combined with BrigInternal or Modes. The answer to the
	// registration carries the CA to trust for brig.internal.
	Address string `json:"address,omitempty"`
	// UID is the Kubernetes UID of the sandbox's pod, or "". It is only for
	// a sandbox with an Address. The CNI gives a pod's IP to another pod
	// once the first is gone, and a shim can miss the removal of the first.
	// A registration whose Address another sandbox holds under a different
	// UID replaces that sandbox, whose tokens then stop working. Without a
	// UID on both registrations, the second one is refused instead.
	UID string `json:"uid,omitempty"`
	// Modes holds the settings of the sandbox's routes in each route mode
	// besides endpoint, by mode, or is nil. The broker refuses a route in
	// such a mode without them, and hands them to the mode's divert handler.
	Modes map[v1alpha1.RouteMode]json.RawMessage `json:"modes,omitempty"`
}

// DivertDirName is the directory of the divert sockets, under the broker
// directory.
const DivertDirName = "divert"

// DivertSocket returns the divert socket of sandbox id under the broker
// directory dir. It depends on the id alone, so a broker that restarts
// listens where a running diverter connects, and brig names the socket to
// the diverter before it registers the sandbox.
func DivertSocket(dir, id string) (string, error) {
	// 48 bits of the hash keep the path short. Two sandboxes whose ids
	// collide would share a socket, and the tokens of one fail the other's
	// checks.
	sum := sha256.Sum256([]byte(id))
	sock := filepath.Join(dir, DivertDirName, hex.EncodeToString(sum[:6])+".sock")
	if len(sock) > sockaddrUnMax {
		return "", fmt.Errorf("the divert socket %s is %d bytes, and a unix socket path is at most %d; "+
			"point BRIG_STATE_DIR at a shorter directory", sock, len(sock), sockaddrUnMax)
	}
	return sock, nil
}

// AddResponse is the answer to add-sandbox.
type AddResponse struct {
	// DivertSocket is the unix socket the broker listens on for the
	// sandbox's diverted connections, or "" for a sandbox with neither a
	// BrigInternal address nor a route mode besides endpoint. It is the path
	// DivertSocket returns. The diverter connects to it once per guest
	// connection.
	DivertSocket string `json:"divertSocket,omitempty"`
	// CA is the brig CA certificate, in PEM, for a sandbox with a
	// BrigInternal address or an Address. The guest trusts it for
	// brig.internal. Its key
	// never leaves the broker.
	CA string `json:"ca,omitempty"`
	// Regions maps each vending route to the AWS region the guest gets as
	// {route.region}. The broker reads it from the route's AWS profile when
	// it checks the route's credentials, at every registration.
	Regions map[string]string `json:"regions,omitempty"`
	// Vends describes each vending route for the run to print: mode, local
	// profile, role.
	Vends map[string]VendInfo `json:"vends,omitempty"`
}

// VendInfo is what a run prints of a vending route: whose credentials the
// sandbox gets. It names the identity and holds no key.
type VendInfo struct {
	// Mode is the pointer's: role, self or scoped. It is a string here so
	// that the run path links nothing of awscred.
	Mode       string `json:"mode"`
	AWSProfile string `json:"awsProfile"`
	RoleARN    string `json:"roleArn,omitempty"`
	// PolicyARNs are the session policies that narrow the role. The run
	// names them, or its line would claim more than the sandbox can do.
	PolicyARNs []string `json:"policyArns,omitempty"`
}

// MintRequest is the body of mint.
type MintRequest struct {
	Sandbox string `json:"sandbox"`
	Session string `json:"session,omitempty"`
	Route   string `json:"route"`
	// TTLSeconds is the token's lifetime. The broker caps it at TokenTTL.
	TTLSeconds int64 `json:"ttlSeconds"`
}

// MintResponse is the answer to mint.
type MintResponse struct {
	Token string `json:"token"`
}

// RemoveResponse is the answer to remove-sandbox.
type RemoveResponse struct {
	// Removed is whether the sandbox was registered.
	Removed bool `json:"removed"`
	// Remaining is the number of sandboxes still registered.
	Remaining int `json:"remaining"`
}

// RevokeRequest is the body of revoke-sandbox. By and Reason are free text
// the broker records with the revocation, and may be empty.
type RevokeRequest struct {
	// By names who revoked the sandbox.
	By string `json:"by,omitempty"`
	// Reason says why.
	Reason string `json:"reason,omitempty"`
	// Scope is "" for a revocation that holds until it is reinstated, or
	// ScopeBoot for one that a fresh boot of the sandbox also lifts: the
	// first run after brig stopped or removed it because a person asked. A
	// sandbox id is a name, and names repeat: a containment asked for one
	// boot must not refuse a later sandbox that takes the same name. A
	// broker older than the field refuses the request with 400 and records
	// nothing.
	Scope string `json:"scope,omitempty"`
}

// ScopeBoot is the Scope of a revocation that ends with the boot it was
// for: the next fresh boot of the sandbox lifts it, as Reinstate does.
const ScopeBoot = "boot"

// BootLiftBefore is the query parameter of the boot lift that carries when
// the old boot ended, in RFC 3339 form. The broker lifts only a
// revocation recorded at or before it, and refuses a lift without it.
const BootLiftBefore = "before"

// Revocation is a sandbox whose broker access is revoked.
type Revocation struct {
	ID     string    `json:"id"`
	At     time.Time `json:"at"`
	By     string    `json:"by,omitempty"`
	Reason string    `json:"reason,omitempty"`
	// Scope is the Scope of the revoke that recorded it.
	Scope string `json:"scope,omitempty"`
}

// RevokeResponse is the answer to revoke-sandbox.
type RevokeResponse struct {
	// Removed is whether the sandbox was registered.
	Removed bool `json:"removed"`
	// Remaining is the number of sandboxes still registered.
	Remaining int `json:"remaining"`
	// Already is whether the sandbox was revoked before. Revocation is then
	// the first record, and the By and Reason of this request were not
	// recorded.
	Already bool `json:"already,omitempty"`
	// Revocation is what the broker holds for the sandbox. A sandbox revoked
	// before keeps its first record.
	Revocation Revocation `json:"revocation"`
}

// EndRoutesRequest is the body of end-routes. By and Reason are free text
// for the record and the audit log, as in RevokeRequest.
type EndRoutesRequest struct {
	// Routes are the names of the routes to end, at least one.
	Routes []string `json:"routes"`
	By     string   `json:"by,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// RouteEnd is when one route of a sandbox ends, as the broker records it.
type RouteEnd struct {
	// ID is the sandbox.
	ID string `json:"id"`
	// Policy is the policy that declares the route. A route of the same name
	// from another policy is another route, and the record is not its.
	Policy string `json:"policy"`
	Route  string `json:"route"`
	// NotAfter is the deadline the route was registered with. Every record
	// has one: the broker drops the record 8 hours after it.
	NotAfter *time.Time `json:"notAfter,omitempty"`
	// EndedAt is when end-routes ended the route, or nil.
	EndedAt *time.Time `json:"endedAt,omitempty"`
	By      string     `json:"by,omitempty"`
	Reason  string     `json:"reason,omitempty"`
}

// EndRoutesResponse is the answer to end-routes.
type EndRoutesResponse struct {
	// Ended is the record of each named route, in the order of the request.
	Ended []RouteEnd `json:"ended"`
	// Already names the routes that had ended before. Each keeps its record,
	// and the By and Reason of this request are not recorded for it.
	Already []string `json:"already,omitempty"`
}

// ReinstateResponse is the answer to reinstate-sandbox.
type ReinstateResponse struct {
	// Reinstated is whether the sandbox was revoked.
	Reinstated bool `json:"reinstated"`
}

// MCPServer is one MCP server of a sandbox and the policy that declared it.
type MCPServer struct {
	Policy string             `json:"policy"`
	Server v1alpha1.MCPServer `json:"server"`
	// Source, if set, is where the broker gets the server's token in place
	// of the secret the server names. The broker accepts it on a preset
	// server alone.
	Source *MCPSource `json:"source,omitempty"`
	// Supplied, if set, says the server is of a policy set supplied from
	// outside the host, such as a host lease's, and not of a policy of the
	// person's. The broker keeps it with the Source of the same registration.
	// A later registration of the same servers that names Supplied and
	// carries no Source keeps the stored source only when it was registered
	// under an equal Supplied, and is refused otherwise with RefusalMCPSource.
	// Omitted for any other server, whose registration is as it always was.
	Supplied *MCPSupplied `json:"supplied,omitempty"`
}

// MCPSupplied says whose credential a server of a supplied set is served
// with. brig cannot always send the source of such a server: when the
// deployment that would name its address does not answer, the set as
// declared is registered with no source, so that the broker keeps the one it
// holds and the agent already running keeps its token. The broker holds
// whatever source the sandbox was last registered with, and that can be the
// person's own for the same server, at another deployment. MCPSupplied lets
// it tell the two apart.
type MCPSupplied struct {
	// Deployment is where the set says its servers sign in, or "" for a set
	// that names none.
	Deployment string `json:"deployment,omitempty"`
}

// MCPSource is a credential a build supplies for a preset server. The broker
// runs the brig installed beside it as `brig mcp-credential <Args...> <URL>`,
// and sends the token it prints to URL alone. The registration names no
// binary: whoever can send one must not choose what the broker runs.
type MCPSource struct {
	// URL is where the token goes, in place of the preset's url.
	URL string `json:"url"`
	// Args are the helper's arguments before URL. They mean something to the
	// build that supplied the source, and nothing to the broker.
	Args []string `json:"args,omitempty"`
}

// MCPSandbox is a sandbox's MCP servers, the body of add-mcp. It is a
// registration of its own, apart from the sandbox's routes.
type MCPSandbox struct {
	ID      string `json:"id"`
	Profile string `json:"profile"`
	// No session: a token's session is the one it was minted for, which
	// the broker reads from the verified token.
	// Servers are the sandbox's MCP servers. The broker expands each again
	// and refuses one it cannot.
	Servers []MCPServer `json:"servers"`
	// BrigInternal is the address the sandbox's guest resolves
	// brig.internal to, as in Sandbox. MCP is served there alone, so it is
	// required.
	BrigInternal string `json:"brigInternal"`
}

// MCPMintRequest is the body of mint-mcp.
type MCPMintRequest struct {
	Sandbox string `json:"sandbox"`
	Session string `json:"session,omitempty"`
	// TTLSeconds is the token's lifetime. The broker caps it at TokenTTL.
	TTLSeconds int64 `json:"ttlSeconds"`
}

// The bounds of a grant. A grant is a credential placed with the broker for
// one route or one MCP server of one registered sandbox, held in memory and
// never written anywhere.
const (
	// GrantMaxValue is the most bytes a granted value has.
	GrantMaxValue = 16 << 10
	// GrantMaxTTL is how far ahead a grant may expire.
	GrantMaxTTL = 24 * time.Hour
	// GrantMaxID is the most bytes a grant id has.
	GrantMaxID = 64
	// GrantActive and GrantRevoked are the states the broker answers with.
	GrantActive  = "active"
	GrantRevoked = "revoked"
)

// GrantRequest is the body of grant-route and grant-mcp. It is the one
// control request that carries a credential, so nothing here prints it:
// String and GoString leave the value out.
type GrantRequest struct {
	// GrantID names the grant, for the revoke call, the status and the
	// audit line: 1 to GrantMaxID letters, digits, dots, dashes and
	// underscores, unique among the grants of the sandbox.
	GrantID string `json:"grantId"`
	// Value is the credential, sent upstream as it is.
	Value string `json:"value"`
	// ExpiresAt is when the broker drops the grant by itself, at most
	// GrantMaxTTL ahead.
	ExpiresAt time.Time `json:"expiresAt"`
}

// String names the grant without its value, so a request that ends up in a
// log line or an error does not carry the credential there.
func (g GrantRequest) String() string {
	return fmt.Sprintf("grant %s, expires %s", g.GrantID, g.ExpiresAt.UTC().Format(time.RFC3339))
}

// GoString is String, for %#v.
func (g GrantRequest) GoString() string { return g.String() }

// GrantResponse is the answer to grant-route and grant-mcp. It never holds
// the value.
type GrantResponse struct {
	GrantID   string    `json:"grantId"`
	State     string    `json:"state"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// UngrantResponse is the answer to revoke-grant. The broker sends it only
// after the requests that used the grant have ended and the upstream
// connections opened for it are closed.
type UngrantResponse struct {
	State string `json:"state"`
}

// GrantInfo is one live grant as status lists it: its id, its target and
// its expiry, and never its value.
type GrantInfo struct {
	GrantID string `json:"grantId"`
	// Route or MCP names the target: a route, or an MCP server.
	Route     string    `json:"route,omitempty"`
	MCP       string    `json:"mcp,omitempty"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// ValidGrantID refuses a grant id that is not 1 to GrantMaxID letters,
// digits, dots, dashes and underscores, or that is "." or "..". The id is a
// path segment of the revoke call and a field of the audit line. The error
// does not repeat the id: a caller that put the value in the wrong field
// must not read it back in an error.
func ValidGrantID(id string) error {
	if id == "" || id == "." || id == ".." || len(id) > GrantMaxID || strings.ContainsFunc(id, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_' || r == '.')
	}) {
		return fmt.Errorf("the grant id is not 1 to %d letters, digits, dots, dashes and underscores", GrantMaxID)
	}
	return nil
}

// StopRequest is the body of stop.
type StopRequest struct {
	// IfIdle stops the broker only when no sandbox is registered, so a
	// sandbox registered since the caller looked keeps its routes.
	IfIdle bool `json:"ifIdle"`
}

// StopResponse is the answer to stop.
type StopResponse struct {
	Stopping bool `json:"stopping"`
}

// Status is the answer to status. It names secrets and sandboxes, and never
// holds a value or a token.
type Status struct {
	PID  int `json:"pid"`
	Port int `json:"port"`
	// Sandboxes are the registered sandbox ids, sorted.
	Sandboxes []string `json:"sandboxes"`
	// Pending are the secrets whose refreshed value is held in memory and
	// not yet written back to the store. A secret on a read-only store
	// (--secret-dir) is not named: its refreshed value stays in memory for
	// good, and no write is waiting.
	Pending []string `json:"pending,omitempty"`
	// Failing are the secrets whose last refresh failed.
	Failing []string `json:"failing,omitempty"`
	// Placeholder counts, per sandbox id, the requests refused for a
	// session token sent outside its carrier. A sandbox with none is left
	// out.
	Placeholder map[string]int64 `json:"placeholder,omitempty"`
	// Recovering are the secrets with a renewal journal left by a broker
	// that stopped, or held by another one, not yet settled.
	Recovering []string `json:"recovering,omitempty"`
	// Vending lists "<sandbox>/<route>" of a route that vends whose last
	// fetch failed, and of a gcp route whose last mint failed.
	Vending []string `json:"vending,omitempty"`
	// Revoked are the sandboxes whose broker access is revoked, by id.
	Revoked []Revocation `json:"revoked,omitempty"`
	// Vends describes, per sandbox id, each registered route that vends:
	// the identity its keys come from, never a key. brig info reads its own
	// sandbox's entry, so it names the role without decrypting the pointer.
	// A sandbox with none is left out.
	Vends map[string]map[string]VendInfo `json:"vends,omitempty"`
	// Services maps each guest service with a sandbox registered for it to
	// those sandbox ids, sorted.
	Services map[string][]string `json:"services,omitempty"`
	// SecretStore is the secret store settings the broker was started with,
	// by name, the unset ones left out (see SecretStoreSettings). They name
	// a store and hold no credential. A broker older than the field sends
	// none, and counts as started with all of them unset.
	SecretStore map[string]string `json:"secretStore,omitempty"`
	// Grants lists, per sandbox id, the grants that are live for it, sorted
	// by id: each with its target and its expiry, never its value. A sandbox
	// with none is left out.
	Grants map[string][]GrantInfo `json:"grants,omitempty"`
}
