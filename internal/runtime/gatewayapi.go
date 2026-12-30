package runtime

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
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The gateway's HTTP API, which is how a port is published on a gateway that
// is already serving guests.
//
// The alternative was --forward at startup, which the gateway has always
// taken. It cannot be used here. The shared gateway serves every sandbox on
// the shared network, so restarting it to add one sandbox's port would drop
// the network of every other -- and even for an isolated gateway the guest is
// already attached by the time anyone asks to publish.

// gatewayAPITimeout bounds a call. The gateway is a local process answering
// over a unix socket; a call that takes longer than this is one that is not
// coming back.
const gatewayAPITimeout = 5 * time.Second

// ErrNoForwardAPI is what a gateway too old to publish a port answers with. It
// is kept apart so the caller can say which half of the install is behind
// rather than quoting a 404 at someone.
var ErrNoForwardAPI = errors.New("this runtime's gateway cannot publish a port")

// gatewayAPISocket is the API socket beside a gateway's control socket. The
// gateway derives nothing here; brig passes both paths explicitly, and this is
// the one place the second is named.
//
// It is shorter than the control socket it is derived from, so the length
// check isolatedSocket makes against the QEMU socket covers this one too.
func gatewayAPISocket(controlSock string) string {
	return strings.TrimSuffix(controlSock, ".sock") + ".api"
}

// gatewayForward is one forward as the gateway's API renders it.
type gatewayForward struct {
	Protocol string `json:"protocol"`
	Local    string `json:"local"`
	Remote   string `json:"remote"`
}

// gatewayAPI calls one endpoint on a gateway's API socket.
//
// The host in the URL is a placeholder: the dialer ignores it and connects to
// the socket. Every call goes through here so the timeout and the socket
// plumbing are written once.
func gatewayAPI(sock, method, path string, body any) ([]byte, int, error) {
	return gatewayAPIWithin(context.Background(), sock, method, path, body)
}

// gatewayAPIWithin is gatewayAPI for a caller with a bound of its own, which
// ends the call before gatewayAPITimeout does if it is the nearer.
func gatewayAPIWithin(ctx context.Context, sock, method, path string, body any) ([]byte, int, error) {
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}
	// The connection goes back to this transport's idle pool when the body is
	// closed, and an idle connection keeps its reader and writer goroutines
	// and its descriptor. A transport per call would leak all three in a
	// process that outlives one command: brigd drives a reconcile on every
	// sandbox it starts.
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: gatewayAPITimeout}
	var payload io.Reader
	if body != nil {
		blob, err := json.Marshal(body)
		if err != nil {
			return nil, 0, err
		}
		payload = bytes.NewReader(blob)
	}
	req, err := http.NewRequestWithContext(ctx, method, "http://gateway"+path, payload)
	if err != nil {
		return nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("the gateway at %s did not answer: %w", sock, err)
	}
	defer func() { _ = resp.Body.Close() }()
	out, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, resp.StatusCode, err
	}
	// A gateway that predates the endpoint answers 404 for the path itself,
	// which is indistinguishable from a 404 the endpoint returns. They are
	// told apart by the method: this endpoint only answers 404 to a DELETE.
	if resp.StatusCode == http.StatusNotFound && method != http.MethodDelete {
		return out, resp.StatusCode, ErrNoForwardAPI
	}
	return out, resp.StatusCode, nil
}

// gatewayCutPath is the cut on the gateway's API: PUT cuts the network, GET
// reads it and DELETE restores it. A gateway started with --cut is cut from
// the start. See cut.go.
const gatewayCutPath = "/cut"

// errNoCutAPI is what a gateway too old to cut a network answers with.
var errNoCutAPI = errors.New("this sandbox's network gateway cannot cut its network")

// callGatewayCut makes one call to the cut of the gateway on sock. A 404 is a
// gateway with no such route, whatever the method.
func callGatewayCut(ctx context.Context, sock, method string) ([]byte, error) {
	body, status, err := gatewayAPIWithin(ctx, gatewayAPISocket(sock), method, gatewayCutPath, nil)
	switch {
	case errors.Is(err, ErrNoForwardAPI) || err == nil && status == http.StatusNotFound:
		return nil, errNoCutAPI
	case err != nil:
		return nil, err
	case status != http.StatusOK && status != http.StatusNoContent:
		return nil, fmt.Errorf("the gateway answered %s %s with: %s", method, gatewayCutPath, message(body, status))
	}
	return body, nil
}

func putGatewayCut(ctx context.Context, sock string) error {
	_, err := callGatewayCut(ctx, sock, http.MethodPut)
	return err
}

func deleteGatewayCut(ctx context.Context, sock string) error {
	_, err := callGatewayCut(ctx, sock, http.MethodDelete)
	return err
}

// gatewayCutState is whether the gateway on sock says its network is cut. An
// answer with no boolean "cut" says nothing, and is not read as false.
func gatewayCutState(ctx context.Context, sock string) (bool, error) {
	body, err := callGatewayCut(ctx, sock, http.MethodGet)
	if err != nil {
		return false, err
	}
	var state struct {
		Cut *bool `json:"cut"`
	}
	if err := json.Unmarshal(body, &state); err != nil {
		return false, fmt.Errorf("the gateway's cut could not be read: %w", err)
	}
	if state.Cut == nil {
		return false, errors.New("the gateway did not say whether the network is cut")
	}
	return *state.Cut, nil
}

// gatewayForwards is every forward a gateway is running.
func gatewayForwards(sock string) ([]gatewayForward, error) {
	body, status, err := gatewayAPI(gatewayAPISocket(sock), http.MethodGet, "/forwards", nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("the gateway would not list its published ports: %s", message(body, status))
	}
	var out []gatewayForward
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("the gateway's published ports could not be read: %w", err)
	}
	return out, nil
}

// gatewayMembers is how many guests the gateway on sock serves. known is
// false when the gateway cannot say: its API does not answer, it predates
// /members and answers 404, or the answer is not a list. A caller deciding
// whether to stop the gateway reads that as a guest that may be on it.
//
// Each entry also names how the guest joined and when, and only the count
// is read. A guest is listed from when the gateway takes its connection, so
// a boot whose VMM has not connected yet is not. See hull.PruneSharedNetwork.
func gatewayMembers(sock string) (n int, known bool) {
	n, err := gatewayMemberCount(sock)
	return n, err == nil
}

// gatewayMemberCount is gatewayMembers with the reason the gateway could not
// say. An error that noForwardAPI accepts is one the gateway gives on every
// call: its API socket is gone, or it predates /members and answers 404. Any
// other error, such as a failure status or an answer that is not a list, is
// one the next call need not repeat.
func gatewayMemberCount(sock string) (int, error) {
	body, status, err := gatewayAPI(gatewayAPISocket(sock), http.MethodGet, "/members", nil)
	if err != nil {
		return 0, err
	}
	if status != http.StatusOK {
		return 0, fmt.Errorf("the gateway would not list its guests: %s", message(body, status))
	}
	// null decodes to a nil list with no error. The gateway answers [] when
	// no guest is on it, never null, so a null is not taken for empty.
	var members []json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil {
		return 0, fmt.Errorf("the gateway's guests could not be read: %w", err)
	}
	if members == nil {
		return 0, errors.New("the gateway answered null for its guests")
	}
	return len(members), nil
}

// exposeForward publishes one port on a gateway, and unexposeForward takes it
// away.
//
// A conflict names what is already there. The caller turns the address into a
// sandbox; see sandboxAt.
func exposeForward(sock string, f gatewayForward) error {
	body, status, err := gatewayAPI(gatewayAPISocket(sock), http.MethodPost, "/forwards", f)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusCreated, http.StatusOK:
		return nil
	case http.StatusConflict:
		return &forwardConflict{local: f.Local, detail: message(body, status)}
	default:
		return fmt.Errorf("the gateway would not publish %s: %s", f.Local, message(body, status))
	}
}

func unexposeForward(sock string, f gatewayForward) error {
	q := url.Values{"protocol": {f.Protocol}, "local": {f.Local}}
	body, status, err := gatewayAPI(gatewayAPISocket(sock), http.MethodDelete, "/forwards?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	switch status {
	// Nothing published there is the state being asked for, so it is not a
	// failure. It is also the state a gateway that was restarted is in.
	case http.StatusOK, http.StatusNotFound:
		return nil
	default:
		return fmt.Errorf("the gateway would not withdraw %s: %s", f.Local, message(body, status))
	}
}

// forwardConflict is a host address something is already published on.
type forwardConflict struct {
	local  string
	detail string
}

func (e *forwardConflict) Error() string {
	return fmt.Sprintf("%s is already published: %s", e.local, e.detail)
}

// message is the gateway's own words, or the status when it had none. The
// gateway writes a plain-text reason on every failure, so this is usually the
// sentence a reader wants and the status is the fallback.
func message(body []byte, status int) string {
	if s := strings.TrimSpace(string(body)); s != "" {
		return s
	}
	return "HTTP " + strconv.Itoa(status)
}

// publishOn offers one guest port on the host through this gateway.
func publishOn(sock, guestIP string, p Publication) error {
	return exposeForward(sock, gatewayForward{
		Protocol: p.Proto(), Local: p.Local(), Remote: p.Remote(guestIP),
	})
}

// withdrawFrom takes one publication away again.
func withdrawFrom(sock, guestIP string, p Publication) error {
	return unexposeForward(sock, gatewayForward{
		Protocol: p.Proto(), Local: p.Local(), Remote: p.Remote(guestIP),
	})
}

// publishedOn is what this guest is offering on this gateway, read back from
// the gateway itself.
//
// A gateway serving the shared network carries other sandboxes' forwards too,
// so the guest's own address is what picks this sandbox's out. That is exact
// and needs no bookkeeping inside the gateway: a forward carries to exactly
// one guest, and brig hands out the addresses.
func publishedOn(sock, guestIP string) ([]Publication, error) {
	all, err := gatewayForwards(sock)
	if err != nil {
		return nil, err
	}
	var out []Publication
	for _, f := range all {
		host, port, err := net.SplitHostPort(f.Remote)
		if err != nil || host != guestIP {
			continue
		}
		p, err := publicationOf(f, port)
		if err != nil {
			continue
		}
		out = append(out, p)
	}
	return out, nil
}

// publicationOf turns a gateway forward back into the publication that asked
// for it.
func publicationOf(f gatewayForward, guestPort string) (Publication, error) {
	addr, hostPort, err := net.SplitHostPort(f.Local)
	if err != nil {
		return Publication{}, err
	}
	host, err := strconv.Atoi(hostPort)
	if err != nil {
		return Publication{}, err
	}
	guest, err := strconv.Atoi(guestPort)
	if err != nil {
		return Publication{}, err
	}
	p := Publication{HostAddr: addr, HostPort: host, GuestPort: guest}
	if f.Protocol != "tcp" {
		p.Protocol = f.Protocol
	}
	if p.HostAddr == loopback {
		p.HostAddr = ""
	}
	return p, nil
}

// reconcilePublications makes the gateway serve exactly the ports recorded for
// this sandbox, and nothing else of this sandbox's.
//
// It runs at boot, which is the only place the two can have drifted: a gateway
// that was restarted has none of them, and a publication withdrawn while the
// sandbox was stopped was recorded and never reached a gateway. Forwards
// belonging to other guests on a shared gateway are left alone.
//
// A publication that cannot be installed fails the boot. The alternative is a
// sandbox that comes up with the envelope naming a port nothing is listening
// on, and the person in front of it debugging their dev server.
func reconcilePublications(sock, guestIP string, want []Publication) error {
	return reconcilePublicationsWith(sock, guestIP, want, unpublishable)
}

// reconcilePublicationsWith is reconcilePublications with the refusal of a
// gateway that cannot be asked about forwards. The two hulls need their own:
// the remedy differs. See unpublishable and linuxUnpublishable.
func reconcilePublicationsWith(sock, guestIP string, want []Publication, refuse func(error) error) error {
	have, err := publishedOn(sock, guestIP)
	if err != nil {
		if len(want) == 0 {
			// Nothing to publish, so there is no disagreement to correct and
			// no reason for this to have an opinion about the gateway at all.
			//
			// Whatever the error was. A gateway too old for the endpoint
			// answers 404, and one that was started without --api -- a stub, a
			// gateway brig did not start, anything predating this -- has no
			// socket to dial and fails to connect. Neither is a reason to
			// refuse a boot that publishes nothing, and reading only the first
			// of them failed every such boot behind a gateway of the second
			// kind.
			return nil
		}
		return refuse(err)
	}
	for _, p := range have {
		if !contains(want, p) {
			if err := withdrawFrom(sock, guestIP, p); err != nil {
				return err
			}
		}
	}
	for _, p := range want {
		if !contains(have, p) {
			if err := publishOn(sock, guestIP, p); err != nil {
				return publishError(err, p)
			}
		}
	}
	return nil
}

// unpublishable names a gateway that cannot be asked about forwards at all,
// for the run that wanted one published. It is the macOS hull's. hull on
// Linux has linuxUnpublishable, because none of this advice works there.
//
// Two shapes reach here, and they have different fixes. A gateway that answers
// 404 predates the /forwards endpoint, so the runtime needs an upgrade. A
// gateway with no API socket to dial is usually one started without --api, by
// a brig from before port publishing. ensureGateway replaces a shared one at a
// boot that finds no sandbox on it, and Stop takes an isolated one with its
// sandbox, so the advice is how to get to a boot after that. It names this
// sandbox's network and not the shared one, because an isolated sandbox
// reaches here too and is on no other sandbox's network.
// A gateway started with --api whose API socket is gone reaches here too, and
// ensureGateway never replaces it, so the message names the older brig as the
// usual cause and not as a fact. It does not say why this boot kept the
// gateway: another sandbox on it is the usual reason, and a process table
// brig failed to read is another.
func unpublishable(err error) error {
	switch {
	case errors.Is(err, ErrNoForwardAPI):
		return fmt.Errorf("the network gateway serving this sandbox cannot publish a port "+
			"(%w). Upgrade the runtime, or withdraw the ports with "+
			"`brig network unpublish`", err)
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("the network gateway serving this sandbox has no socket a port is "+
			"published through (%w). A gateway started by an older brig has none, and brig "+
			"replaces such a gateway at the next boot that finds no sandbox on it. Stop every "+
			"sandbox on this sandbox's network, this one included (`brig ls` lists them, "+
			"`brig stop` stops one), then start this one with `brig run --publish`. Or "+
			"withdraw the ports with `brig network unpublish`", err)
	}
	return err
}

// linuxUnpublishable is unpublishable for hull on Linux, where the macOS
// remedies do not work. sock is the control socket of the gateway that
// refused.
//
// An older brig is not a cause there: brig has passed --api since before
// hull on Linux had a gateway. What reaches here is a gateway from a hull
// without /forwards, which answers 404, or one whose API socket is gone.
// Upgrading hull leaves a running gateway in place, so an upgrade alone is
// never the fix.
//
// A shared gateway is reused by every boot on hull on Linux, which cannot
// tell an unused one from one with guests (see ensureSharedGateway), so
// stopping its sandboxes does not replace it. `brig rm --all` does:
// PruneSharedNetwork stops a gateway that will never list its guests once
// hull lists no instance on it.
//
// An isolated gateway is this sandbox's own, and its boot reuses it while it
// serves the same network and rules. A publish on a running sandbox reaches
// here too, and Stop takes the gateway with that sandbox. A boot reaches here
// with no sandbox to stop: wrap removes a stopped one before the boot, and a
// removal that worked took its gateway with it. So the refusal also names the
// gateway's pid record. brig writes one beside the spec of every isolated
// gateway it starts, and a reuse needs that spec. The refusal does not name
// the sandbox for `brig stop`: that takes a ref, and the runtime has only the
// sandbox's name, which is not one.
func linuxUnpublishable(err error, sock string) error {
	var why string
	switch {
	case errors.Is(err, ErrNoForwardAPI):
		why = "the network gateway serving this sandbox cannot publish a port (%w). A hull " +
			"without the /forwards API started it. Upgrade hull if the installed one is that " +
			"old: a running gateway outlives the upgrade. "
	case errors.Is(err, syscall.ENOENT), errors.Is(err, syscall.ECONNREFUSED):
		why = "the network gateway serving this sandbox has no socket a port is published " +
			"through (%w). "
	default:
		return err
	}
	if sandboxSocketName(sock) {
		return fmt.Errorf(why+"It is this sandbox's own gateway, and its next boot reuses it. "+
			"While the sandbox runs, `brig stop` of it stops that gateway with it. While it does "+
			"not, stop the gateway process, whose pid is in %s. Then start this sandbox with "+
			"`brig run --publish`. Or withdraw the ports with `brig network unpublish`",
			err, gatewayPIDPath(sock))
	}
	return fmt.Errorf(why+"On hull on Linux every boot reuses the shared gateway it finds, so "+
		"stopping the sandboxes on it does not replace it. `brig rm --all` removes every "+
		"sandbox of this runtime, then stops that gateway once hull lists no sandbox on it, "+
		"and the next `brig run --publish` starts one that publishes. Or withdraw the ports "+
		"with `brig network unpublish`", err)
}

// unpublishableOn is the refusal of a gateway that cannot be asked about
// forwards, in the words of the hull that asked. sock is that gateway's
// control socket.
func (h *hull) unpublishableOn(err error, sock string) error {
	if h.linux {
		return linuxUnpublishable(err, sock)
	}
	return unpublishable(err)
}

// noForwardAPI reports whether err means the gateway has no forward API at
// all: no socket to dial, or no /forwards behind it.
func noForwardAPI(err error) bool {
	return errors.Is(err, ErrNoForwardAPI) ||
		errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

// mayHoldForwards reports whether the gateway on sock, whose API socket does
// not answer, can still be holding a forward. Only a gateway started with
// --api was ever given one, so this reads the argv of every process serving
// sock. A process table that cannot be read counts as yes: nobody can say
// the gateway was started without --api.
func mayHoldForwards(sock string) bool {
	procs, err := listProcesses()
	if err != nil {
		return true
	}
	gateways, _ := sharedGatewayProcs(sock, procs)
	for _, g := range gateways {
		if startedWithAPI(g.argv) {
			return true
		}
	}
	return false
}

func contains(set []Publication, p Publication) bool {
	for _, q := range set {
		if q.Same(p) && q.GuestPort == p.GuestPort {
			return true
		}
	}
	return false
}

// sandboxGateway is the gateway serving a sandbox and the address that
// sandbox has on it.
//
// Which gateway a sandbox is behind is not recorded anywhere, and does not
// need to be: an isolated sandbox has a gateway named after it, so a socket
// answering under that name is the answer, and every other sandbox with an
// address is on the shared one. Reading it this way rather than from the
// posture a command resolved means `brig network publish` finds the gateway
// the sandbox is actually attached to, which is the one that has to be told.
func sandboxGateway(name string) (sock, guestIP string, err error) {
	if sock, err := isolatedSocket(name); err == nil && gatewayReachable(sock) {
		index, ok := lookupSandboxNet(name)
		if !ok {
			return "", "", fmt.Errorf("the gateway serving %s is running, but brig has no record "+
				"of the address that sandbox has on it. Restart it with `brig run`", name)
		}
		return sock, addrOf(sandboxCIDR(index)), nil
	}
	alloc, err := sharedIPs()
	if err != nil {
		return "", "", err
	}
	host, ok := alloc.lookup(name)
	if !ok {
		return "", "", noEnforcerf("%s is not on a network brig owns, so brig cannot publish a "+
			"port from it. That is every sandbox on the vz backend, and any sandbox run "+
			"with --network offline", name)
	}
	sock, err = gatewaySocket()
	if err != nil {
		return "", "", err
	}
	if !gatewayReachable(sock) {
		return "", "", fmt.Errorf("the shared network gateway is not running, so there is "+
			"nothing to publish %s's port on. Start the sandbox with `brig run`", name)
	}
	return sock, addrOf(sharedCIDR(host)), nil
}

// addrOf is the address half of a CIDR. Both allocators hand out the guest's
// address with its prefix, which is the form hull's --gateway-cidr takes; a
// forward names the address alone.
func addrOf(cidr string) string {
	addr, _, ok := strings.Cut(cidr, "/")
	if !ok {
		return cidr
	}
	return addr
}

// conflictGuest is the guest address out of the gateway's conflict message,
// which ends with the forward already installed. An address this cannot find
// leaves the error naming the port alone, which is still the fact the user
// has to act on.
func conflictGuest(detail string) string {
	fields := strings.Fields(detail)
	if len(fields) == 0 {
		return ""
	}
	host, _, err := net.SplitHostPort(fields[len(fields)-1])
	if err != nil {
		return ""
	}
	return host
}
