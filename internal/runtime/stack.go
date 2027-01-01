package runtime

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// The services of a compose stack, on a network of their own.
//
// A stack is not put on its session's network. An egress policy belongs to a
// gateway and guests behind one gateway reach each other unfiltered, so a
// third-party image there would share the session's policy, its segment and
// its broker routes. The services get a gateway instead, with a /27 behind
// it, and nothing on it leads to the session.
//
// The way in is a unix socket per port a service declares, which the gateway
// forwards to that port. A loopback port would do the same and be open to
// every user on the host. Only the user who runs brig can open the socket.
//
// A service is a sandbox as hull sees it, so Stop, Remove and Exists take its
// name. The gateway belongs to the stack: stop it after its services.

// StackRunner is a runtime that can run the services of a compose stack.
//
// Optional on the same terms as NetworkPruner. StackSupport asks for it, and
// refuses a runtime without it.
type StackRunner interface {
	Exister
	// CanRunStack returns why spec would be refused, or nil. It asks the
	// runtime what it can do and starts nothing.
	CanRunStack(spec StackSpec) error
	// StartStack starts the network of a stack, or returns the running one
	// when it already serves spec. A network that serves anything else is
	// replaced, so no service may be running on it.
	StartStack(spec StackSpec) (*StackNet, error)
	// RunService boots one service of the stack on its network. run names the
	// sandbox and the image; the network, the ports and the command are the
	// stack's.
	RunService(net *StackNet, service string, run RunSpec) error
	// ProbeService returns nil when service answers a TCP connection on port.
	// The gateway makes the connection, from the services' own network.
	ProbeService(net *StackNet, service string, port int) error
	// CheckService runs spec, a service's health check, in its sandbox, and
	// returns the end of what it printed. The error is nil when it exited 0.
	CheckService(spec ExecSpec) (string, error)
	// StopStack stops the network of the stack called name. Its services must
	// be stopped first: one left running loses its network.
	StopStack(name string) error
	// RemoveStack is StopStack for a stack that is not coming back. It gives
	// the addresses back too.
	RemoveStack(name string) error
}

// StackSpec is the stack of one session.
type StackSpec struct {
	// Name is the sandbox name of the session the stack belongs to.
	Name string
	// Hypervisor is the backend the services boot on, as in RunSpec.
	Hypervisor string
	// Services are the services in the order their addresses are assigned.
	Services []StackService
	// Egress is what the services may reach outside the stack. The zero value
	// is nothing, unlike a sandbox's, which is anything: an image nobody
	// wrote a policy for has no reason to call out.
	Egress Egress
}

// StackService is one service as the stack's network knows it.
type StackService struct {
	// Name is the name the other services reach it by.
	Name string
	// Ports are the TCP ports the session may reach.
	Ports []int
	// Command replaces the image's own command. nil keeps it.
	Command []string
}

// StackNet is a stack's running network.
type StackNet struct {
	// Services are the services of the spec, in its order.
	Services []ServiceAddr
	// Fresh says that StartStack started the network, rather than finding it
	// running. A service that was up before is not on it, and has none.
	Fresh bool

	spec   StackSpec
	socket string
}

// ServiceAddr is where one service is.
type ServiceAddr struct {
	Name string
	// Addr is the address the service has among the services. The session's
	// guest dials it too, and its own gateway diverts the connection.
	Addr netip.Addr
	// Sockets holds, for each declared port, the unix socket on the host that
	// reaches it.
	Sockets map[int]string
}

// StackSupport returns why rt cannot run spec, or nil. A runtime that runs no
// stack is refused from the capability table, with exit 7.
func StackSupport(rt Runtime, spec StackSpec) error {
	if s, ok := rt.(StackRunner); ok {
		return s.CanRunStack(spec)
	}
	path := RoutePath(rt, spec.Hypervisor)
	if err := requireStack(path); err != nil {
		return err
	}
	// The table speaks for a path, and this adapter for that path has no way
	// to do it.
	return &CapabilityError{Property: ComposeStack, Path: path, State: CannotEnforce,
		Why: rt.Kind() + " runs no compose stack", Remedy: "Use a target with no stack"}
}

func requireStack(path RunPath) error {
	r := Answer(ComposeStack, path)
	if r.State == Enforced {
		return nil
	}
	return &CapabilityError{Property: ComposeStack, Path: path, State: r.State, Why: r.Why, Remedy: r.Remedy}
}

const (
	// The space the stacks' networks are carved out of: the /23 after the
	// isolated one, inside the range gatewaySubnet gives the reasons for.
	stackSpace = "198.18.2.0/23"

	// One stack's slice of it. A /27 has 29 addresses besides the gateway's,
	// more than the services a compose file may have (see internal/compose).
	stackNetBits   = 27
	stackBlockSize = 32
	stackNets      = 512 / stackBlockSize
	maxStackSeats  = stackBlockSize - 3
)

// stackPrefix begins the name of every file of a stack's gateway.
const stackPrefix = "stack-"

func stackNetworks() (netAlloc, error) {
	dir, err := gatewayDir()
	if err != nil {
		return netAlloc{}, err
	}
	return netAlloc{
		path:  filepath.Join(dir, "stack-nets.json"),
		first: 0,
		last:  stackNets - 1,
		space: "the address space of compose stacks " + stackSpace,
		unit:  "networks",
	}, nil
}

// stackAddr is address n of the stack at index: 0 is its network, 1 its
// gateway and 2 its first service.
func stackAddr(index, n int) netip.Addr {
	octets := netip.MustParsePrefix(stackSpace).Addr().As4()
	at := index*stackBlockSize + n
	octets[2] += byte(at / 256)
	octets[3] = byte(at % 256)
	return netip.AddrFrom4(octets)
}

// stackSocket is the control socket of the gateway serving a stack.
//
// It is absolute because the forwards beside it have to be. A name too long
// is hashed, for the reason isolatedSocket gives. The forwards decide what is
// too long, not the socket: hull stages each one in a directory beside it.
func stackSocket(name string) (string, error) {
	dir, err := gatewayDir()
	if err != nil {
		return "", err
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return "", fmt.Errorf("the gateway directory: %w", err)
	}
	for _, name := range []string{name, shortTag(name)} {
		sock := filepath.Join(dir, stackPrefix+name+".sock")
		if len(stackForwards(sock))+hullStaging <= sockaddrUnMax && len(qemuGatewaySocket(sock)) <= sockaddrUnMax {
			return sock, nil
		}
	}
	return "", fmt.Errorf("the gateway directory %s %w: "+
		"a path there exceeds the %d bytes one fits in. Set BRIG_GATEWAY_DIR to somewhere shorter",
		dir, ErrStackDir, sockaddrUnMax)
}

// ErrStackDir is wrapped by the refusal of a gateway directory that no stack
// can run in, so that none has.
var ErrStackDir = errors.New("is too deep for the sockets of a compose stack")

// hullStaging is what hull adds to the directory of a forward's socket while
// it creates it, which has to fit in a socket path too: "/.hull-api", ten
// digits and "/s".
const hullStaging = 22

// StackRecord is where brig records what it runs for the stack called name. It
// is beside the stack's gateway and outside Dir, because it outlives both: it
// is how a later brig finds the services of one that was killed.
//
// No session can take the name of another file there: none of those ends in
// .record.
func StackRecord(name string) (string, error) {
	sock, err := stackSocket(name)
	if err != nil {
		return "", err
	}
	return strings.TrimSuffix(sock, ".sock") + ".record", nil
}

// StackRecords returns the path of every record there is.
func StackRecords() ([]string, error) {
	dir, err := gatewayDir()
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("could not look for the stacks brig runs: %w", err)
	}
	var out []string
	for _, e := range entries {
		if name := e.Name(); strings.HasPrefix(name, stackPrefix) && strings.HasSuffix(name, ".record") {
			out = append(out, filepath.Join(dir, name))
		}
	}
	return out, nil
}

// stackForwards is the directory holding the socket of each forward of the
// stack's gateway on sock.
func stackForwards(sock string) string { return strings.TrimSuffix(sock, ".sock") + ".d" }

// CanRunStack refuses a stack this hull cannot run, before anything is pulled
// or started.
func (h *hull) CanRunStack(spec StackSpec) error {
	path := h.stackPath(spec.Hypervisor)
	if err := requireStack(path); err != nil {
		return err
	}
	if h.linux {
		if err := linuxHullOnHvi(ComposeStack, spec.Hypervisor); err != nil {
			return err
		}
	}
	if err := h.checkStack(spec, path); err != nil {
		return err
	}
	// Asked of the report alone. Every hull that takes a unix forward prints
	// it there, so there is no older hull to probe for one.
	r, ok := hullReportWithin(h.bin, gatewayProbeTimeout)
	if !ok {
		return &CapabilityError{Property: ComposeStack, Path: path, State: Unknown,
			Why:    fmt.Sprintf("`%s version --json` gave no answer brig could read", h.bin),
			Remedy: "Fix the runtime, or use a target with no stack"}
	}
	if r.Gateway == nil || !r.Gateway.ForwardUnix || !r.Gateway.EgressDefault {
		return &CapabilityError{Property: ComposeStack, Path: path, State: CannotEnforce,
			Why: fmt.Sprintf("the network gateway of %s cannot forward a unix socket to a service "+
				"(`hull version --json` has no capabilities.gateway.forwardUnix)", h.bin),
			Remedy: "Upgrade hull, or use a target with no stack"}
	}
	return nil
}

func (h *hull) stackPath(hypervisor string) RunPath {
	if h.linux {
		return linuxHullPath
	}
	return RunPath{"hull", hypervisorOrDefault(hypervisor)}
}

// checkStack refuses what no gateway or `hull run` command line can carry.
func (h *hull) checkStack(spec StackSpec, path RunPath) error {
	if len(spec.Services) == 0 {
		return errors.New("the stack has no services")
	}
	if len(spec.Services) > maxStackSeats {
		return fmt.Errorf("the stack has %d services, and its network has room for %d", len(spec.Services), maxStackSeats)
	}
	// A service reaches no broker: a divert would hand it the session's
	// routes, which trust a request for the connection it came on.
	if spec.Egress.Divert.Requested() {
		return errors.New("a stack's services cannot use a policy that routes to the broker")
	}
	for _, s := range spec.Services {
		switch {
		case s.Command != nil && len(s.Command) == 0:
			return &CapabilityError{Property: ComposeStack, Path: path, State: CannotEnforce,
				Why:    fmt.Sprintf("service %s clears its image's command, and hull runs that command when it is given none", s.Name),
				Remedy: "Give the service a command, or leave the key out"}
		case s.Command != nil && !h.linux:
			// hull on Linux keeps the image's entrypoint, as compose does. A
			// Postgres whose entrypoint is skipped starts with no database
			// set up, which reads as a broken image.
			return &CapabilityError{Property: ComposeStack, Path: path, State: CannotEnforce,
				Why: fmt.Sprintf("service %s sets a command, and hull on macOS runs a command in place of the "+
					"image's entrypoint, where compose runs it through the entrypoint", s.Name),
				Remedy: "Leave the command out, or use a target with no stack"}
		}
	}
	return nil
}

// StartStack starts the stack's gateway. See StackRunner.
func (h *hull) StartStack(spec StackSpec) (*StackNet, error) {
	if err := h.CanRunStack(spec); err != nil {
		return nil, err
	}
	sock, err := stackSocket(spec.Name)
	if err != nil {
		return nil, err
	}
	alloc, err := stackNetworks()
	if err != nil {
		return nil, err
	}
	index, err := alloc.slot(spec.Name)
	if err != nil {
		return nil, err
	}
	if !spec.Egress.Filtered() {
		spec.Egress.Default = "deny"
	}
	net := stackLayout(spec, sock, index)
	subnet := netip.PrefixFrom(stackAddr(index, 0), stackNetBits).String()
	gateway := stackAddr(index, 1).String()
	extra := net.gatewayArgs()
	want := strings.Join(slices.Concat([]string{"subnet=" + subnet, "gateway=" + gateway},
		spec.Egress.specLines(), extra), "\n")
	if gatewayReachable(sock) {
		if recordedSpec(sock) == want {
			return net, nil
		}
		// Gone, and not only asked to go: see ensureIsolatedGateway.
		if !stopStackGateway(sock) {
			return nil, stackStillUp(spec.Name, sock)
		}
	}
	// Emptied also when the last gateway died by itself. Its relay may live on
	// here, with the ports of the stack as it was, and would be taken for the
	// relay of this one. See stopStackGateway.
	if err := os.RemoveAll(stackForwards(sock)); err != nil {
		return nil, fmt.Errorf("could not clear the directory of the stack's sockets: %w", err)
	}
	if err := os.MkdirAll(stackForwards(sock), 0o700); err != nil {
		return nil, fmt.Errorf("could not create the directory of the stack's sockets: %w", err)
	}
	if _, err := startGateway(h.bin, sock, subnet, gateway, spec.Egress, want, extra...); err != nil {
		return nil, err
	}
	net.Fresh = true
	return net, nil
}

// stackLayout gives each service its address and its sockets. The address
// follows from the order alone, so the same stack is laid out the same way
// again and its running gateway is recognised.
func stackLayout(spec StackSpec, sock string, index int) *StackNet {
	net := &StackNet{spec: spec, socket: sock}
	for i, s := range spec.Services {
		at := ServiceAddr{Name: s.Name, Addr: stackAddr(index, i+2), Sockets: map[int]string{}}
		for _, port := range s.Ports {
			// By number: a service name can be longer than the path allows.
			at.Sockets[port] = filepath.Join(stackForwards(sock), strconv.Itoa(i+2)+"-"+strconv.Itoa(port))
		}
		net.Services = append(net.Services, at)
	}
	return net
}

// Dir is the directory of the network's sockets. It is there for as long as
// the network is, and what is put in it goes with it.
func (n *StackNet) Dir() string { return stackForwards(n.socket) }

// StackRoutes is how a session's guest reaches the services of its stack. The
// session's gateway answers their names and diverts their ports.
type StackRoutes struct {
	// Socket is the relay that carries the connections across. See
	// internal/stack.
	Socket   string
	Services []ServiceAddr
}

// Routes returns the way to the services of n through the relay on socket. A
// service that declares no port is left out: its name would lead a guest to
// an address where nothing answers.
func (n *StackNet) Routes(socket string) *StackRoutes {
	r := &StackRoutes{Socket: socket}
	for _, s := range n.Services {
		if len(s.Sockets) > 0 {
			r.Services = append(r.Services, s)
		}
	}
	return r
}

// args is the routes as the session's gateway takes them.
func (r *StackRoutes) args() []string {
	if r == nil {
		return nil
	}
	var args []string
	for _, s := range r.Services {
		args = append(args, "--host", s.Name+"="+s.Addr.String())
		var ports []int
		for port := range s.Sockets {
			ports = append(ports, port)
		}
		slices.Sort(ports)
		for _, port := range ports {
			args = append(args, "--divert", gatewayDivert(DivertRoute{Host: s.Addr.String(), Port: port}, r.Socket))
		}
	}
	return args
}

// gatewayArgs is what the stack's gateway takes that no other gateway does: a
// name for each service, and a forward for each declared port.
func (n *StackNet) gatewayArgs() []string {
	var args []string
	for i, s := range n.Services {
		args = append(args, "--host", s.Name+"="+s.Addr.String())
		for _, port := range n.spec.Services[i].Ports {
			args = append(args, "--forward",
				"unix:"+s.Sockets[port]+"="+netip.AddrPortFrom(s.Addr, uint16(port)).String())
		}
	}
	return args
}

// RunService boots one service. See StackRunner.
func (h *hull) RunService(net *StackNet, service string, run RunSpec) error {
	i := slices.IndexFunc(net.Services, func(s ServiceAddr) bool { return s.Name == service })
	if i < 0 {
		return fmt.Errorf("the stack has no service %s", service)
	}
	if err := checkService(run); err != nil {
		return fmt.Errorf("service %s: %w", service, err)
	}
	run.Net = "shared"
	run.Hypervisor = net.spec.Hypervisor
	// The image is somebody else's. A kernel it carries is not one brig
	// chose, so it boots the one brig checked.
	run.GenericBoot = true
	if run.Hostname != "" && !h.takesHostname() {
		run.Hostname = ""
	}
	if err := h.CanRun(run); err != nil {
		return err
	}
	cidr := netip.PrefixFrom(net.Services[i].Addr, stackNetBits).String()
	args, env, err := h.serviceArgs(run, net.socket, cidr, net.spec.Services[i].Command)
	if err != nil {
		return err
	}
	vars, release, err := envRecords(run.Env)
	if err != nil {
		return fmt.Errorf("service %s: %w", service, err)
	}
	defer release()
	said, err := h.start(run, args, env, vars)
	if err != nil {
		if strings.Contains(err.Error(), imageUser) {
			return fmt.Errorf("%w\n%s", err, notRoot(service))
		}
		return err
	}
	// hull only warns when the image's user may not open the gateway's
	// socket. A sandbox in that state is still a place to work. A service is
	// not: nothing can reach it.
	for _, w := range said.warnings() {
		if strings.Contains(w, imageUser) {
			_ = h.Stop(run.Name)
			_ = h.Remove(run.Name)
			return fmt.Errorf("service %s cannot join the stack's network.\n%s\n%s", service, indent(w), notRoot(service))
		}
	}
	h.sayWarnings(run, said)
	return nil
}

// ProbeService asks the gateway to connect. Dialling the port's socket on the
// host would not do: the gateway accepts there before it tries the service.
func (h *hull) ProbeService(net *StackNet, service string, port int) error {
	i := slices.IndexFunc(net.Services, func(s ServiceAddr) bool { return s.Name == service })
	if i < 0 {
		return fmt.Errorf("the stack has no service %s", service)
	}
	addr := netip.AddrPortFrom(net.Services[i].Addr, uint16(port)).String()
	body, status, err := gatewayAPI(gatewayAPISocket(net.socket), http.MethodGet, "/probe/tcp?addr="+url.QueryEscape(addr), nil)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("service %s does not answer on port %d: %s", service, port, message(body, status))
	}
	return nil
}

// maxCheckOutput is how much of a check's output is kept, from its end. It is
// there to explain a failure.
const maxCheckOutput = 2048

// CheckService runs a health check. See StackRunner.
//
// The service's variables go with it, since compose lets a check read them and
// hull on macOS starts a command without them. They go on a descriptor, for
// the reason serviceArgs gives.
func (h *hull) CheckService(spec ExecSpec) (string, error) {
	vars, release, err := envRecords(spec.Env)
	if err != nil {
		return "", err
	}
	defer release()
	spec.Env = nil
	cmd, cancel, _, err := h.agentCall(spec)
	if err != nil {
		return "", err
	}
	defer cancel()
	// After the program and "exec", before the instance.
	cmd.Args = slices.Insert(cmd.Args, 2, "--env-fd", "3")
	cmd.ExtraFiles = []*os.File{vars}
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out tail
	cmd.Stdout, cmd.Stderr = &out, &out
	err = cmd.Run()
	return string(out), err
}

// tail is a writer that keeps the last maxCheckOutput bytes.
type tail []byte

func (t *tail) Write(p []byte) (int, error) {
	*t = append(*t, p...)
	if over := len(*t) - maxCheckOutput; over > 0 {
		*t = append((*t)[:0], (*t)[over:]...)
	}
	return len(p), nil
}

// RefusedKVM reports whether log is that of a VM that may not open /dev/kvm.
// hull has reported success by then, so the sandbox's log is the only place
// that says so.
func RefusedKVM(log string) bool { return strings.Contains(log, "hvi: Permission denied") }

// imageUser is how hull begins both things it says about an image's user: the
// refusal of a name, and the warning about a number.
const imageUser = "the image runs as u"

func notRoot(service string) string {
	return fmt.Sprintf("The image of service %s does not run as root, and hull on Linux puts only an image that "+
		"does on the stack's network. Use an image that starts as root, or leave the service out of the stack", service)
}

// checkService refuses what a service never gets. wrap builds no such run;
// this keeps a later one from giving a repository's image more than the
// sandbox promise allows.
func checkService(run RunSpec) error {
	for _, s := range run.Shares {
		if !s.ReadOnly {
			return fmt.Errorf("the mount %s is writable, and brig shares a directory with a service read-only", s.Guest)
		}
	}
	for _, v := range run.Env {
		if v.Secret {
			return fmt.Errorf("%s is a stored secret, and brig gives a service none", v.Name)
		}
	}
	if run.Egress.Filtered() || run.Egress.Divert.Requested() {
		return errors.New("the egress of a service is the stack's")
	}
	if len(run.Publish) > 0 {
		return errors.New("brig publishes no port of a service on the host")
	}
	return nil
}

// serviceArgs is the `hull run` line of a service: the flags of a sandbox,
// and then the image with the service's command rather than one that waits.
//
// The variables come on descriptor 3, which envRecords fills, and not through
// hull's environment as a sandbox's do. Their names are the repository's: one
// called LD_PRELOAD or CONTAINERD_ADDRESS would be read by hull itself, on
// the host.
func (h *hull) serviceArgs(run RunSpec, sock, cidr string, command []string) (args, env []string, err error) {
	if h.linux {
		fillBootRecord(run)
		args, err = linuxRunFlags(run, sock, cidr, orasFetcher(run))
	} else {
		args, env, err = runFlags(h.rootfsMode, run, hypervisor(run), run.Net, sock, cidr, h.assetDir, h.assetFetcher(run))
	}
	if err != nil {
		return nil, nil, err
	}
	// The "--" keeps a command's own flags from hull, which reads flags after
	// the image too.
	args = append(args, "--env-fd", "3", "--", withDigest(run.Image, run.Digest))
	return append(args, command...), env, nil
}

// envRecords returns a pipe that yields vars as hull's --env-fd reads them,
// NAME=value records that each end in a NUL. release is run once hull has
// returned.
func envRecords(vars []Var) (*os.File, func(), error) {
	var b strings.Builder
	for _, v := range vars {
		if strings.ContainsRune(v.Name+v.Value, 0) {
			return nil, nil, fmt.Errorf("the variable %q holds a NUL byte", v.Name)
		}
		b.WriteString(v.Name + "=" + v.Value + "\x00")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, nil, fmt.Errorf("could not pass the environment: %w", err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Ends with an error when hull exits without reading it all, which
		// hull has then explained.
		_, _ = io.WriteString(w, b.String())
		_ = w.Close()
	}()
	return r, func() {
		_ = r.Close()
		<-done
	}, nil
}

// StopStack stops the stack's gateway and removes its sockets.
func (h *hull) StopStack(name string) error {
	sock, err := stackSocket(name)
	if err != nil {
		return err
	}
	if !stopStackGateway(sock) {
		return stackStillUp(name, sock)
	}
	return nil
}

// RemoveStack is StopStack, and gives the network back. A gateway that did
// not stop keeps it: the next stack would start a second gateway on the same
// addresses.
func (h *hull) RemoveStack(name string) error {
	if err := h.StopStack(name); err != nil {
		return err
	}
	if alloc, err := stackNetworks(); err == nil {
		alloc.release(name)
	}
	return nil
}

func stackStillUp(name, sock string) error {
	return fmt.Errorf("the network gateway of the stack of %s is still running and could not be stopped. "+
		"Kill the process holding %s", name, qemuGatewaySocket(sock))
}

// stopStackGateway stops the gateway on sock, removes its sockets and reports
// whether it is gone.
func stopStackGateway(sock string) bool {
	if !stopGatewayAt(sock) {
		return false
	}
	// Brig made the directory for the gateway and the relay. The relay exits
	// once its socket is gone; see internal/stack.
	_ = os.RemoveAll(stackForwards(sock))
	return true
}
