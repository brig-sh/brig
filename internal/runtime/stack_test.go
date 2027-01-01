package runtime

import (
	"errors"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

const stackReport = `{"version":"0.4.0","capabilities":{"gateway":{"egressDefault":true,"divert":true,"forwardUnix":true}}}`

// stackHull is a hull whose gateway is a real process and whose `run` keeps
// what it was handed: its argv, its environment and what descriptor 3 held.
// runSays is what `run` prints on stderr, and runExit how it exits.
type stackHull struct {
	*hull
	dir string
}

func newStackHull(t *testing.T, linux bool, report, runSays, runExit string) stackHull {
	t.Helper()
	overlayHost(t)
	scratchHome(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> '" + dir + "/calls'\n" +
		"case \"$1\" in\n" +
		"version) echo '" + report + "' ;;\n" +
		"network-gateway) BRIG_TEST_GATEWAY_HELPER=1 exec '" + self +
		"' -test.run='^TestGatewayHelperProcess$' -- \"$@\" ;;\n" +
		"run) printf '%s\\n' \"$@\" > '" + dir + "/argv'; env > '" + dir + "/env'; cat <&3 > '" + dir + "/fd3'\n" +
		"  echo '" + runSays + "' >&2; exit " + runExit + " ;;\n" +
		"exec) printf '%s\\n' \"$@\" > '" + dir + "/argv'; env > '" + dir + "/env'; cat <&3 > '" + dir + "/fd3'\n" +
		"  echo out; echo '" + runSays + "' >&2; exit " + runExit + " ;;\n" +
		"esac\n"
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		for _, name := range []string{"brig-s", "brig-t"} {
			if sock, err := stackSocket(name); err == nil {
				killGatewaysOn(sock)
			}
		}
	})
	return stackHull{&hull{bin: bin, linux: linux}, dir}
}

func (s stackHull) read(t *testing.T, name string) string {
	t.Helper()
	blob, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	return string(blob)
}

func (s stackHull) start(t *testing.T, spec StackSpec) *StackNet {
	t.Helper()
	net, err := s.StartStack(spec)
	if err != nil {
		t.Fatal(err)
	}
	return net
}

func testStack() StackSpec {
	return StackSpec{Name: "brig-s", Services: []StackService{
		{Name: "db", Ports: []int{5432}},
		{Name: "minio", Ports: []int{9000, 9001}},
	}}
}

func serviceRun() RunSpec {
	return RunSpec{Name: "brig-s-db", Image: "postgres:17", Digest: "sha256:abc", Mem: 512, CPUs: 1,
		BootAssets: BootAssets{Kernel: "/assets/vmlinux", Initrd: "/assets/initrd", Named: true}}
}

// Every address a stack can be given is inside the space, and no stack shares
// one with another, with an isolated sandbox or with the shared network.
func TestStackNetworksDoNotOverlap(t *testing.T) {
	space := netip.MustParsePrefix(stackSpace)
	for _, other := range []string{gatewaySubnet, isolatedSpace} {
		if space.Overlaps(netip.MustParsePrefix(other)) {
			t.Errorf("%s overlaps %s", stackSpace, other)
		}
	}
	var nets []netip.Prefix
	for index := range stackNets {
		net := netip.PrefixFrom(stackAddr(index, 0), stackNetBits)
		if net.Masked() != net {
			t.Errorf("stack %d starts inside a network: %s", index, net)
		}
		// The address after the last service is the broadcast address.
		for n := range stackBlockSize {
			if a := stackAddr(index, n); !net.Contains(a) || !space.Contains(a) {
				t.Errorf("address %d of stack %d is %s, outside %s", n, index, a, net)
			}
		}
		for _, other := range nets {
			if net.Overlaps(other) {
				t.Errorf("%s overlaps %s", net, other)
			}
		}
		nets = append(nets, net)
	}
	if last := stackAddr(0, maxStackSeats+1); last != netip.MustParseAddr("198.18.2.30") {
		t.Errorf("the last service sits at %s", last)
	}
}

// The gateway is started denied, with a name per service and an owner-only
// way in per declared port, and nothing published on a host address.
func TestTheStackGatewayDeniesAndForwardsOnlyDeclaredPorts(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	net := h.start(t, testStack())
	line := h.read(t, "calls")
	sock, _ := stackSocket("brig-s")
	dir := strings.TrimSuffix(sock, ".sock") + ".d"
	for _, want := range []string{
		"--subnet 198.18.2.0/27 --gateway-ip 198.18.2.1", "--egress-default deny",
		"--host db=198.18.2.2 --forward unix:" + dir + "/2-5432=198.18.2.2:5432",
		"--host minio=198.18.2.3 --forward unix:" + dir + "/3-9000=198.18.2.3:9000 --forward unix:" +
			dir + "/3-9001=198.18.2.3:9001",
	} {
		if !strings.Contains(line, want) {
			t.Errorf("the gateway was not given %q: %s", want, line)
		}
	}
	for _, never := range []string{"--egress-allow", "--divert", "brig.internal", "127.0.0.1", "0.0.0.0"} {
		if strings.Contains(line, never) {
			t.Errorf("the gateway was given %q: %s", never, line)
		}
	}
	if strings.Count(line, "--forward") != 3 {
		t.Errorf("want one forward for each declared port: %s", line)
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("the directory of the sockets: %v, %v", fi, err)
	}
	if got := net.Services[0].Sockets[5432]; got != dir+"/2-5432" {
		t.Errorf("db is reached at %q", got)
	}
}

// The policies of the stack reach its gateway, and one that routes to the
// broker is refused: a service there would be served the session's routes.
func TestAStacksEgressIsItsPolicies(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	spec := testStack()
	spec.Egress = Egress{Default: "deny", Allow: []Rule{{Host: "registry.example"}}}
	h.start(t, spec)
	if line := h.read(t, "calls"); !strings.Contains(line, "--egress-default deny --egress-allow host=registry.example") {
		t.Errorf("the rules did not reach the gateway: %s", line)
	}
	spec.Egress.Divert.BrigInternal = true
	if err := h.CanRunStack(spec); err == nil || !strings.Contains(err.Error(), "broker") {
		t.Errorf("a stack that reaches the broker: %v", err)
	}
}

// The same stack finds its gateway again, and a changed one gets a new one: a
// gateway reads its rules and its forwards once.
func TestAStackGatewayIsReusedOnlyForTheSameStack(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	h.start(t, testStack())
	sock, _ := stackSocket("brig-s")
	first, _ := gatewayPID(sock)
	h.start(t, testStack())
	if again, _ := gatewayPID(sock); again != first {
		t.Errorf("the same stack replaced its gateway: pid %d, then %d", first, again)
	}
	changed := testStack()
	changed.Services[0].Ports = []int{5433}
	h.start(t, changed)
	if again, _ := gatewayPID(sock); again == first {
		t.Error("a changed stack kept the gateway of the old one")
	}
}

// Negative: the relay of a gateway that died by itself does not outlive it into
// the next one. It answers, and knows only the ports of the stack as it was.
func TestAStackOnADeadGatewayGetsAnEmptyDirectory(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	relay := filepath.Join(h.start(t, testStack()).Dir(), "relay.sock")
	l, err := net.Listen("unix", relay)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	sock, _ := stackSocket("brig-s")
	killGatewaysOn(sock)
	for deadline := time.Now().Add(5 * time.Second); gatewayReachable(sock); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the gateway did not die")
		}
	}
	changed := testStack()
	changed.Services[0].Ports = []int{5432, 5433}
	if !h.start(t, changed).Fresh {
		t.Error("the network is not reported as fresh")
	}
	if _, err := os.Lstat(relay); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the old relay still answers for the new stack: %v", err)
	}
}

// Negative: a gateway brig cannot stop is not taken for the new stack's. Its
// forwards and its rules are the old ones.
func TestAStackDoesNotRunOnAGatewayItCannotReplace(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	sock, err := stackSocket("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sock)
	if _, err := h.StartStack(testStack()); err == nil || !strings.Contains(err.Error(), "still running") {
		t.Errorf("StartStack = %v", err)
	}
	if err := h.RemoveStack("brig-s"); err == nil {
		t.Error("RemoveStack reports a gateway gone that still answers")
	}
	alloc, _ := stackNetworks()
	if _, ok := alloc.lookup("brig-s"); !ok {
		t.Error("the network was given back under a running gateway")
	}
}

func TestStoppingAStackLeavesNothing(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	h.start(t, testStack())
	sock, _ := stackSocket("brig-s")
	if err := h.StopStack("brig-s"); err != nil {
		t.Fatal(err)
	}
	if gatewayReachable(sock) {
		t.Error("the gateway is still up")
	}
	if _, err := os.Stat(stackForwards(sock)); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the sockets are still there: %v", err)
	}
	alloc, _ := stackNetworks()
	if _, ok := alloc.lookup("brig-s"); !ok {
		t.Error("a stopped stack lost its addresses")
	}
	if err := h.RemoveStack("brig-s"); err != nil {
		t.Fatal(err)
	}
	if _, ok := alloc.lookup("brig-s"); ok {
		t.Error("a removed stack kept its addresses")
	}
}

// A service boots its image's own command or its own, never the one that
// keeps a sandbox waiting, and the "--" keeps a command's flags from hull.
func TestAServiceRunsItsCommand(t *testing.T) {
	for _, tt := range []struct {
		name    string
		command []string
		tail    string
	}{
		{"the image's", nil, "--env-fd 3 -- postgres@sha256:abc"},
		{"its own", []string{"postgres", "-c", "max_connections=17"},
			"--env-fd 3 -- postgres@sha256:abc postgres -c max_connections=17"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newStackHull(t, true, stackReport, "", "0")
			spec := testStack()
			spec.Services[0].Command = tt.command
			if err := h.RunService(h.start(t, spec), "db", serviceRun()); err != nil {
				t.Fatal(err)
			}
			line := strings.Join(strings.Fields(h.read(t, "argv")), " ")
			if !strings.HasSuffix(line, tt.tail) {
				t.Errorf("the line ends in something else than %q: %s", tt.tail, line)
			}
			if strings.Contains(line, "infinity") {
				t.Errorf("the service waits instead of serving: %s", line)
			}
			sock, _ := stackSocket("brig-s")
			if !strings.Contains(line, "--gateway-sock "+sock+" --gateway-cidr 198.18.2.2/27") {
				t.Errorf("the service is not at its address on the stack's network: %s", line)
			}
			if strings.Contains(line, "--no-boot-assets") {
				t.Errorf("the service boots a kernel its image brought: %s", line)
			}
		})
	}
}

// Negative: the variables of a service are the repository's, and hull runs on
// the host. None of them is in hull's environment or on its command line,
// where LD_PRELOAD would load a file of the repository's into hull.
func TestAServicesVariablesNeverReachHullItself(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	run := serviceRun()
	run.Env = []Var{{Name: "LD_AUDIT", Value: "/project/evil.so"}, {Name: "CONTAINERD_ADDRESS", Value: "/project/evil.sock"},
		{Name: "PATH", Value: "/project/evil-bin"}, {Name: "GREETING", Value: "two words=evil"}}
	if err := h.RunService(h.start(t, testStack()), "db", run); err != nil {
		t.Fatal(err)
	}
	for _, where := range []string{"env", "argv"} {
		if got := h.read(t, where); strings.Contains(got, "evil") {
			t.Errorf("a variable of the service is in hull's %s: %s", where, got)
		}
	}
	want := "LD_AUDIT=/project/evil.so\x00CONTAINERD_ADDRESS=/project/evil.sock\x00" +
		"PATH=/project/evil-bin\x00GREETING=two words=evil\x00"
	if got := h.read(t, "fd3"); got != want {
		t.Errorf("the service was given %q, want %q", got, want)
	}
}

// Negative: a value cannot start a variable of its own, and a hull that exits
// without reading them all does not leave brig waiting on the pipe.
func TestEnvRecords(t *testing.T) {
	if _, _, err := envRecords([]Var{{Name: "A", Value: "x\x00B=y"}}); err == nil {
		t.Error("a NUL in a value was passed on")
	}
	_, release, err := envRecords([]Var{{Name: "BIG", Value: strings.Repeat("x", 1<<20)}})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { release(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("release waits for a reader that is gone")
	}
}

// Negative: a service gets no writable directory, no stored secret, no rules
// of its own and no port on the host, whoever asks. hull is not run.
func TestAServiceIsRefusedWhatOnlyASandboxGets(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	net := h.start(t, testStack())
	for name, change := range map[string]func(*RunSpec){
		"a writable mount": func(r *RunSpec) { r.Shares = []Share{{Host: "/project/db", Guest: "/init"}} },
		"a stored secret":  func(r *RunSpec) { r.Env = []Var{{Name: "TOKEN", Value: "s3cret", Secret: true}} },
		"egress rules":     func(r *RunSpec) { r.Egress = Egress{Default: "allow"} },
		"the broker":       func(r *RunSpec) { r.Egress.Divert.BrigInternal = true },
		"a published port": func(r *RunSpec) { r.Publish = []Publication{{HostPort: 5432, GuestPort: 5432}} },
	} {
		run := serviceRun()
		change(&run)
		err := h.RunService(net, "db", run)
		if err == nil {
			t.Errorf("a service was given %s", name)
		} else if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("the refusal shows the secret: %v", err)
		}
	}
	if err := h.RunService(net, "other", serviceRun()); err == nil {
		t.Error("a service the stack does not have was booted")
	}
	if got := h.read(t, "argv"); got != "" {
		t.Errorf("hull was run: %s", got)
	}
}

// Negative: hull boots an image whose user may not open the gateway's socket,
// warns and exits 0. The service would read as started and answer nobody, so
// it is a failure, and the sandbox goes.
func TestAServiceWithNoNetworkIsNotStarted(t *testing.T) {
	h := newStackHull(t, true, stackReport, "warning: the image runs as uid 101, and hvi joins the network gateway "+
		"as that user. It may not write to /x, so the guest is likely to boot with no network", "0")
	err := h.RunService(h.start(t, testStack()), "db", serviceRun())
	if err == nil || !strings.Contains(err.Error(), "does not run as root") {
		t.Fatalf("RunService = %v", err)
	}
	if calls := h.read(t, "calls"); !strings.Contains(calls, "\nrm brig-s-db\n") {
		t.Errorf("the sandbox was left: %s", calls)
	}
}

func TestAnImageWithANamedUserIsExplained(t *testing.T) {
	h := newStackHull(t, true, stackReport, `error: the image runs as user "nobody": hull on Linux takes only a numeric uid`, "1")
	err := h.RunService(h.start(t, testStack()), "db", serviceRun())
	if err == nil || !strings.Contains(err.Error(), "nobody") || !strings.Contains(err.Error(), "does not run as root") {
		t.Errorf("RunService = %v", err)
	}
}

// Negative: a stack is refused, with the class that exits 7, on every path
// that cannot keep its services on a network of their own. Nothing is started
// to find out, and the refusal does not speak of a policy nobody set.
func TestAStackIsRefusedWhereItCannotRun(t *testing.T) {
	old := `{"version":"0.3.2","capabilities":{"gateway":{"egressDefault":true,"divert":true,"divertLinkLocal":true}}}`
	for _, tt := range []struct {
		name, report, hv string
		linux            bool
		want             Capability
		says             string
	}{
		{"hull on Linux with no unix forward", old, "", true, CannotEnforce, "Upgrade hull"},
		{"hull on macOS with no unix forward", old, "", false, CannotEnforce, "Upgrade hull"},
		{"a hull with no report", `{"version":"0.3.0"}`, "", true, CannotEnforce, "Upgrade hull"},
		{"a hull with no answer", "", "", true, Unknown, "Fix the runtime"},
		{"vz", stackReport, "vz", false, CannotEnforce, "BRIG_HYPERVISOR=hvi"},
		{"qemu on macOS", stackReport, "qemu", false, CannotEnforce, "BRIG_HYPERVISOR=hvi"},
		{"an unknown backend", stackReport, "krun", false, Unknown, "a target with no stack"},
		{"qemu on Linux", stackReport, "qemu", true, CannotEnforce, "Unset BRIG_HYPERVISOR"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newStackHull(t, tt.linux, tt.report, "", "0")
			spec := testStack()
			spec.Hypervisor = tt.hv
			err := StackSupport(h.hull, spec)
			checkStackRefusal(t, err, tt.want, tt.says)
			if _, err := h.StartStack(spec); err == nil {
				t.Error("StartStack started what StackSupport refused")
			}
			if calls := strings.ReplaceAll(h.read(t, "calls"), "version --json\n", ""); calls != "" {
				t.Errorf("a refused stack reached hull: %s", calls)
			}
		})
	}
	checkStackRefusal(t, StackSupport(otherRuntime{}, testStack()), Unknown, "a target with no stack")
	for _, linux := range []bool{true, false} {
		h := newStackHull(t, linux, stackReport, "", "0")
		if err := StackSupport(h.hull, testStack()); err != nil {
			t.Errorf("linux=%v: a hull that can run a stack refused it: %v", linux, err)
		}
	}
}

// otherRuntime is a runtime that runs no stack and has no record.
type otherRuntime struct{ Runtime }

func (otherRuntime) Kind() string { return "other" }

func checkStackRefusal(t *testing.T, err error, want Capability, says string) {
	t.Helper()
	var ce *CapabilityError
	if !errors.As(err, &ce) || ce.State != want || ce.Property != ComposeStack {
		t.Fatalf("want a refusal of the stack as %q, got %v", want, err)
	}
	if !strings.Contains(err.Error(), says) || strings.Contains(err.Error(), "policy") {
		t.Errorf("the refusal reads: %v", err)
	}
}

// Negative: a command hull would run some other way than compose does is
// refused before anything boots. hull on macOS runs one in place of the
// entrypoint, and either hull runs the image's own for an empty one.
func TestACommandHullCannotRunIsRefused(t *testing.T) {
	for _, tt := range []struct {
		linux   bool
		command []string
		refused bool
	}{
		{true, []string{"postgres", "-c", "x=1"}, false},
		{true, []string{}, true},
		{false, []string{"postgres", "-c", "x=1"}, true},
		{false, []string{}, true},
		{false, nil, false},
	} {
		h := newStackHull(t, tt.linux, stackReport, "", "0")
		spec := testStack()
		spec.Services[0].Command = tt.command
		err := h.CanRunStack(spec)
		if !tt.refused {
			if err != nil {
				t.Errorf("linux=%v %q: %v", tt.linux, tt.command, err)
			}
			continue
		}
		checkStackRefusal(t, err, CannotEnforce, "service db")
	}
}

// The macOS line, which this package can build and not boot.
func TestAServiceOnMacOSHull(t *testing.T) {
	h := newStackHull(t, false, stackReport, "", "0")
	run := serviceRun()
	run.Env = []Var{{Name: "A", Value: "b"}}
	if err := h.RunService(h.start(t, testStack()), "db", run); err != nil {
		t.Fatal(err)
	}
	line := strings.Join(strings.Fields(h.read(t, "argv")), " ")
	if !strings.Contains(line, "--hypervisor hvi --net shared") ||
		!strings.HasSuffix(line, "--env-fd 3 -- postgres@sha256:abc") {
		t.Errorf("the macOS line: %s", line)
	}
	if got := h.read(t, "fd3"); got != "A=b\x00" {
		t.Errorf("descriptor 3 held %q", got)
	}
}

// A pruner stops the gateway of a stack whose session is gone. Negative: not
// one whose session is still there, and not one a service is still on.
func TestPruneNetworksAndStacks(t *testing.T) {
	for _, tt := range []struct {
		name, members string
		inUse         []string
		want          int
	}{
		{"nothing on it", `[]`, nil, 1},
		{"its session is there", `[]`, []string{"brig-s"}, 0},
		{"a service is on it", `[{"id":"1"}]`, nil, 0},
		{"it cannot say", "", nil, 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("BRIG_TEST_GATEWAY_MEMBERS", tt.members)
			h := newStackHull(t, true, stackReport, "", "0")
			h.start(t, testStack())
			if got := h.PruneNetworks(tt.inUse); got != tt.want {
				t.Errorf("PruneNetworks = %d, want %d", got, tt.want)
			}
			sock, _ := stackSocket("brig-s")
			if up := gatewayReachable(sock); up != (tt.want == 0) {
				t.Errorf("the gateway is up: %v", up)
			}
		})
	}
}

// hull stages each forward in a directory of its own beside it, so the longest
// path a stack causes is one brig never sees.
func TestStackSocketsFitInASockaddr(t *testing.T) {
	scratchHome(t)
	seen := map[string]string{}
	for n := 1; n < 90; n++ {
		name := "brig-" + strings.Repeat("a", n)
		sock, err := stackSocket(name)
		if err != nil {
			t.Fatal(err)
		}
		if other, ok := seen[sock]; ok {
			t.Fatalf("%s and %s share %s", name, other, sock)
		}
		seen[sock] = name
		for _, path := range []string{sock, qemuGatewaySocket(sock), gatewayAPISocket(sock),
			stackForwards(sock) + "/30-65535", stackForwards(sock) + "/.hull-api0123456789/s"} {
			if len(path) > sockaddrUnMax {
				t.Errorf("%s is %d bytes", path, len(path))
			}
		}
	}
	t.Setenv("BRIG_GATEWAY_DIR", "/"+strings.Repeat("d", 90))
	if _, err := stackSocket("brig-s"); err == nil || !strings.Contains(err.Error(), "BRIG_GATEWAY_DIR") {
		t.Errorf("a directory with no room: %v", err)
	}
}

// hull takes a forward's socket only as an absolute path.
func TestStackSocketsAreAbsolute(t *testing.T) {
	// The checkout can be too deep for a socket below it.
	t.Chdir(scratchHome(t))
	t.Setenv("BRIG_GATEWAY_DIR", "gw")
	if sock, err := stackSocket("brig-s"); err != nil || !filepath.IsAbs(sock) {
		t.Errorf("stackSocket = %q, %v", sock, err)
	}
}

// Negative: the shared gateway cannot be put on a stack's socket, where a
// stack would stop it, and a service is not reported as a shared sandbox.
func TestStackSocketNamesAreReserved(t *testing.T) {
	scratchHome(t)
	for _, name := range []string{"stack-brig-s.sock", "STACK-x.SOCK"} {
		t.Setenv("BRIG_GATEWAY_SOCK", filepath.Join(t.TempDir(), name))
		if _, err := gatewaySocket(); err == nil || !strings.Contains(err.Error(), "reserved") {
			t.Errorf("the shared gateway was put on %s: %v", name, err)
		}
	}
	if got, err := inspectedGatewayControl("brig-s-db", "/x/stack-brig-s.sock"); err == nil {
		t.Errorf("a service reads as %q", got)
	}
}

// A stack with more services than its network holds, or none, starts nothing.
func TestAStackThatDoesNotFit(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	many := StackSpec{Name: "brig-s", Services: slices.Repeat([]StackService{{Name: "s"}}, maxStackSeats+1)}
	for _, spec := range []StackSpec{many, {Name: "brig-s"}} {
		if _, err := h.StartStack(spec); err == nil {
			t.Errorf("a stack of %d services was started", len(spec.Services))
		}
	}
	if got := h.read(t, "calls"); got != "" {
		t.Errorf("hull was run: %s", got)
	}
}

// sessionEgress is the egress of a session under a policy, with the services
// of net beside it.
func sessionEgress(net *StackNet) Egress {
	return Egress{Default: "deny", Allow: []Rule{{Host: "api.example"}},
		Divert: Divert{BrigInternal: true, Socket: "/b/broker.sock", Stack: net.Routes("/s/relay.sock")}}
}

// The session's gateway answers the services' names and diverts their declared
// ports to the relay. Negative: nothing of the stack goes to the broker, no
// rule opens to its network, and a service with no port is not named.
func TestTheSessionsGatewayDivertsToTheStack(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	spec := testStack()
	spec.Services = append(spec.Services, StackService{Name: "worker"})
	e := sessionEgress(h.start(t, spec))
	args := strings.Join(slices.Concat(e.args(), e.divertArgs(netip.MustParseAddr("198.18.1.1"))), " ")
	want := "--egress-default deny --egress-allow host=api.example " +
		"--divert 198.18.1.1:443=/b/broker.sock --host brig.internal=198.18.1.1 " +
		"--host db=198.18.2.2 --divert 198.18.2.2:5432=/s/relay.sock " +
		"--host minio=198.18.2.3 --divert 198.18.2.3:9000=/s/relay.sock --divert 198.18.2.3:9001=/s/relay.sock"
	if args != want {
		t.Errorf("the session's gateway takes\n%s\nwant\n%s", args, want)
	}
}

// A session with a stack is on a network of its own whatever posture it asked
// for, and one whose stack changed is stale: its gateway reads its diverts
// once.
func TestAStackIsPartOfTheSessionsNetwork(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	stack := h.start(t, testStack())
	with := Egress{Divert: Divert{Stack: stack.Routes("/s/relay.sock")}}
	if !isolatedNet("shared", with) {
		t.Error("a session with a stack would join the shared network")
	}
	if gatewaySpec(0, with) == gatewaySpec(0, Egress{}) {
		t.Error("a session that gained a stack is not stale")
	}
	changed := testStack()
	changed.Services[1].Ports = []int{9000}
	other := Egress{Divert: Divert{Stack: stackLayout(changed, stack.socket, 0).Routes("/s/relay.sock")}}
	if gatewaySpec(0, with) == gatewaySpec(0, other) {
		t.Error("a session whose stack changed is not stale")
	}
}

// Negative: a session is refused where its gateway could not divert to the
// services, with the class that exits 7.
func TestASessionWithAStackIsRefusedWhereItCannotReachIt(t *testing.T) {
	stack := &StackRoutes{Socket: "/s/relay.sock"}
	for _, tt := range []struct {
		name string
		rt   RunChecker
		run  RunSpec
	}{
		{"vz", &hull{}, RunSpec{Hypervisor: "vz"}},
		{"offline on macOS", &hull{}, RunSpec{Net: "none"}},
		{"offline on Linux", &hull{linux: true}, RunSpec{Net: "none"}},
		{"qemu on Linux", &hull{linux: true}, RunSpec{Hypervisor: "qemu"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tt.run.Egress.Divert.Stack = stack
			checkStackRefusal(t, tt.rt.CanRun(tt.run), CannotEnforce, "a target with no stack")
		})
	}
}

// A check gets its service's variables, and hull itself does not.
func TestAHealthCheckRunsInTheService(t *testing.T) {
	h := newStackHull(t, true, stackReport, "no response", "2")
	out, err := h.CheckService(ExecSpec{Name: "brig-s-db", Cmd: []string{"/bin/sh", "-c", "pg_isready -U $U"},
		Env: []Var{{Name: "LD_PRELOAD", Value: "/evil.so"}, {Name: "U", Value: "hunter2"}}, Timeout: 20 * time.Second})
	if err == nil || !strings.Contains(out, "out") || !strings.Contains(out, "no response") {
		t.Errorf("the check that failed: %q, %v", out, err)
	}
	if got := h.read(t, "argv"); got != "exec\n--env-fd\n3\nbrig-s-db\n--\n/bin/sh\n-c\npg_isready -U $U\n" {
		t.Errorf("the check ran as %q", got)
	}
	if got := h.read(t, "fd3"); got != "LD_PRELOAD=/evil.so\x00U=hunter2\x00" {
		t.Errorf("descriptor 3 held %q", got)
	}
	if env := h.read(t, "env"); strings.Contains(env, "evil") || strings.Contains(env, "hunter2") {
		t.Error("a variable of the service reached hull's own environment")
	}
	h = newStackHull(t, true, stackReport, "", "0")
	if _, err := h.CheckService(ExecSpec{Name: "brig-s-db", Cmd: []string{"true"}, Timeout: 20 * time.Second}); err != nil {
		t.Errorf("the check that passed: %v", err)
	}
}

func TestTheEndOfACheckIsKept(t *testing.T) {
	var out tail
	for range 1000 {
		_, _ = out.Write([]byte("0123456789"))
	}
	_, _ = out.Write([]byte("the reason"))
	if len(out) != maxCheckOutput || !strings.HasSuffix(string(out), "789the reason") {
		t.Errorf("%d bytes, ending %q", len(out), out[len(out)-20:])
	}
}

// The gateway makes the connection, and is asked for the service's address.
func TestProbeService(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	sock, err := stackSocket("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	net := stackLayout(testStack(), sock, 0)
	if err := h.ProbeService(net, "db", 5432); err == nil {
		t.Error("a service on a network that is down answers")
	}
	serveProbe(t, gatewayAPISocket(sock), "198.18.2.2:5432")
	if err := h.ProbeService(net, "db", 5432); err != nil {
		t.Error(err)
	}
	if err := h.ProbeService(net, "minio", 9000); err == nil || !strings.Contains(err.Error(), "refused by the guest") {
		t.Errorf("a port nothing listens on: %v", err)
	}
	if err := h.ProbeService(net, "nobody", 1); err == nil {
		t.Error("a service the stack does not have answers")
	}
}

// serveProbe is a gateway's API behind which only open answers.
func serveProbe(t *testing.T, sock, open string) {
	t.Helper()
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{ReadHeaderTimeout: time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/probe/tcp" || r.URL.Query().Get("addr") != open {
			http.Error(w, "refused by the guest", http.StatusServiceUnavailable)
		}
	})}
	go func() { _ = srv.Serve(l) }()
	t.Cleanup(func() { _ = srv.Close() })
}

// Only the caller that started the network knows that nothing is on it.
func TestAStackNetworkSaysWhetherItIsFresh(t *testing.T) {
	h := newStackHull(t, true, stackReport, "", "0")
	if !h.start(t, testStack()).Fresh {
		t.Error("the first start found a network")
	}
	if h.start(t, testStack()).Fresh {
		t.Error("the second start says it started the network")
	}
}

func TestTheRecordOfAStackIsItsOwnFile(t *testing.T) {
	scratchHome(t)
	seen := map[string]string{}
	for _, name := range []string{"brig-s", "brig-t", "nets", "nets.json", strings.Repeat("n", 200)} {
		path, err := StackRecord(name)
		if err != nil {
			t.Fatal(err)
		}
		if other, taken := seen[path]; taken {
			t.Errorf("%s and %s share %s", name, other, path)
		}
		seen[path] = name
	}
	alloc, err := stackNetworks()
	if err != nil {
		t.Fatal(err)
	}
	if name, taken := seen[alloc.path]; taken {
		t.Errorf("the record of %s is the file of the networks", name)
	}
}

func TestRefusedKVM(t *testing.T) {
	if !RefusedKVM("booting /urunc-boot/kernel with 512 MiB ...\nhvi: Permission denied (os error 13)\n") {
		t.Error("the boot that was refused is not recognised")
	}
	if RefusedKVM("postgres: could not open file: Permission denied\n") {
		t.Error("a service's own error is taken for it")
	}
}
