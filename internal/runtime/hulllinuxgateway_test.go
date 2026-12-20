package runtime

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// argvLogHull is a hull on Linux that records each command line it is run
// with, one per line, and does nothing else. Every gateway a test needs is up
// before the run, so the only call is `hull run`.
func argvLogHull(t *testing.T) (*hull, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "argv.log")
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nprintf '%s\\n' \"$*\" >> "+log+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	return &hull{bin: bin, linux: true}, log
}

// isolatedGatewayUp leaves a gateway answering for name on its own network,
// recorded as serving it with no rules, which is the one ensureIsolatedGateway
// reuses rather than starts.
func isolatedGatewayUp(t *testing.T, name string) string {
	t.Helper()
	sock := mustSocket(t, name)
	index, err := sandboxNet(name)
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sock)
	writeGatewayRecord(sock, fakeGateway(t, sock), gatewaySpec(index, Egress{}))
	return sock
}

// The gateway a `hull run` line names, and the address it takes on it.
func gatewayOnLine(t *testing.T, line string) (sock, cidr string) {
	t.Helper()
	f := strings.Fields(line)
	for i := 0; i+1 < len(f); i++ {
		switch f[i] {
		case "--gateway-sock":
			sock = f[i+1]
		case "--gateway-cidr":
			cidr = f[i+1]
		}
	}
	if sock == "" || cidr == "" {
		t.Fatalf("the run line joins no gateway: %s", line)
	}
	return sock, cidr
}

// Negative, for the network promise: two isolated sandboxes on hull on Linux
// are each on a gateway of their own, on networks of their own, and neither
// is on the shared gateway. On hull's CNI bridge, where they were before,
// one reached the other's listener and could answer ARP for it.
func TestTwoIsolatedSandboxesOnLinuxHullShareNoGateway(t *testing.T) {
	overlayHost(t)
	scratchIsolatedDir(t)
	shared, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	h, log := argvLogHull(t)
	want := map[string]string{}
	for _, name := range []string{"brig-a", "brig-b"} {
		want[name] = isolatedGatewayUp(t, name)
		spec := linuxBootSpec()
		spec.Name, spec.Net = name, "isolated"
		if err := h.Run(spec); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
	blob, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	calls := strings.Split(strings.TrimSpace(string(blob)), "\n")
	if len(calls) != 2 {
		t.Fatalf("hull was run %d times, want twice: %q", len(calls), calls)
	}
	cidrs := map[string]bool{}
	for i, name := range []string{"brig-a", "brig-b"} {
		if !strings.HasPrefix(calls[i], "run --detach --name "+name+" --net shared ") {
			t.Errorf("%s was run as: %s", name, calls[i])
		}
		sock, cidr := gatewayOnLine(t, calls[i])
		if sock != want[name] {
			t.Errorf("%s joined %s, want its own gateway %s", name, sock, want[name])
		}
		if sock == shared {
			t.Errorf("%s, isolated, joined the shared gateway", name)
		}
		cidrs[cidr] = true
	}
	if len(cidrs) != 2 {
		t.Errorf("the two isolated sandboxes took addresses on one network: %v", cidrs)
	}
}

// Negative: `brig rm --all` never stops a shared gateway on hull on Linux
// that it cannot ask for its guests while hull lists an instance on it, or
// cannot say whether one is. It cannot ask a gateway from a hull older than
// GET /members, nor one whose API socket is gone, and the process table does
// not show the guests there (see PruneSharedNetwork). hull's instances are
// then all that stands between the prune and the network of every shared
// sandbox still running.
func TestLinuxHullNeverStopsASharedGatewayItCannotAsk(t *testing.T) {
	for _, c := range []struct {
		name string
		api  bool
		env  []string
	}{
		{"no /members", true, nil},
		{"no API socket", true, []string{"BRIG_TEST_GATEWAY_DEAF=1"}},
		{"started without --api", false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := scratchSharedGateway(t)
			pid := runHelperGateway(t, sock, c.api, c.env...)
			for why, h := range map[string]*hull{
				"an instance is running on it": instancesHull(t, []string{"brig-a running"},
					map[string]string{"brig-a": inspectRecord("brig-a", "gateway", sock)}),
				"hull cannot list its instances": instancesHull(t, nil, nil),
			} {
				if h.PruneSharedNetwork() {
					t.Errorf("%s: PruneSharedNetwork reported the shared gateway stopped", why)
				}
				if !ownsGateway(pid, sock) || !gatewayReachable(sock) {
					t.Fatalf("%s: the shared gateway was stopped under the guests it may still serve", why)
				}
			}
		})
	}
}

// `brig rm --all` on hull on Linux stops a shared gateway that will never
// list its guests once hull lists no instance on it: one from a hull older
// than GET /members, and one whose API socket is gone. Kept, it was there for
// good, since a boot there reuses any gateway that answers, and a run that
// publishes through it was refused with no remedy that worked.
func TestLinuxHullStopsASharedGatewayThatCannotListItsGuests(t *testing.T) {
	for _, c := range []struct {
		name string
		api  bool
		env  []string
	}{
		{"no /members", true, nil},
		{"no API socket", true, []string{"BRIG_TEST_GATEWAY_DEAF=1"}},
		{"started without --api", false, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := scratchSharedGateway(t)
			pid := runHelperGateway(t, sock, c.api, c.env...)
			if !noInstancesHull(t).PruneSharedNetwork() {
				t.Error("PruneSharedNetwork kept a shared gateway hull lists no instance on")
			}
			if !gatewayGone(pid, sock) {
				t.Error("the shared gateway is still up")
			}
		})
	}
}

// Negative, for the same reason: a boot on hull on Linux reuses an old shared
// gateway it cannot see guests on, rather than stopping it as one nothing is
// on, which the macOS hull does.
func TestALinuxHullBootKeepsAnOldSharedGateway(t *testing.T) {
	sock := scratchSharedGateway(t)
	old := startHelperGateway(t, sock, false, false)
	bin, _ := fakeRuntime(t)
	got, release, err := ensureSharedGateway(bin, false)
	if err != nil {
		t.Fatal(err)
	}
	release()
	if got != sock || !ownsGateway(old, sock) {
		t.Errorf("the old shared gateway was not kept: %s, still up %v", got, ownsGateway(old, sock))
	}
}

// hull on Linux puts a networked sandbox on a gateway whatever BRIG_HYPERVISOR
// says, so a sandbox whose isolated gateway is up reads as isolated with no
// hypervisor named, and as stale when shared is asked for. The macOS hull
// with no hypervisor is on vz, where there is no gateway to compare.
func TestLinuxHullNetworkStaleWhateverTheHypervisor(t *testing.T) {
	scratchIsolatedDir(t)
	isolatedGatewayUp(t, "brig-s")
	for _, hv := range []string{"", "vz", "hvi"} {
		if linuxHull().NetworkStale("brig-s", hv, "isolated", Egress{}) {
			t.Errorf("%q: an isolated sandbox on its own gateway reads as stale", hv)
		}
		if !linuxHull().NetworkStale("brig-s", hv, "shared", Egress{}) {
			t.Errorf("%q: a sandbox on its own gateway reads as shared", hv)
		}
	}
	if (&hull{bin: "hull"}).NetworkStale("brig-s", "vz", "shared", Egress{}) {
		t.Error("the macOS hull on vz compared a gateway it does not use")
	}
}

// hull on Linux prints the gateway's control socket for a sandbox on one. The
// sandbox's own gateway, recorded as serving it, is isolated; the shared one is
// shared. A sandbox gateway with no record could be either, and so is unknown.
func TestLinuxHullSandboxNetworkReadsTheGatewaySocket(t *testing.T) {
	const name = "brig-legacy"
	scratchIsolatedDir(t)
	shared, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	own := isolatedGatewayUp(t, name)
	unrecorded := mustSocket(t, "brig-other")
	record := func(sock string) string {
		fixture, _ := json.Marshal(map[string]any{"id": name, "status": "running", "cmdLine": nil,
			"network": "gateway", "gatewaySocket": sock})
		return string(fixture)
	}
	for _, tt := range []struct{ name, sock, want string }{
		{"its own gateway", own, "isolated"},
		{"the shared gateway", shared, "shared"},
		{"a sandbox gateway with no record", unrecorded, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := &hull{bin: networkInspectFixture(t, record(tt.sock), "", 0, "", 0), linux: true}
			got, err := h.SandboxNetwork(name)
			if got != tt.want || (err != nil) != (tt.want == "") {
				t.Fatalf("SandboxNetwork = %q, %v; want %q", got, err, tt.want)
			}
		})
	}
}

// brig policy check asks through EgressServed, and answers as the run does:
// an egress-only policy is served on hull on Linux on hvi, from its own row,
// and refused as unenforced on any other monitor. The macOS rows answer as
// before.
func TestEgressServedOnHullOnLinuxOnlyOnHvi(t *testing.T) {
	spec := RunSpec{Net: "isolated", Egress: Egress{Default: "deny"}}
	for _, hv := range []string{"", "hvi", "vz"} {
		if err := EgressServed(linuxHull(), hv, spec); err != nil {
			t.Errorf("%q: an egress policy was refused on hull on Linux: %v", hv, err)
		}
		if got := RoutePath(linuxHull(), hv); got != linuxHullPath {
			t.Errorf("%q: brig policy check reads %s, not %s", hv, got, linuxHullPath)
		}
	}
	for _, hv := range []string{"qemu", "cloud-hypervisor"} {
		var ce *CapabilityError
		if err := EgressServed(linuxHull(), hv, spec); !errors.As(err, &ce) || ce.Path != linuxHullPath {
			t.Errorf("%q: an egress policy was not refused on %s: %v", hv, linuxHullPath, err)
		}
	}
	if err := EgressServed(&hull{bin: "hull"}, "hvi", spec); err != nil {
		t.Errorf("the macOS hull on hvi: %v", err)
	}
	var refusal *CapabilityError
	if err := EgressServed(&hull{bin: "hull"}, "vz", spec); !errors.As(err, &refusal) {
		t.Errorf("the macOS hull on vz: %v, want a capability refusal", err)
	}
	if err := EgressServed(&hull{bin: "hull"}, "hvi", spec); err != nil {
		t.Errorf("the macOS hull on hvi: %v", err)
	}
	// Route mode is served on hull on Linux.
	if err := RequireRouteMode(v1alpha1.ModeEndpoint, linuxHullPath); err != nil {
		t.Errorf("route mode on hull on Linux: %v", err)
	}
}

// bootedOn reports whether the double was asked to boot a guest, which is a
// `hull run` line. Other lines merely contain the word.
func bootedOn(d *hullDouble) bool {
	return strings.Contains("\n"+d.calls(), "\nrun ")
}

// Negative, for the network promise: a policy-bound sandbox on hull on Linux
// is on a gateway of its own that holds the rules, as on hvi. The gateway was
// asked whether it takes the rules before the boot, and BRIG_HYPERVISOR does
// not change any of it, since the guest boots on urunc whatever it says.
func TestLinuxHullBootsAPolicyOnItsOwnGateway(t *testing.T) {
	for _, hv := range []string{"", "vz", "hvi"} {
		t.Run("hypervisor="+hv, func(t *testing.T) {
			h, d := newLinuxHullDouble(t, egressHelp, "0")
			shared, err := gatewaySocket()
			if err != nil {
				t.Fatal(err)
			}
			spec := linuxBootSpec()
			spec.Net, spec.Hypervisor = "shared", hv
			spec.Egress = Egress{Default: "deny", Allow: []Rule{{Host: "api.anthropic.com"}}}
			if err := h.Run(spec); err != nil {
				t.Fatalf("a policy on hull on Linux did not boot: %v", err)
			}
			if !bootedOn(d) {
				t.Fatalf("hull was never asked to boot: %s", d.calls())
			}
			for _, want := range []string{"version --json", "network-gateway --help"} {
				if !d.called(want) {
					t.Errorf("the gateway was not asked %q before the boot: %s", want, d.calls())
				}
			}
			var start, run string
			for _, line := range strings.Split(strings.TrimSpace(d.calls()), "\n") {
				switch {
				case strings.HasPrefix(line, "network-gateway ") && !strings.Contains(line, "--help"):
					start = line
				case strings.HasPrefix(line, "run "):
					run = line
				}
			}
			for _, want := range []string{"--egress-default deny", "--egress-allow host=api.anthropic.com"} {
				if !strings.Contains(start, want) {
					t.Errorf("the gateway was started without %q: %q", want, start)
				}
			}
			sock, _ := gatewayOnLine(t, run)
			if sock == shared {
				t.Errorf("a policy-bound sandbox joined the shared gateway %s", sock)
			}
			if !strings.HasPrefix(filepath.Base(sock), "sandbox-") || !strings.HasSuffix(sock, ".sock") {
				t.Errorf("the sandbox joined %s, want a gateway of its own (sandbox-*.sock)", sock)
			}
		})
	}
}

// The refusal hull on Linux gives for a gateway that cannot publish names a
// remedy that works there, per cause and per posture. A gateway from a hull
// without /forwards needs hull upgraded and the gateway stopped, since the
// upgrade leaves it running. A shared gateway is stopped by `brig rm --all`,
// and a sandbox's own gateway by `brig stop` or by its pid. An error of
// another kind is returned as it came.
func TestTheLinuxRefusalOfAGatewayThatCannotPublishNamesWhatWorks(t *testing.T) {
	scratchSharedGateway(t)
	shared, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	own := mustSocket(t, "brig-s")
	tooOld := errors.Join(errors.New("wrapped"), ErrNoForwardAPI)
	noSocket := &os.PathError{Op: "dial", Path: "gw.api", Err: syscall.ECONNREFUSED}
	for _, c := range []struct {
		name  string
		err   error
		sock  string
		want  []string
		never []string
	}{
		{"shared, no /forwards", tooOld, shared,
			[]string{"cannot publish a port", "Upgrade hull", "outlives the upgrade", "`brig rm --all`"},
			[]string{"`brig stop", "Upgrade the runtime"}},
		{"shared, no API socket", noSocket, shared,
			[]string{"has no socket", "`brig rm --all`", "does not replace it"},
			[]string{"Upgrade", "older brig", "`brig stop"}},
		{"isolated, no /forwards", tooOld, own,
			[]string{"Upgrade hull", "`brig stop` of it", gatewayPIDPath(own), "`brig run --publish`"},
			[]string{"`brig rm --all`", "shared gateway"}},
		{"isolated, no API socket", noSocket, own,
			[]string{"this sandbox's own gateway", "`brig stop` of it", gatewayPIDPath(own)},
			[]string{"Upgrade", "older brig", "shared gateway"}},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := linuxUnpublishable(c.err, c.sock)
			if !errors.Is(got, c.err) {
				t.Errorf("the gateway's error was lost: %v", got)
			}
			for _, want := range c.want {
				if !strings.Contains(got.Error(), want) {
					t.Errorf("the refusal does not say %q: %s", want, got)
				}
			}
			for _, not := range c.never {
				if strings.Contains(got.Error(), not) {
					t.Errorf("the refusal says %q: %s", not, got)
				}
			}
		})
	}
	other := errors.New("something else")
	if got := linuxUnpublishable(other, shared); got != other {
		t.Errorf("an unrelated error was rewritten: %v", got)
	}
}

// helperHull is a hull on Linux that logs every call, as newHullDouble does,
// and whose network-gateway is a real gateway: TestGatewayHelperProcess, on
// the sockets brig names. A gateway brig starts or stops through it is then a
// process in the table, which is what brig reads and signals. Its help lists
// the rules and the diverts. verbs replaces the shell a verb runs; the
// defaults are a gateway that comes up, `hull inspect` saying "instance not
// found", and every other verb exiting 0 having said nothing.
func helperHull(t *testing.T, verbs map[string]string) (*hull, *hullDouble) {
	t.Helper()
	overlayHost(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	body := map[string]string{
		"network-gateway": "BRIG_TEST_GATEWAY_HELPER=1 exec '" + self + "' -test.run='^TestGatewayHelperProcess$' -- \"$@\"",
		"inspect":         "echo \"error: instance not found: $2\" >&2; exit 1",
	}
	for verb, sh := range verbs {
		body[verb] = sh
	}
	dir := t.TempDir()
	d := &hullDouble{bin: filepath.Join(dir, "hull"), log: filepath.Join(dir, "calls")}
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> '" + d.log + "'\n" +
		"case \"$1\" in\n" +
		"network-gateway)\n" + helpCase(routingHelp, "0") + "  " + body["network-gateway"] + " ;;\n"
	for _, verb := range []string{"inspect", "ps", "run", "stop", "rm"} {
		if sh, ok := body[verb]; ok {
			script += verb + ") " + sh + " ;;\n"
		}
	}
	script += "esac\nexit 0\n"
	if err := os.WriteFile(d.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return &hull{bin: d.bin, linux: true}, d
}

var testDivert = Divert{Routes: []DivertRoute{{Host: "api.anthropic.com", Port: 443}, {Host: "example.com", Port: 8443}},
	Socket: "/run/user/1000/brig/broker/brig-s.sock"}

// A divert added since the boot needs a boot on hull on Linux too: the gateway
// that serves the sandbox was started without it, so the guest's connections
// to the route are not sent to the broker. So is a divert in place of the
// policy the gateway was started with.
func TestLinuxHullNetworkStaleSeesTheDivert(t *testing.T) {
	scratchIsolatedDir(t)
	const name = "brig-s"
	h := linuxHull()
	policy := Egress{Default: "deny"}
	index, err := sandboxNet(name)
	if err != nil {
		t.Fatal(err)
	}
	sock := mustSocket(t, name)
	listenAt(t, sock)
	writeGatewayRecord(sock, fakeGateway(t, sock), gatewaySpec(index, policy))
	if h.NetworkStale(name, "", "isolated", policy) {
		t.Fatal("the gateway serving the policy it was started with reads stale, so this test proves nothing")
	}
	with := policy
	with.Divert = testDivert
	for what, e := range map[string]Egress{"added since the boot": with, "in place of the policy": {Divert: testDivert}} {
		if gatewaySpec(index, e) == gatewaySpec(index, policy) {
			t.Errorf("a divert %s leaves the gateway spec as it was: %q", what, gatewaySpec(index, e))
		}
		if !h.NetworkStale(name, "", "isolated", e) {
			t.Errorf("a divert %s does not read stale", what)
		}
	}
}

// planted is the gateway plantLiveGateway leaves.
type planted struct {
	sock, spec string
	pid        int
}

// plantLiveGateway leaves name up on a gateway of its own that holds e: a real
// gateway process, recorded as serving that spec, as a boot of name left it.
func plantLiveGateway(t *testing.T, name string, e Egress) planted {
	t.Helper()
	sock := mustSocket(t, name)
	t.Cleanup(func() { killGatewaysOn(sock) })
	index, err := sandboxNet(name)
	if err != nil {
		t.Fatal(err)
	}
	pid := startHelperGateway(t, sock, true, false)
	spec := gatewaySpec(index, e)
	writeGatewayRecord(sock, pid, spec)
	return planted{sock: sock, spec: spec, pid: pid}
}

// kept reports what is missing of the gateway g, or "" when it still runs
// and its record still names it and what it serves.
func (g planted) kept() string {
	if !ownsGateway(g.pid, g.sock) || !gatewayReachable(g.sock) {
		return "the gateway was stopped"
	}
	if pid, ok := gatewayPID(g.sock); !ok || pid != g.pid {
		return "the record no longer names the gateway"
	}
	if got := recordedSpec(g.sock); got != g.spec {
		return "the record says " + strconv.Quote(got) + ", not what the gateway serves"
	}
	return ""
}

// liveHull answers as hull does for name while it runs: `hull ps` lists it as
// running and `hull inspect` finds it. Each of verbs fails as hull does when
// the instance cannot be acted on.
func liveHull(t *testing.T, name string, verbs ...string) (*hull, *hullDouble) {
	t.Helper()
	sh := map[string]string{
		"ps":      "echo 'NAME STATE'; echo '" + name + " running'",
		"inspect": "exit 0",
	}
	for _, verb := range verbs {
		sh[verb] = "echo 'error: instance " + name + " is running' >&2; exit 1"
	}
	return helperHull(t, sh)
}

// Negative, for the network promise: while a sandbox runs on hull on Linux,
// the gateway of its own is all that filters it. A stop or a remove that
// failed leaves it running, and its gateway and the gateway's record stay.
func TestALinuxHullFailedStopOrRemoveKeepsTheGateway(t *testing.T) {
	for _, verb := range []string{"stop", "rm"} {
		t.Run(verb, func(t *testing.T) {
			scratchIsolatedDir(t)
			g := plantLiveGateway(t, "brig-live", Egress{Default: "deny", Allow: []Rule{{Host: "a.example"}}})
			h, d := liveHull(t, "brig-live", verb)
			var err error
			if verb == "stop" {
				err = h.Stop("brig-live")
			} else {
				err = h.Remove("brig-live")
			}
			if err == nil {
				t.Fatalf("a %s hull refused reported success", verb)
			}
			if !d.called(verb + " brig-live") {
				t.Fatalf("hull was never asked to %s: %q", verb, d.calls())
			}
			if what := g.kept(); what != "" {
				t.Errorf("a failed %s of a running sandbox: %s", verb, what)
			}
		})
	}
}

// Another brig can boot the sandbox between wrap's look and this run. hull on
// Linux refuses the name while the instance holds it, and the run, under the
// policy the sandbox is up with, must take nothing from it: not its gateway,
// not the gateway's record. Nor may it report success.
func TestALinuxHullBootLeavesARunningSandboxAlone(t *testing.T) {
	scratchIsolatedDir(t)
	live := Egress{Default: "deny", Allow: []Rule{{Host: "a.example"}}}
	g := plantLiveGateway(t, "brig-live", live)
	h, d := liveHull(t, "brig-live", "run")
	spec := linuxBootSpec()
	spec.Name, spec.Net, spec.Egress = "brig-live", "isolated", live
	if err := h.Run(spec); err == nil {
		t.Errorf("a boot over a running sandbox reported success: %q", d.calls())
	}
	if !bootedOn(d) {
		t.Fatalf("hull was never asked to boot, so its refusal of the name was not met: %q", d.calls())
	}
	if what := g.kept(); what != "" {
		t.Errorf("the boot over a running sandbox: %s; calls: %q", what, d.calls())
	}
}
