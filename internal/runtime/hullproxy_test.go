package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// proxyDouble is a macOS hull whose process sandbox runs under hull's init
// and joins a gateway as a proxy member (processInitReport). It logs every
// call. Its `network-gateway` stays up, with the socket it names in argv as a
// real gateway does, so startGateway records it and a release has a process
// to stop; listenWhenNamed answers on its --qemu-socket. `run` exits with
// what run.exit holds, and only a boot that worked leaves an instance for
// `inspect` and `ps` to report: a failed one is "instance not found", which is
// what releaseUnbooted reads as nothing to keep.
type proxyDouble struct {
	bin, dir string
}

func newProxyDouble(t *testing.T) *proxyDouble {
	t.Helper()
	scratchIsolatedDir(t)
	old := processSettle
	processSettle = 0
	t.Cleanup(func() { processSettle = old })
	dir := t.TempDir()
	d := &proxyDouble{bin: filepath.Join(dir, "hull"), dir: dir}
	d.set(t, "report", processInitReport+"\n")
	d.set(t, "run.exit", "0")
	script := "#!/bin/sh\n" +
		"D='" + dir + "'\n" +
		"echo \"$*\" >> \"$D/calls\"\n" +
		"case \"$1\" in\n" +
		"--version) echo 'hull v0.5.0 (abc1234, 2026-12-17, go1.26.11, darwin/arm64)'; exit 0;;\n" +
		"version) [ \"$2\" = --json ] && { cat \"$D/report\"; exit 0; }; exit 1;;\n" +
		"network-gateway)\n" +
		"    echo $$ > \"$D/gateway.pid\"\n" +
		"    prev=''; for a in \"$@\"; do [ \"$prev\" = --qemu-socket ] && echo \"$a\" > \"$D/gateway\"; prev=\"$a\"; done\n" +
		"    i=0; while [ $i -lt 300 ]; do sleep 0.1; i=$((i+1)); done; exit 0;;\n" +
		"run) e=$(cat \"$D/run.exit\"); [ \"$e\" = 0 ] && : > \"$D/booted\"; exit $e;;\n" +
		"inspect) [ -f \"$D/booted\" ] || { echo 'Error: instance not found' >&2; exit 1; }\n" +
		"    printf '{\"id\":\"%s\",\"isolation\":\"process\",\"logFile\":\"%s/log\",\"init\":\"hull\"," +
		"\"proxyAddr\":\"127.0.0.1:5000\",\"boundary\":{\"type\":\"process\",\"sharedKernel\":true," +
		"\"mechanism\":\"a host process under Seatbelt (sandbox-exec)\"}}\\n' \"$2\" \"$D\"; exit 0;;\n" +
		"ps) echo 'ID       STATUS   EXIT  PID   IP  CREATED               ISOLATION'\n" +
		"    [ -f \"$D/booted\" ] && echo 'brig-s   running  0     4242  -   2026-12-17T10:00:00Z  process'; exit 0;;\n" +
		"stop|rm) rm -f \"$D/booted\"; exit 0;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(d.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	forgetReport(t, d.bin)
	listenWhenNamed(t, filepath.Join(dir, "gateway"))
	// Registered after scratchIsolatedDir, so it runs before the gateway
	// directory goes: the double's gateway does not outlive the test.
	t.Cleanup(func() { shutDownGateway("brig-s") })
	return d
}

func (d *proxyDouble) set(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.dir, file), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// line is the first call that starts with verb and a space, or "".
func (d *proxyDouble) line(verb string) string {
	blob, _ := os.ReadFile(filepath.Join(d.dir, "calls"))
	for _, l := range strings.Split(string(blob), "\n") {
		if strings.HasPrefix(l, verb+" ") {
			return l
		}
	}
	return ""
}

// proxySpec is an isolated process run on macOS under a policy that allows
// one host, with the broker's loopback port.
func proxySpec() RunSpec {
	return RunSpec{Name: "brig-s", Image: "img", Digest: "sha256:abc", Net: "isolated",
		Isolation: IsolationModeProcess, LoopbackPorts: []int{4242},
		Egress: Egress{Default: "deny", Allow: []Rule{{Host: "api.anthropic.com"}}}}
}

// The command line of a proxy member: --net none, then the gateway's socket
// and no address on it, in every mode the hull's init selects. Without a
// socket the line is what it was.
func TestProcessRunArgsJoinTheGatewayAsAProxyMember(t *testing.T) {
	const sock = "/Users/x/.brig/sandbox-s.sock"
	for _, m := range processModes {
		caps := capsOf(t, m.mac, false)
		t.Setenv("HOME", "/Users/x")
		for _, execHost := range []string{"", "/opt/agent/bin/agent"} {
			spec := macProcessSpec()
			spec.ExecHost = execHost
			args, _, err := processRunArgs(spec, caps, sock)
			if err != nil {
				t.Fatalf("%s/%q: %v", m.name, execHost, err)
			}
			line := strings.Join(args, " ")
			if !strings.Contains(line, " --net none --gateway-sock "+sock+" ") {
				t.Errorf("%s/%q: the line does not join %s after --net none: %s", m.name, execHost, sock, line)
			}
			if strings.Contains(line, "--gateway-cidr") {
				t.Errorf("%s/%q: a proxy member was given an address: %s", m.name, execHost, line)
			}
			without, _, err := processRunArgs(spec, caps, "")
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Replace(line, " --gateway-sock "+sock, "", 1); got != strings.Join(without, " ") {
				t.Errorf("%s/%q: the socket changed more than itself:\n%s\n%s", m.name, execHost, got,
					strings.Join(without, " "))
			}
			if strings.Contains(strings.Join(without, " "), "--gateway-sock") {
				t.Errorf("%s/%q: a run with no gateway names one: %v", m.name, execHost, without)
			}
		}
	}
}

// A proxy member's rules sit on its own gateway, so a host or cidr allow
// rule is enforced, on the isolated posture and the offline one, and brig
// policy check answers as the run does.
func TestAProxyMemberEnforcesHostAndCIDRAllowRules(t *testing.T) {
	caps := capsOf(t, processInitReport, false)
	if !caps.Proxy {
		t.Fatalf("processInitReport reads %+v", caps)
	}
	d := newProcessDouble(t)
	d.set(t, "report", processInitReport+"\n")
	forgetReport(t, d.bin)
	h := &hull{bin: d.bin}
	// After the doubles, which give the test a scratch home of their own.
	t.Setenv("HOME", "/Users/x")
	for _, rule := range []Rule{{Host: "example.com"}, {CIDR: "10.0.0.0/8"}} {
		for _, net := range []string{"isolated", "none"} {
			spec := macProcessSpec()
			spec.Net = net
			spec.Egress = Egress{Default: "deny", Allow: []Rule{rule}}
			if err := processSupports(spec, caps); err != nil {
				t.Errorf("%+v on %s was refused: %v", rule, net, err)
			}
			if err := EgressServed(h, "", spec); err != nil {
				t.Errorf("policy check refuses %+v on %s: %v", rule, net, err)
			}
		}
	}
}

// Negative: a hull without run.processProxy, with or without its init, still
// refuses a host or cidr allow rule with Seatbelt's reason, and the record
// for Seatbelt alone is what it was.
func TestWithoutProcessProxyHostAndCIDRRulesAreStillRefused(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	for _, caps := range []ProcessCaps{{}, {Init: true}, capsOf(t, processReport, false)} {
		for _, rule := range []Rule{{Host: "example.com"}, {CIDR: "10.0.0.0/8"}} {
			for _, net := range []string{"isolated", "none"} {
				spec := RunSpec{Name: "s", Image: "img", Net: net, Isolation: IsolationModeProcess,
					Egress: Egress{Default: "deny", Allow: []Rule{rule}}}
				var ce *CapabilityError
				if err := processSupports(spec, caps); !errors.As(err, &ce) || ce.Path != macProcessPath ||
					ce.State != CannotEnforce || ce.Why != processEgressWhy {
					t.Errorf("%+v, %+v on %s: %v", caps, rule, net, err)
				}
			}
		}
	}
	spec := RunSpec{Name: "s", Image: "img", Net: "isolated", Isolation: IsolationModeProcess,
		Egress: Egress{Default: "deny", Allow: []Rule{{Host: "example.com"}}}}
	var ce *CapabilityError
	if err := EgressServed(h, "", spec); !errors.As(err, &ce) || ce.Path != macProcessPath {
		t.Errorf("policy check on a hull without the proxy: %v", err)
	}
	r := Answer(EgressPolicy, macProcessPath)
	if r.State != CannotEnforce || r.Why != processEgressWhy || r.Remedy != processEgressRemedy {
		t.Errorf("Seatbelt's record changed: %+v", r)
	}
}

// Negative: a proxy member joins a gateway of its own, so the shared network
// (named, or left to hull's default) and a published port are refused by
// name, with the proxy's words, and before any gateway starts or hull boots.
// A route at brig.internal is refused as before: routes reach the broker on
// its loopback port.
func TestAProxyMemberRefusesASharedNetworkAndAPublication(t *testing.T) {
	d := newProxyDouble(t)
	h := &hull{bin: d.bin}
	pub, err := ParsePublications([]string{"18080:80"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		edit func(*RunSpec)
		says string
	}{
		{"shared", func(s *RunSpec) { s.Net = "shared" }, "never the shared network"},
		{"default", func(s *RunSpec) { s.Net = "" }, "never the shared network"},
		{"publish", func(s *RunSpec) { s.Publish = pub }, processProxyNoAddress},
		{"brig.internal", func(s *RunSpec) { s.Egress.Divert.BrigInternal = true }, "loopback port"},
		{"divert", func(s *RunSpec) { s.Egress.Divert.Routes = []DivertRoute{{}} }, "loopback port"},
	} {
		spec := proxySpec()
		c.edit(&spec)
		err := h.Run(spec)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if strings.Contains(err.Error(), "has no IP network") || strings.Contains(err.Error(), processNoGateway) {
			t.Errorf("%s: the refusal of a proxy member says it has no network: %v", c.name, err)
		}
	}
	for _, verb := range []string{"network-gateway", "run", "inspect"} {
		if d.line(verb) != "" {
			t.Errorf("a refused run asked hull %s: %q", verb, d.line(verb))
		}
	}
	if _, ok := lookupSandboxNet("brig-s"); ok {
		t.Error("a refused run was assigned a network")
	}
}

// An isolated process run on a hull with the proxy starts a gateway of its
// own with the run's rules and hands hull its socket after --net none, with
// no address. A boot that fails gives the gateway and the /30 back.
func TestAMacOSProcessRunStartsItsOwnGatewayAndReleasesItOnAFailedBoot(t *testing.T) {
	t.Run("booted", func(t *testing.T) {
		d := newProxyDouble(t)
		if err := (&hull{bin: d.bin}).Run(proxySpec()); err != nil {
			t.Fatalf("an isolated proxy member did not boot: %v", err)
		}
		sock := mustSocket(t, "brig-s")
		start := d.line("network-gateway")
		for _, want := range []string{"--socket " + sock, "--egress-default deny",
			"--egress-allow host=api.anthropic.com"} {
			if !strings.Contains(start, want) {
				t.Errorf("the gateway was started without %q: %q", want, start)
			}
		}
		run := d.line("run")
		if !strings.Contains(run, " --net none --gateway-sock "+sock+" ") {
			t.Errorf("the boot does not join %s: %q", sock, run)
		}
		if strings.Contains(run, "--gateway-cidr") {
			t.Errorf("a proxy member was given an address: %q", run)
		}
		if _, ok := lookupSandboxNet("brig-s"); !ok {
			t.Error("the booted sandbox holds no network")
		}
		if pid, ok := gatewayPID(sock); !ok || !ownsGateway(pid, sock) {
			t.Errorf("the gateway was not recorded as running: %d %v", pid, ok)
		}
	})
	t.Run("failed", func(t *testing.T) {
		d := newProxyDouble(t)
		d.set(t, "run.exit", "1")
		if err := (&hull{bin: d.bin}).Run(proxySpec()); err == nil {
			t.Fatal("a failed boot was reported as up")
		}
		sock := mustSocket(t, "brig-s")
		blob, err := os.ReadFile(filepath.Join(d.dir, "gateway.pid"))
		if err != nil || d.line("run") == "" {
			t.Fatalf("the failed boot started no gateway, or never booted: %v", err)
		}
		pid, err := strconv.Atoi(strings.TrimSpace(string(blob)))
		if err != nil {
			t.Fatal(err)
		}
		waitGone(t, pid, sock)
		if _, ok := gatewayPID(sock); ok {
			t.Error("the gateway of a failed boot is still recorded")
		}
		if _, ok := lookupSandboxNet("brig-s"); ok {
			t.Error("the /30 of a failed boot was kept")
		}
	})
	t.Run("gateway refused", func(t *testing.T) {
		d := newProxyDouble(t)
		dir := filepath.Dir(mustSocket(t, "brig-s"))
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		err := (&hull{bin: d.bin}).Run(proxySpec())
		if err == nil || !strings.Contains(err.Error(), "which others may enter") {
			t.Fatalf("a gateway directory others may enter was not refused: %v", err)
		}
		if d.line("run") != "" {
			t.Error("the run went ahead without its gateway")
		}
		if _, ok := lookupSandboxNet("brig-s"); ok {
			t.Error("the /30 of a run whose gateway never started was kept")
		}
	})
}

// With the proxy, an offline run reaches no network and passes any rule: it
// joins no gateway and is assigned no network, and a gateway an earlier
// instance left under its name is stopped once it is up.
func TestAnOfflineProxyCapableRunJoinsNoGateway(t *testing.T) {
	d := newProxyDouble(t)
	h := &hull{bin: d.bin}
	sock := mustSocket(t, "brig-s")
	pid := fakeGateway(t, sock)
	writeGatewayRecord(sock, pid, "subnet=old")
	spec := proxySpec()
	spec.Net = "none"
	spec.Egress.Allow = append(spec.Egress.Allow, Rule{CIDR: "10.0.0.0/8"})
	if err := h.Run(spec); err != nil {
		t.Fatalf("an offline run with host rules was refused: %v", err)
	}
	if l := d.line("network-gateway"); l != "" {
		t.Errorf("an offline run started a gateway: %q", l)
	}
	run := d.line("run")
	if run == "" || strings.Contains(run, "--gateway-sock") || !strings.Contains(run, " --net none ") {
		t.Errorf("the offline boot: %q", run)
	}
	if _, ok := lookupSandboxNet("brig-s"); ok {
		t.Error("an offline run was assigned a network")
	}
	waitGone(t, pid, sock)
}

// A process record that names the gateway's proxy is a proxy member, which is
// on a network of its own; one that does not is offline.
func TestSandboxNetworkOfAProxyMemberIsIsolated(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	for _, c := range []struct{ extra, want string }{
		{`"init":"hull","proxyAddr":"127.0.0.1:5000","loopbackAddr":"127.0.0.1"`, "isolated"},
		{`"init":"hull"`, "none"},
		{"", "none"},
	} {
		d.set(t, "inspect.extra", c.extra)
		got, err := h.SandboxNetwork("brig-s")
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.extra, got, err, c.want)
		}
	}
}

// Negative: a proxy member is behind a gateway of its own, and a publication
// is refused before brig looks for it, by Publish and Unpublish alike, and is
// never recorded. A process sandbox with no proxy keeps its own refusal.
func TestPublishOnAProxyMemberIsRefusedBeforeTheGateway(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	isolatedGatewayUp(t, "brig-s")
	if _, _, err := sandboxGateway("brig-s"); err != nil {
		t.Fatalf("the gateway the refusal must come before is not up: %v", err)
	}
	p, err := ParsePublication("18080:80")
	if err != nil {
		t.Fatal(err)
	}
	d.set(t, "inspect.extra", `"init":"hull","proxyAddr":"127.0.0.1:5000"`)
	for verb, call := range map[string]func(string, Publication) error{"publish": h.Publish, "unpublish": h.Unpublish} {
		err := call("brig-s", p)
		if err == nil || !strings.Contains(err.Error(), processProxyNoAddress) {
			t.Errorf("%s on a proxy member: %v", verb, err)
		}
	}
	if got, _ := Publications("brig-s"); len(got) != 0 {
		t.Errorf("a refused publication was recorded: %v", got)
	}
	d.set(t, "inspect.extra", "")
	if err := h.Publish("brig-s", p); err == nil || !strings.Contains(err.Error(), processNoGateway) {
		t.Errorf("publish on a process sandbox with no proxy: %v", err)
	}
}

// The proxy member's path enforces the rules, and Seatbelt alone still
// cannot: two records, and the proxy's names the gateway and the proxy.
func TestTheProxyPathEnforcesEgressAndSeatbeltAloneDoesNot(t *testing.T) {
	proxy := Answer(EgressPolicy, macProcessProxyPath)
	if proxy.State != Enforced || !strings.Contains(proxy.Why, "HTTP proxy") ||
		!strings.Contains(proxy.Why, "Seatbelt denies every connection that skips the proxy") {
		t.Errorf("the proxy member's record: %+v", proxy)
	}
	if got := macProcessProxyPath.String(); got != "hull on seatbelt-proxy" {
		t.Errorf("the path prints %q", got)
	}
	alone := Answer(EgressPolicy, macProcessPath)
	if alone.State != CannotEnforce || alone.Why != processEgressWhy {
		t.Errorf("Seatbelt alone: %+v", alone)
	}
	spec := RunSpec{Net: "isolated", Egress: Egress{Default: "deny", Allow: []Rule{{Host: "example.com"}}}}
	if err := processEgress(spec, ProcessCaps{Init: true, Proxy: true}); err != nil {
		t.Errorf("processEgress with the proxy: %v", err)
	}
	if err := processEgress(spec, ProcessCaps{Init: true}); err == nil {
		t.Error("processEgress without the proxy passed a host rule")
	}
}

// A proxy member's network is its isolated gateway, compared as any isolated
// sandbox's is: the same rules are current, and changed ones are stale.
func TestAProxyMemberNetworkIsStaleWhenItsRulesChange(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	booted := Egress{Default: "deny", Allow: []Rule{{Host: "api.anthropic.com"}}}
	sock := mustSocket(t, "brig-s")
	index, err := sandboxNet("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sock)
	writeGatewayRecord(sock, fakeGateway(t, sock), gatewaySpec(index, booted))
	if h.NetworkStale("brig-s", "", "isolated", booted) {
		t.Error("the rules it booted with read as stale")
	}
	changed := Egress{Default: "deny", Allow: []Rule{{Host: "example.com"}}}
	if !h.NetworkStale("brig-s", "", "isolated", changed) {
		t.Error("changed rules read as current")
	}
	if !h.NetworkStale("brig-s", "", "isolated", Egress{}) {
		t.Error("a detached policy reads as current")
	}
}

func TestAProxyMemberWithNoEgressDefaultGetsADenyAllGateway(t *testing.T) {
	for name, in := range map[string]Egress{
		"none":        {},
		"routes only": {Divert: Divert{BrigInternal: true}},
	} {
		out := ProxyMemberEgress(in)
		if !out.Filtered() || out.Default != "deny" || len(out.Allow) != 0 {
			t.Errorf("%s: got %+v, want a deny-all gateway", name, out)
		}
	}
	keep := Egress{Default: "allow", Deny: []Rule{{Host: "x.com"}}}
	if got := ProxyMemberEgress(keep); got.Default != "allow" {
		t.Errorf("a policy with a default was changed: %+v", got)
	}
}

// The egress a proxy member's boot records on its gateway is the one wrap
// compares against: ProxyMemberEgress of what the run handed the runtime.
// Against the run's own egress, with no default, the gateway reads stale,
// and so does one under changed rules.
func TestAProxyMemberBootRecordsTheEgressItIsComparedAgainst(t *testing.T) {
	d := newProxyDouble(t)
	h := &hull{bin: d.bin}
	spec := proxySpec()
	spec.Egress = Egress{}
	if err := h.Run(spec); err != nil {
		t.Fatalf("a proxy member with no egress did not boot: %v", err)
	}
	if h.NetworkStale("brig-s", "", "isolated", ProxyMemberEgress(spec.Egress)) {
		t.Error("the gateway the boot started reads stale against ProxyMemberEgress of the run's egress")
	}
	if !h.NetworkStale("brig-s", "", "isolated", spec.Egress) {
		t.Error("the run's egress, with no default, reads as what the boot recorded")
	}
	changed := ProxyMemberEgress(Egress{Allow: []Rule{{Host: "example.com"}}})
	if !h.NetworkStale("brig-s", "", "isolated", changed) {
		t.Error("changed rules read as current")
	}
}

func TestAProxyMemberWithNoEgressDefaultIsNotStale(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	sock := mustSocket(t, "brig-s")
	index, err := sandboxNet("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sock)
	writeGatewayRecord(sock, fakeGateway(t, sock), gatewaySpec(index, ProxyMemberEgress(Egress{})))
	if h.NetworkStale("brig-s", "", "isolated", ProxyMemberEgress(Egress{})) {
		t.Error("a deny-all proxy member gateway reads as stale against its own egress")
	}
}

// A sandbox whose isolated gateway never starts gives back the /30 it was
// assigned for it, on the join every microVM and Linux process run takes.
func TestAFailedIsolatedJoinReleasesItsNetwork(t *testing.T) {
	d := newProxyDouble(t)
	dir := filepath.Dir(mustSocket(t, "brig-s"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	_, _, _, _, err := (&hull{bin: d.bin}).joinGateway("brig-s", "isolated", Egress{})
	if err == nil || !strings.Contains(err.Error(), "which others may enter") {
		t.Fatalf("a gateway directory others may enter was not refused: %v", err)
	}
	if _, ok := lookupSandboxNet("brig-s"); ok {
		t.Error("the /30 of a join whose gateway never started was kept")
	}
	if l := d.line("inspect"); l != "" {
		t.Errorf("giving the /30 back asked hull %q", l)
	}

	// A /30 an earlier boot assigned may hold an instance of the name, and
	// stays.
	index, err := sandboxNet("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err := (&hull{bin: d.bin}).joinGateway("brig-s", "isolated", Egress{}); err == nil {
		t.Fatal("the refused directory was taken")
	}
	if got, ok := lookupSandboxNet("brig-s"); !ok || got != index {
		t.Errorf("the /30 an earlier boot assigned went: %d %v", got, ok)
	}
}
