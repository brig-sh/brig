package runtime

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// runLineOf is the `hull run` command the double was given, or "".
func runLineOf(d *hullDouble) string {
	for _, line := range strings.Split(d.calls(), "\n") {
		if strings.HasPrefix(line, "run ") {
			return line
		}
	}
	return ""
}

// vz joins hull's network gateway as hvi does, on the shared posture and on
// the isolated one: brig hands hull the gateway's socket and the guest's
// address, and hull hands vz-runner the datagram socket. A vz run that joined
// no gateway would be refused by a hull that networks vz only through it, and
// on an older hull would boot on Apple NAT, which no rule of brig's sees.
func TestVzJoinsTheGateway(t *testing.T) {
	const name = "brig-vz"
	for _, net := range []string{"shared", "isolated"} {
		t.Run(net, func(t *testing.T) {
			d := newHullDouble(t, egressHelp, "0")
			h := &hull{bin: d.bin}
			if err := h.Run(RunSpec{Name: name, Image: "img", Hypervisor: "vz", Net: net}); err != nil {
				t.Fatalf("run: %v", err)
			}
			line := runLineOf(d)
			for _, want := range []string{"--hypervisor vz", "--net shared"} {
				if !strings.Contains(line, want) {
					t.Errorf("the run line has no %q: %s", want, line)
				}
			}
			sock, cidr := gatewayOnLine(t, line)
			want, err := gatewaySocket()
			if net == "isolated" {
				want, err = isolatedSocket(name)
			}
			if err != nil {
				t.Fatal(err)
			}
			if sock != want {
				t.Errorf("vz joined %s, want %s", sock, want)
			}
			if net == "isolated" {
				index, ok := lookupSandboxNet(name)
				if !ok || cidr != sandboxCIDR(index) {
					t.Errorf("vz took %s, not the address on its own network", cidr)
				}
			}
		})
	}
}

// Negative: qemu takes its network from vmnet, so brig joins it to no gateway,
// and refuses what only a gateway can give it.
func TestQemuJoinsNoGateway(t *testing.T) {
	d := newHullDouble(t, egressHelp, "0")
	h := &hull{bin: d.bin}
	if err := h.Run(RunSpec{Name: "brig-q", Image: "img", Hypervisor: "qemu", Net: "shared"}); err != nil {
		t.Fatalf("run: %v", err)
	}
	if line := runLineOf(d); strings.Contains(line, "--gateway-sock") || strings.Contains(line, "--gateway-cidr") {
		t.Errorf("qemu was joined to a gateway: %s", line)
	}
	if d.called("network-gateway") {
		t.Errorf("a qemu boot started a gateway: %q", d.calls())
	}
	if err := supports(RunSpec{Name: "s", Net: "isolated"}, "qemu"); err == nil {
		t.Error("qemu took --network isolated")
	}
}

// A divert and brig.internal ride the gateway, which vz is behind as hvi is.
// Both are served on vz and refused on qemu, and the gateway brig starts for a
// vz run carries them.
func TestVzServesDivertsAndBrigInternal(t *testing.T) {
	scratchIsolatedDir(t)
	divert := Divert{Socket: "/b/divert/x.sock", BrigInternal: true,
		Routes: []DivertRoute{{Host: "api.anthropic.com", Port: 443, Mode: v1alpha1.ModeEndpoint}}}
	spec := RunSpec{Name: "s", Net: "isolated", Egress: Egress{Divert: divert}}
	if err := supports(spec, "vz"); err != nil {
		t.Errorf("vz refused a divert and brig.internal: %v", err)
	}
	if err := supports(spec, "qemu"); err == nil {
		t.Error("qemu took a divert")
	}

	h, d := newRoutingHullDouble(t, false, "0")
	if err := h.Run(RunSpec{Name: "brig-vz", Image: "img", Hypervisor: "vz", Net: "shared",
		Egress: Egress{Divert: divert}}); err != nil {
		t.Fatalf("run: %v", err)
	}
	var gateway string
	for _, line := range strings.Split(d.calls(), "\n") {
		if strings.HasPrefix(line, "network-gateway") && strings.Contains(line, "--qemu-socket") {
			gateway = line
		}
	}
	for _, want := range []string{"--divert api.anthropic.com:443=/b/divert/x.sock", "--host " + BrigInternalName + "="} {
		if !strings.Contains(gateway, want) {
			t.Errorf("the gateway of a vz run has no %q: %s", want, gateway)
		}
	}
	// A divert makes the network the sandbox's own, whatever was asked.
	isolated, err := isolatedSocket("brig-vz")
	if err != nil {
		t.Fatal(err)
	}
	if sock, _ := gatewayOnLine(t, runLineOf(d)); sock != isolated {
		t.Errorf("a vz run with a divert joined %s, not its own gateway %s", sock, isolated)
	}
}

// hull hands vz-runner the gateway as --net-fd 3, so its argv names no socket.
// The posture is read off brig's own records of the gateway it asked hull to
// join: an address on the shared network is shared, a network of the
// sandbox's own whose gateway recorded its spec is isolated. Anything else is
// unknown, never shared.
func TestHullSandboxNetworkReadsAVzGatewayFromBrigsRecords(t *testing.T) {
	const name = "brig-legacy"
	argv := []string{"vz-runner", "--kernel", "Image", "--net-fd", "3"}
	fixture, _ := json.Marshal(map[string]any{"id": name, "status": "running", "backend": "vz", "cmdLine": argv})
	inspect := func(t *testing.T) (string, error) {
		t.Helper()
		return (&hull{bin: networkInspectFixture(t, string(fixture), "", 0, "", 0)}).SandboxNetwork(name)
	}

	t.Run("shared", func(t *testing.T) {
		scratchIsolatedDir(t)
		if _, err := gatewayCIDR(name); err != nil {
			t.Fatal(err)
		}
		if got, err := inspect(t); got != "shared" || err != nil {
			t.Errorf("SandboxNetwork = %q, %v; want shared", got, err)
		}
	})
	t.Run("isolated", func(t *testing.T) {
		scratchIsolatedDir(t)
		isolatedGatewayUp(t, name)
		if got, err := inspect(t); got != "isolated" || err != nil {
			t.Errorf("SandboxNetwork = %q, %v; want isolated", got, err)
		}
	})
	for _, tt := range []struct {
		name  string
		setup func(t *testing.T)
	}{
		{"no record", func(t *testing.T) {}},
		{"both records", func(t *testing.T) {
			isolatedGatewayUp(t, name)
			if _, err := gatewayCIDR(name); err != nil {
				t.Fatal(err)
			}
		}},
		{"its own network, with no gateway spec", func(t *testing.T) {
			if _, err := sandboxNet(name); err != nil {
				t.Fatal(err)
			}
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			scratchIsolatedDir(t)
			tt.setup(t)
			if got, err := inspect(t); got != "" || err == nil {
				t.Errorf("SandboxNetwork = %q, %v; want unknown with an error", got, err)
			}
		})
	}
	// A descriptor and no network at once is no configuration hull writes.
	t.Run("--net-fd with --no-net", func(t *testing.T) {
		scratchIsolatedDir(t)
		if _, err := gatewayCIDR(name); err != nil {
			t.Fatal(err)
		}
		both, _ := json.Marshal(map[string]any{"id": name, "backend": "vz",
			"cmdLine": append(append([]string(nil), argv...), "--no-net")})
		h := &hull{bin: networkInspectFixture(t, string(both), "", 0, "", 0)}
		if got, err := h.SandboxNetwork(name); got != "" || err == nil {
			t.Errorf("SandboxNetwork = %q, %v; want unknown with an error", got, err)
		}
	})
}

// Negative, for the network of every shared vz sandbox: no process names the
// shared gateway's socket for a vz guest, so the process table alone would
// read the gateway as unused and `brig rm --all` would stop it under the
// guest. The macOS hull keeps a gateway that lists a guest, and one whose
// answer fails, and stops one that lists none.
func TestMacOSHullKeepsTheSharedGatewayAVzGuestIsOn(t *testing.T) {
	for _, c := range []struct {
		name string
		env  []string
		keep bool
	}{
		{"a guest is listed", []string{`BRIG_TEST_GATEWAY_MEMBERS=[{"transport":"vz","joinedAt":"2026-12-16T12:00:00Z"}]`}, true},
		{"/members fails", []string{"BRIG_TEST_GATEWAY_MEMBERS=[]", "BRIG_TEST_GATEWAY_MEMBERS_STATUS=503"}, true},
		{"no guest is listed", []string{"BRIG_TEST_GATEWAY_MEMBERS=[]"}, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			sock := scratchSharedGateway(t)
			pid := runHelperGateway(t, sock, true, c.env...)
			stopped := (&hull{bin: "hull"}).PruneSharedNetwork()
			if c.keep {
				if stopped || !ownsGateway(pid, sock) {
					t.Error("the shared gateway was stopped under a guest that may be on it")
				}
				return
			}
			if !stopped || !gatewayGone(pid, sock) {
				t.Error("the shared gateway was kept with no guest on it")
			}
		})
	}
}
