package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// orphanedIsolatedGateway leaves an isolated gateway up for name, recorded
// with a policy, in the gateway directory sharedGatewayAt set up. That is what
// a restart onto shared finds when the stop or removal of the policy-isolated
// instance before it failed and never released its gateway.
func orphanedIsolatedGateway(t *testing.T, name string) (int, string) {
	t.Helper()
	sock := mustSocket(t, name)
	index, err := sandboxNet(name)
	if err != nil {
		t.Fatal(err)
	}
	listenAt(t, sock)
	pid := fakeGateway(t, sock)
	writeGatewayRecord(sock, pid, gatewaySpec(index, Egress{Default: "deny", Allow: []Rule{{Host: "a.example"}}}))
	return pid, sock
}

// A sandbox booted on the shared network must not leave an isolated gateway
// answering under its name. NetworkStale reads that gateway as the posture of
// the guest that is up, so brig info would name `isolated` for a sandbox with
// no isolation at all, and nothing but `brig reset` would ever correct it.
func TestASharedBootStopsTheIsolatedGatewayLeftUnderItsName(t *testing.T) {
	const sandbox = "brig-claude-web"
	sharedGatewayAt(t, sandbox, 5)
	pid, sock := orphanedIsolatedGateway(t, sandbox)

	h := &hull{bin: stubRuntimeBin(t, "", 0)}
	if !h.NetworkStale(sandbox, "hvi", "shared", Egress{}) {
		t.Fatal("the leftover gateway does not read as isolated, so this test proves nothing")
	}
	if err := h.Run(RunSpec{Name: sandbox, Image: "img", Hypervisor: "hvi"}); err != nil {
		t.Fatalf("boot: %v", err)
	}
	waitGone(t, pid, sock)
	if h.NetworkStale(sandbox, "hvi", "shared", Egress{}) {
		t.Error("a sandbox booted shared still reads as isolated")
	}
}

// Released only once the boot has worked. A `hull run` that fails can be one
// refused because the old instance is still up under the name, after a `hull
// rm` that failed, and that guest is still behind the gateway.
//
// What keeps the gateway here is that hull did not say the name is free: this
// hull fails `hull inspect` too, with no "instance not found". The shared
// posture of the boot plays no part. A failed shared boot with no instance
// under the name stops the gateway; see
// TestAFailedSharedBootStopsAnIsolatedGatewayNothingIsBehind.
func TestAFailedSharedBootLeavesTheIsolatedGatewayUp(t *testing.T) {
	const sandbox = "brig-claude-web"
	sharedGatewayAt(t, sandbox, 5)
	pid, sock := orphanedIsolatedGateway(t, sandbox)

	h := &hull{bin: stubRuntimeBin(t, "Error: an instance named brig-claude-web exists", 1)}
	if err := h.Run(RunSpec{Name: sandbox, Image: "img", Hypervisor: "hvi"}); err == nil {
		t.Fatal("a runtime that exited non-zero must fail the boot")
	}
	if !ownsGateway(pid, sock) {
		t.Error("a failed boot stopped the gateway another guest may still be behind")
	}
	if _, err := os.Stat(gatewayPIDPath(sock)); err != nil {
		t.Errorf("a failed boot dropped the gateway's record: %v", err)
	}
}

// failingBootHull is a hull whose `hull run` fails, as one does when it
// cannot build the image's root filesystem. Its network-gateway is a real
// process on the socket, so a gateway left behind shows in the process table.
// `hull inspect` answers as hull does: the instance when held is true, and
// "instance not found" otherwise.
func failingBootHull(t *testing.T, held bool) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	inspect := "echo \"error: instance not found: $2\" >&2; exit 1"
	if held {
		inspect = "exit 0"
	}
	bin := filepath.Join(t.TempDir(), "hull")
	script := "#!/bin/sh\n" +
		"case \"$1\" in\n" +
		"network-gateway) BRIG_TEST_GATEWAY_HELPER=1 exec '" + self + "' -test.run='^TestGatewayHelperProcess$' -- \"$@\" ;;\n" +
		"inspect) " + inspect + " ;;\n" +
		"run) echo 'error: build read-only rootfs image: failed to create ext4 image' >&2; exit 1 ;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return bin
}

// A failed isolated boot on hull, with no instance left under the name.
// `brig rm` finds no sandbox and never reaches Remove, so the gateway the boot
// started, its records and its /30 had nothing else to give them back (#470).
func TestAFailedIsolatedBootStopsTheGatewayItStarted(t *testing.T) {
	for _, linux := range []bool{false, true} {
		t.Run(map[bool]string{false: "macOS", true: "Linux"}[linux], func(t *testing.T) {
			scratchIsolatedDir(t)
			spec := RunSpec{Name: "brig-codex-p3", Image: "img", Hypervisor: "hvi", Net: "isolated"}
			if linux {
				overlayHost(t)
				spec = linuxBootSpec()
				spec.Name, spec.Net = "brig-codex-p3", "isolated"
			}
			sock := mustSocket(t, spec.Name)
			t.Cleanup(func() { killGatewaysOn(sock) })
			h := &hull{bin: failingBootHull(t, false), linux: linux}

			if err := h.Run(spec); err == nil {
				t.Fatal("a `hull run` that exited non-zero must fail the boot")
			}
			if gws := gatewaysOn(t, sock); len(gws) != 0 {
				t.Errorf("the gateway of a boot that failed is still running: %q", gws)
			}
			for _, path := range []string{gatewayPIDPath(sock), gatewaySpecPath(sock), gatewayLogPath(sock)} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Errorf("%s outlived the boot that failed", path)
				}
			}
			if _, ok := lookupSandboxNet(spec.Name); ok {
				t.Error("the /30 of a sandbox that never booted is still assigned")
			}
		})
	}
}

// Negative: a `hull run` that fails while hull still holds an instance under
// the name, such as one refused because the old instance is there, keeps the
// gateway. That guest may still be behind it.
func TestAFailedIsolatedBootKeepsTheGatewayOfAnInstanceStillThere(t *testing.T) {
	scratchIsolatedDir(t)
	spec := RunSpec{Name: "brig-codex-p3", Image: "img", Hypervisor: "hvi", Net: "isolated"}
	sock := mustSocket(t, spec.Name)
	t.Cleanup(func() { killGatewaysOn(sock) })
	h := &hull{bin: failingBootHull(t, true)}

	if err := h.Run(spec); err == nil {
		t.Fatal("a `hull run` that exited non-zero must fail the boot")
	}
	if gws := gatewaysOn(t, sock); len(gws) != 1 {
		t.Errorf("want the gateway of the instance still there, got %q", gws)
	}
	if _, ok := lookupSandboxNet(spec.Name); !ok {
		t.Error("the /30 of an instance that still exists was given back")
	}
}

// An isolated gateway outlived an earlier instance whose stop or removal
// failed, and the next boot under the name is shared and fails, with no
// instance left. The boot gives the name's /30 back, so the gateway goes with
// it. Left up, it kept serving a /30 the next isolated sandbox could be
// assigned, which would then start a second gateway on the same network.
func TestAFailedSharedBootStopsAnIsolatedGatewayNothingIsBehind(t *testing.T) {
	for _, linux := range []bool{false, true} {
		t.Run(map[bool]string{false: "macOS", true: "Linux"}[linux], func(t *testing.T) {
			const sandbox = "brig-claude-web"
			sharedGatewayAt(t, sandbox, 5)
			pid, sock := orphanedIsolatedGateway(t, sandbox)
			spec := RunSpec{Name: sandbox, Image: "img", Hypervisor: "hvi"}
			if linux {
				overlayHost(t)
				spec = linuxBootSpec()
				spec.Name = sandbox
			}
			h := &hull{bin: failingBootHull(t, false), linux: linux}

			if err := h.Run(spec); err == nil {
				t.Fatal("a `hull run` that exited non-zero must fail the boot")
			}
			waitGone(t, pid, sock)
			if _, err := os.Stat(gatewayPIDPath(sock)); !os.IsNotExist(err) {
				t.Errorf("the record of the stopped gateway outlived the boot that failed: %v", err)
			}
			if _, ok := lookupSandboxNet(sandbox); ok {
				t.Error("the /30 of a sandbox with no instance is still assigned")
			}
		})
	}
}

// A boot can fail after the gateway is joined and before `hull run`: here the
// command line is refused, as it is for boot assets that cannot be fetched.
// No instance was created, so `brig rm` has nothing to act on, and the
// gateway, its records and the /30 had nothing else to give them back.
func TestAnIsolatedBootThatFailsBeforeHullRunStopsTheGateway(t *testing.T) {
	for _, linux := range []bool{false, true} {
		t.Run(map[bool]string{false: "macOS", true: "Linux"}[linux], func(t *testing.T) {
			scratchIsolatedDir(t)
			spec := RunSpec{Name: "brig-codex-p3", Image: "img", Hypervisor: "hvi", Net: "isolated"}
			if linux {
				overlayHost(t)
				spec = linuxBootSpec()
				spec.Name, spec.Net = "brig-codex-p3", "isolated"
			}
			// The runtime reads HOME for itself, so a stored secret cannot be
			// its value, and the command line is refused.
			spec.Env = append(spec.Env, Var{Name: "HOME", Value: "s3cret", Secret: true})
			sock := mustSocket(t, spec.Name)
			t.Cleanup(func() { killGatewaysOn(sock) })
			h := &hull{bin: failingBootHull(t, false), linux: linux}

			err := h.Run(spec)
			if err == nil || !strings.Contains(err.Error(), "cannot come from a stored secret") {
				t.Fatalf("want the command line refused before `hull run`, got %v", err)
			}
			if gws := gatewaysOn(t, sock); len(gws) != 0 {
				t.Errorf("the gateway of a boot that failed before `hull run` is still running: %q", gws)
			}
			for _, path := range []string{gatewayPIDPath(sock), gatewaySpecPath(sock), gatewayLogPath(sock)} {
				if _, err := os.Stat(path); !os.IsNotExist(err) {
					t.Errorf("%s outlived the boot that failed", path)
				}
			}
			if _, ok := lookupSandboxNet(spec.Name); ok {
				t.Error("the /30 of a sandbox that never booted is still assigned")
			}
		})
	}
}
