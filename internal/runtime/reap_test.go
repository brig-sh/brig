package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The record is the only handle anything has on a gateway process, so it is
// removed only once that process is confirmed gone. Removing it unconditionally
// was worse than leaving it: PruneNetworks sweeps by the .pid files, so a
// record dropped while its gateway still ran put that gateway beyond the reach
// of `brig reset`, of a later `brig stop` and of this function.
//
// What makes "gone" a fact rather than a request is the escalation. A gateway
// that ignores SIGTERM stands in for hull outliving the grace period; without
// the SIGKILL behind it, this would report success and leave it running.
func TestStopEscalatesWhenSigtermIsIgnored(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-stubborn")
	pid := spawnGateway(t, sock, "trap '' TERM\nsleep 60\n")
	writeGatewayRecord(sock, pid, gatewaySpec(0, Egress{}))

	if !stopGatewayAt(sock) {
		t.Fatal("a gateway that ignores SIGTERM was not stopped")
	}
	if ownsGateway(pid, sock) {
		t.Error("the process survived a stop that reported success")
	}
	if _, err := os.Stat(gatewayPIDPath(sock)); !os.IsNotExist(err) {
		t.Error("the record outlived the gateway it names")
	}
}

// A gateway that stops takes its records and its log with it. Nothing else
// removes the log, so ~/.brig would otherwise grow one file for every sandbox
// that was ever isolated and keep it for ever.
func TestStopClearsTheRecordsAndTheLog(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-tidy")
	pid := fakeGateway(t, sock)
	writeGatewayRecord(sock, pid, gatewaySpec(0, Egress{}))
	if err := os.WriteFile(gatewayLogPath(sock), []byte("boot noise\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	if !stopGatewayAt(sock) {
		t.Fatal("a stoppable gateway was not reported stopped")
	}
	for _, path := range []string{gatewayPIDPath(sock), gatewaySpecPath(sock), gatewayLogPath(sock)} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s outlived the gateway", path)
		}
	}
}

// A gateway that must be replaced has to be gone before the replacement is
// started. startGateway judges success on the socket answering, and a surviving
// old process answers it -- so the boot would run under the old rules while the
// new ones sat in the spec file beside it, which NetworkStale then reads as
// current and never corrects.
func TestReplacingAGatewayThatCannotBeStoppedIsRefused(t *testing.T) {
	scratchIsolatedDir(t)
	const name = "brig-live"
	sock := mustSocket(t, name)

	// Something is listening and it is not ours: no record, so shutDownGateway
	// has nothing to signal and the socket keeps answering.
	listenAt(t, sock)

	// A runtime that passes the probe, so the refusal under test is the one
	// for the gateway that stayed up, and not the probe's. A bare "hull" here
	// failed the probe wherever hull is not installed.
	bin := fakeHull(t, "OPTIONS:\n   --egress-default string   verdict\n")
	_, err := ensureIsolatedGateway(bin, macGatewayPath, name, 0, Egress{Default: "deny"})
	if err == nil {
		t.Fatal("a gateway that could not be replaced was reported ready")
	}
	if strings.Contains(err.Error(), "network-gateway --help") {
		t.Errorf("the boot stopped at the probe, before the replacement: %v", err)
	}
	if _, statErr := os.Stat(gatewaySpecPath(sock)); statErr == nil {
		t.Error("a spec was recorded for rules no running gateway received")
	}
}

// A gateway left running without its record is still stopped. The process
// listening on brig's own socket with that socket on its argv can only be the
// sandbox's gateway, and without this every later run of the sandbox was
// refused with a remedy, `brig stop`, that could not stop it either.
func TestStopFindsAGatewayWithoutItsRecord(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-orphan")
	pid := startHelperGateway(t, sock, false, false)

	if !stopGatewayAt(sock) {
		t.Fatal("a gateway with no record was not stopped")
	}
	if alive(pid) {
		t.Error("the gateway survived a stop that reported success")
	}
	if gatewayReachable(sock) {
		t.Error("the socket still answers after the stop")
	}
}

// Negative: with no record, only a listener that is a gateway on this socket
// is signalled. A gateway process that does not hold the socket is never
// found, and the listener here -- the test process itself -- is not a gateway,
// so the stop reports the socket still taken.
func TestStopWithoutARecordSignalsNoOtherProcess(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-bystander")
	other := fakeGateway(t, sock)
	listenAt(t, sock)

	if stopGatewayAt(sock) {
		t.Error("a socket held by something that is not a gateway was reported free")
	}
	if !alive(other) {
		t.Error("a gateway process that does not hold the socket was signalled")
	}
}

// The state #781 describes: a gateway with no record and no hull instance.
// `hull stop` answers "instance not found" and exits non-zero, and the gateway
// must still go. Config.Stop reads that failure as nothing running, so this
// stop was the only chance `brig stop` had to shut it down.
func TestStopWithNoInstanceStopsTheGateway(t *testing.T) {
	scratchIsolatedDir(t)
	const sandbox = "brig-no-instance"
	sock := mustSocket(t, sandbox)
	pid := startHelperGateway(t, sock, false, false)
	h := &hull{bin: stubRuntimeBin(t, "error: instance not found: "+sandbox, 1)}

	if err := h.Stop(sandbox); err == nil {
		t.Fatal("a `hull stop` that exited non-zero was reported as a stop")
	}
	waitGone(t, pid, sock)
	if gatewayReachable(sock) {
		t.Error("the socket still answers after a stop of a sandbox hull has no instance of")
	}
}

// Negative: any other failure of `hull stop` keeps the gateway. The sandbox
// may still be running behind it.
func TestStopThatFailsOtherwiseKeepsTheGateway(t *testing.T) {
	scratchIsolatedDir(t)
	const sandbox = "brig-stop-fails"
	sock := mustSocket(t, sandbox)
	t.Cleanup(func() { killGatewaysOn(sock) })
	pid := startHelperGateway(t, sock, false, false)
	h := &hull{bin: stubRuntimeBin(t, "error: timed out waiting for the VM to stop", 1)}

	if err := h.Stop(sandbox); err == nil {
		t.Fatal("a `hull stop` that exited non-zero was reported as a stop")
	}
	if !ownsGateway(pid, sock) || !gatewayReachable(sock) {
		t.Error("a failed stop took the gateway from a sandbox that may still be up")
	}
}

// A gateway that does not come up in time is stopped before the start gives up
// on it. Left running, it could come up later and serve the socket with no
// record beside it, which no stop could find.
func TestAGatewayThatMissesItsStartIsStopped(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-late")
	t.Cleanup(func() { killGatewaysOn(sock) })
	old := gatewayReadyTimeout
	gatewayReadyTimeout = 300 * time.Millisecond
	t.Cleanup(func() { gatewayReadyTimeout = old })
	// A gateway that never answers: the shell's argv reads as a gateway on
	// sock, and it only sleeps. Not exec: that would drop the argv the stop
	// matches on. The trap takes the sleep down with the shell.
	bin := filepath.Join(t.TempDir(), "hull")
	script := "#!/bin/sh\ntrap 'kill $! 2>/dev/null; exit 0' TERM\nsleep 60 &\nwait\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := startGateway(bin, sock, gatewaySubnet, gatewayAddr, Egress{}, gatewaySpec(0, Egress{})); err == nil {
		t.Fatal("a gateway that never answered was reported ready")
	}
	if gws := gatewaysOn(t, sock); len(gws) != 0 {
		t.Errorf("a failed start left a gateway behind: %q", gws)
	}
}

// A gateway that answers only after the start's deadline is taken, not
// stopped: a concurrent brig polling the same socket may already be using it.
// The poll interval outlasts the deadline, so the one poll inside the wait
// misses the gateway and only the final look can find it.
func TestAGatewayThatAnswersJustAfterItsStartIsKept(t *testing.T) {
	scratchIsolatedDir(t)
	sock := mustSocket(t, "brig-tardy")
	t.Cleanup(func() { killGatewaysOn(sock) })
	oldReady, oldPoll := gatewayReadyTimeout, gatewayPollInterval
	gatewayReadyTimeout, gatewayPollInterval = 300*time.Millisecond, 2*time.Second
	t.Cleanup(func() { gatewayReadyTimeout, gatewayPollInterval = oldReady, oldPoll })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// The shell's argv reads as a gateway on sock while it sleeps past the
	// deadline, and the exec keeps the pid and an argv that still does.
	bin := filepath.Join(t.TempDir(), "hull")
	script := "#!/bin/sh\nsleep 0.5\n" +
		"BRIG_TEST_GATEWAY_HELPER=1 exec '" + self + "' -test.run='^TestGatewayHelperProcess$' -- \"$@\"\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}

	if _, err := startGateway(bin, sock, gatewaySubnet, gatewayAddr, Egress{}, gatewaySpec(0, Egress{})); err != nil {
		t.Fatalf("a gateway that answered after the deadline was refused: %v", err)
	}
	if !gatewayReachable(sock) {
		t.Fatal("the gateway that answered late was stopped")
	}
	pid, ok := gatewayPID(sock)
	if !ok {
		t.Fatal("the gateway that answered late has no record")
	}
	if !ownsGateway(pid, sock) || !listensOn(pid, sock) {
		t.Errorf("the record names pid %d, which is not the gateway serving %s", pid, sock)
	}
}

// Negative: an isolated gateway that is replaced counts as stopped only once
// it no longer listens. Its argv goes before its sockets do. A stop that took
// the argv as the answer found the socket still accepting, and refused the
// boot as one whose old gateway could not be stopped.
func TestAnIsolatedGatewayThatIsSlowToExitIsStillReplaced(t *testing.T) {
	scratchIsolatedDir(t)
	const name = "brig-slow"
	sock := mustSocket(t, name)
	t.Cleanup(func() { killGatewaysOn(sock) })
	old := startSlowExitGateway(t, sock, true)
	writeGatewayRecord(sock, old, gatewaySpec(0, Egress{Default: "deny"}))
	bin, _ := fakeRuntime(t)

	if _, err := ensureIsolatedGateway(bin, macGatewayPath, name, 0, Egress{}); err != nil {
		t.Fatalf("replacing a gateway that was exiting failed: %v", err)
	}
	if got, want := recordedSpec(sock), gatewaySpec(0, Egress{}); got != want {
		t.Errorf("the record says %q, want %q", got, want)
	}
	if pid, ok := gatewayPID(sock); !ok || pid == old {
		t.Errorf("the record names pid %d (ok=%t), want the new gateway", pid, ok)
	}
	if gws := gatewaysOn(t, sock); len(gws) != 1 {
		t.Fatalf("want one gateway on the socket, got %q", gws)
	}
}

// Remove frees the sandbox's address and its /30 only when the removal
// succeeded. A `hull rm` that failed leaves a sandbox that may still be
// running, and putting its network back in the pool hands it to the next
// sandbox to boot -- two guests on one address, which is the failure the
// allocator exists to prevent.
func TestRemoveKeepsTheNetworkOfASandboxItCouldNotRemove(t *testing.T) {
	scratchIsolatedDir(t)
	const name = "brig-stuck"

	index, err := sandboxNet(name)
	if err != nil {
		t.Fatal(err)
	}
	cidr, err := gatewayCIDR(name)
	if err != nil {
		t.Fatal(err)
	}

	// A runtime binary that fails every verb, which is what `hull rm` refusing
	// to remove a running sandbox looks like from here.
	h := &hull{bin: filepath.Join(t.TempDir(), "not-a-runtime")}
	if err := h.Remove(name); err == nil {
		t.Fatal("the failing removal reported success")
	}

	if got, ok := lookupSandboxNet(name); !ok || got != index {
		t.Errorf("the network of a sandbox that was not removed was freed: %d (ok=%t), want %d",
			got, ok, index)
	}
	again, err := gatewayCIDR(name)
	if err != nil {
		t.Fatal(err)
	}
	if again != cidr {
		t.Errorf("the address moved after a failed removal: %s then %s", cidr, again)
	}
}
