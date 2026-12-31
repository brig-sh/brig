package wrap

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/verify"
)

// bootOn runs the profile's default session on a fake runtime of kind, with
// the guest home brig creates, and returns the run and its runtime.
func bootOn(t *testing.T, p profile.Profile, kind string) (*Config, *networkDefaultRuntime, error) {
	t.Helper()
	rt := &networkDefaultRuntime{livenessRuntime: &livenessRuntime{}, kind: kind}
	c, err := Load(p, Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	rt.workspace = c.Workspace
	c.Verify, c.MacOSVersion = verify.Off, func() string { return "" }
	c.Out, c.Err, c.Progress = io.Discard, io.Discard, io.Discard
	return c, rt, c.EnsureRunning(creds.Set{})
}

// bootRecordedOn boots the profile's default session, and when kind is a
// runtime brig no longer drives, rewrites its entry to record kind, as an
// older release that booted it there wrote it. It returns the run.
func bootRecordedOn(t *testing.T, p profile.Profile, kind string) (*Config, error) {
	t.Helper()
	if !retiredRuntime(kind) {
		c, _, err := bootOn(t, p, kind)
		return c, err
	}
	c, _, err := bootOn(t, p, "hull")
	if err != nil {
		return c, err
	}
	index := readSessionIndex()
	entry := index[c.sessionRef()]
	entry.Runtime = kind
	index[c.sessionRef()] = entry
	return c, writeSessionIndex(index)
}

// Negative: a session booted on one runtime is refused on another, which
// boots nothing and leaves the guest home as it was. The runtimes do not see
// each other's sandboxes, so the second one used to boot a VM of the same name
// on the same home, and its next rm deleted that home under the first. A
// session an older release booted on nerdctl, or on docker through it, is the
// case left after the upgrade; a runtime brig cannot name stands for any other.
func TestASessionOnOneRuntimeIsRefusedOnAnother(t *testing.T) {
	for _, tt := range []struct{ first, second string }{
		{"nerdctl", "hull"},
		{"docker", "hull"},
		{"hull", "other"},
	} {
		t.Run(tt.first+" then "+tt.second, func(t *testing.T) {
			isolateState(t)
			t.Setenv("BRIG_POLICY_DIR", t.TempDir())
			t.Setenv("BRIG_HYPERVISOR", "")
			p := testProfile(t, "hypervisor: hvi\n")
			first, err := bootRecordedOn(t, p, tt.first)
			if err != nil {
				t.Fatal(err)
			}
			if got := readSessionIndex()[first.sessionRef()].Runtime; got != tt.first {
				t.Fatalf("the session records runtime %q, want %q", got, tt.first)
			}
			work := filepath.Join(first.Workspace, "work")
			if err := os.WriteFile(work, []byte("the agent's work"), 0o600); err != nil {
				t.Fatal(err)
			}

			_, second, err := bootOn(t, p, tt.second)
			var other *OtherRuntimeError
			if !errors.As(err, &other) || other.Recorded != tt.first || other.Current != tt.second {
				t.Fatalf("the run on %s: %v, want it refused as %s's", tt.second, err, tt.first)
			}
			if second.boots != 0 {
				t.Errorf("%s booted a second VM of the session", tt.second)
			}
			if b, err := os.ReadFile(work); err != nil || string(b) != "the agent's work" {
				t.Errorf("the guest home lost its work: %q, %v", b, err)
			}
			if got := readSessionIndex()[first.sessionRef()].Runtime; got != tt.first {
				t.Errorf("the refused run rewrote the session's runtime to %q", got)
			}
		})
	}
}

// readIndexAs reads the session index as brig does on goos for the rest of
// the case. See entryRuntime.
func readIndexAs(t *testing.T, goos string) {
	t.Helper()
	orig := hostOS
	hostOS = goos
	t.Cleanup(func() { hostOS = orig })
}

// On macOS an entry with no runtime, from a release before it was recorded,
// belongs to whichever runtime reads it, as every entry did before.
func TestASessionWithNoRecordedRuntimeIsAnyRuntimes(t *testing.T) {
	isolateState(t)
	readIndexAs(t, "darwin")
	if err := writeSessionIndex(map[string]sessionEntry{
		"probe@x1": {Home: "/ws", Sandbox: "brig-probe-x1"},
	}); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"hull", "other"} {
		c := &Config{VMName: "brig-probe-x1", Runtime: &networkDefaultRuntime{kind: kind}}
		if err := c.runtimeRefusal(); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
}

// ls counts a sandbox recorded on another runtime as there, since its own
// runtime cannot list it, and still prunes one of its own runtime, or of none
// on macOS, that it does not list.
func TestSandboxesOfOtherRuntimes(t *testing.T) {
	isolateState(t)
	readIndexAs(t, "darwin")
	if err := writeSessionIndex(map[string]sessionEntry{
		"probe@x1":  {Home: "/a", Sandbox: "brig-probe-x1", Runtime: "nerdctl"},
		"probe@x2":  {Home: "/b", Sandbox: "brig-probe-x2", Runtime: "hull"},
		"probe@old": {Home: "/c", Sandbox: "brig-probe-old"},
	}); err != nil {
		t.Fatal(err)
	}
	got := SandboxesOfOtherRuntimes("hull")
	if len(got) != 1 || got[0] != "brig-probe-x1" {
		t.Errorf("SandboxesOfOtherRuntimes(hull) = %v, want only nerdctl's", got)
	}
}

// The refusal names a setting that selects the session's runtime. For a
// runtime brig no longer drives there is none: no value of BRIG_RUNTIME or
// BRIG_RUNTIME_BIN reaches it, so the refusal names brig rm --forget, the one
// way past. Removing the sandbox comes before it: the next run deletes a home
// brig created, which a sandbox left running still uses.
func TestTheRefusalNamesASettingThatWorks(t *testing.T) {
	msg := (&OtherRuntimeError{Sandbox: "brig-probe-x1", Recorded: "hull", Current: "other"}).Error()
	if !strings.Contains(msg, "set BRIG_RUNTIME=hull ") {
		t.Errorf("hull: %q does not say set BRIG_RUNTIME=hull", msg)
	}
	for _, kind := range []string{"nerdctl", "docker"} {
		msg := (&OtherRuntimeError{Sandbox: "brig-probe-x1", Recorded: kind, Current: "hull"}).Error()
		for _, want := range []string{"no longer drives", "brig rm <ref> --forget", "remove it with " + kind + " itself first",
			"the next run of the ref deletes a guest home that brig created"} {
			if !strings.Contains(msg, want) {
				t.Errorf("%s: %q does not say %q", kind, msg, want)
			}
		}
		if strings.Index(msg, "remove it with") > strings.Index(msg, "--forget") {
			t.Errorf("%s: %q names --forget before removing the sandbox", kind, msg)
		}
		if strings.Contains(msg, "BRIG_RUNTIME") {
			t.Errorf("%s: %q names a setting that no longer reaches it", kind, msg)
		}
	}
}

// Negative: stop and remove of a session recorded on another runtime are
// refused before the broker forgets its tokens or the runtime is asked. This
// runtime cannot stop that sandbox and would report it stopped, with the
// tokens of the VM still running on the other runtime revoked.
func TestStopAndRemoveOnAnotherRuntimeAreRefused(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	t.Setenv("BRIG_HYPERVISOR", "")
	p := testProfile(t, "hypervisor: hvi\n")
	first, err := bootRecordedOn(t, p, "nerdctl")
	if err != nil {
		t.Fatal(err)
	}
	rt := &networkDefaultRuntime{livenessRuntime: &livenessRuntime{}, kind: "hull"}
	broker := &fakeBroker{}
	c := &Config{VMName: first.VMName, Runtime: rt, broker: broker, Err: io.Discard}
	for verb, f := range map[string]func() error{"stop": c.Stop, "rm": c.Remove} {
		var other *OtherRuntimeError
		if err := f(); !errors.As(err, &other) {
			t.Errorf("%s on hull: %v, want it refused as nerdctl's", verb, err)
		}
	}
	if rt.stops != 0 || rt.removes != 0 || len(broker.forgotten) != 0 {
		t.Errorf("acted on another runtime's sandbox: %d stops, %d removes, tokens revoked for %v",
			rt.stops, rt.removes, broker.forgotten)
	}
	if _, err := os.Stat(first.Workspace); err != nil {
		t.Errorf("the guest home went: %v", err)
	}
}

// Negative: the refusal of a session on a runtime brig no longer drives
// always names brig rm --forget and never a BRIG_RUNTIME setting, and it
// reads the same whether or not that runtime's binary is on PATH: brig does
// not look for it.
func TestTheRefusalNamesForgetWhenTheRuntimeIsOffPath(t *testing.T) {
	isolateState(t)
	if err := writeSessionIndex(map[string]sessionEntry{
		"probe@x1": {Home: "/ws", Sandbox: "brig-probe-x1", Runtime: "nerdctl"},
		"probe@x2": {Home: "/ws2", Sandbox: "brig-probe-x2", Runtime: "docker"},
	}); err != nil {
		t.Fatal(err)
	}
	refusal := func(vm string) string {
		t.Helper()
		c := &Config{VMName: vm, Runtime: &networkDefaultRuntime{kind: "hull"}}
		var other *OtherRuntimeError
		if err := c.runtimeRefusal(); !errors.As(err, &other) {
			t.Fatalf("%s: %v, want it refused as another runtime's", vm, err)
		}
		return other.Error()
	}
	t.Setenv("PATH", t.TempDir())
	off := map[string]string{"nerdctl": refusal("brig-probe-x1"), "docker": refusal("brig-probe-x2")}
	for kind, msg := range off {
		if !strings.Contains(msg, "brig rm <ref> --forget") {
			t.Errorf("%s: %q does not name brig rm --forget", kind, msg)
		}
		if strings.Contains(msg, "BRIG_RUNTIME") || strings.Contains(msg, "PATH") {
			t.Errorf("%s: %q names a setting or PATH", kind, msg)
		}
	}

	dir := t.TempDir()
	for _, bin := range []string{"nerdctl", "docker"} {
		if err := os.WriteFile(filepath.Join(dir, bin), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", dir)
	on := map[string]string{"nerdctl": refusal("brig-probe-x1"), "docker": refusal("brig-probe-x2")}
	for kind := range off {
		if on[kind] != off[kind] {
			t.Errorf("%s: the refusal changed with the binary on PATH:\n%s\n%s", kind, off[kind], on[kind])
		}
	}
}

// unrecordedSession boots the profile's default session, puts work in its
// guest home, and rewrites its entry as a release before 154f53e4 wrote it,
// with no runtime. It returns the session's ref and home.
func unrecordedSession(t *testing.T, p profile.Profile) (string, string) {
	t.Helper()
	first, _, err := bootOn(t, p, "hull")
	if err != nil {
		t.Fatal(err)
	}
	ref := first.sessionRef()
	index := readSessionIndex()
	entry := index[ref]
	entry.Runtime = ""
	index[ref] = entry
	if err := writeSessionIndex(index); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(first.Workspace, "work"), []byte("the agent's work"), 0o600); err != nil {
		t.Fatal(err)
	}
	return ref, first.Workspace
}

// Negative: on Linux, hull refuses a session whose entry records no runtime,
// as it refuses one recorded on nerdctl. Every such entry was booted on
// nerdctl, the default before hull. Read as hull's, the run would boot a
// second VM on the same guest home, and stop and rm would act on a sandbox
// hull cannot see: they would revoke the tokens of the VM on nerdctl, and the
// next run would delete its home under it.
func TestOnLinuxHullRefusesASessionWithNoRecordedRuntime(t *testing.T) {
	isolateState(t)
	readIndexAs(t, "linux")
	t.Setenv("BRIG_POLICY_DIR", t.TempDir())
	t.Setenv("BRIG_HYPERVISOR", "")
	p := testProfile(t, "hypervisor: hvi\n")
	ref, home := unrecordedSession(t, p)

	c, rt, err := bootOn(t, p, "hull")
	var other *OtherRuntimeError
	if !errors.As(err, &other) || other.Recorded != "nerdctl" || other.Current != "hull" {
		t.Fatalf("the run on hull: %v, want it refused as nerdctl's", err)
	}
	if rt.boots != 0 {
		t.Error("hull booted a second VM of the session")
	}

	broker := &fakeBroker{}
	c.broker, c.Err = broker, io.Discard
	for verb, f := range map[string]func() error{"stop": c.Stop, "rm": c.Remove} {
		if err := f(); !errors.As(err, &other) || other.Recorded != "nerdctl" {
			t.Errorf("%s on hull: %v, want it refused as nerdctl's", verb, err)
		}
	}
	if rt.stops != 0 || rt.removes != 0 || len(broker.forgotten) != 0 {
		t.Errorf("acted on nerdctl's sandbox: %d stops, %d removes, tokens revoked for %v",
			rt.stops, rt.removes, broker.forgotten)
	}
	if b, err := os.ReadFile(filepath.Join(home, "work")); err != nil || string(b) != "the agent's work" {
		t.Errorf("the guest home lost its work: %q, %v", b, err)
	}
	if entry, ok := readSessionIndex()[ref]; !ok || entry.Runtime != "" {
		t.Errorf("the refused commands dropped or rewrote the entry: %+v, %v", entry, ok)
	}
}

// Negative: on Linux, hull's brig ls keeps a session whose entry records no
// runtime, which it cannot list, and shows it on nerdctl. Its prune would
// drop it, and the next run of the session would delete its home as one no
// session owns.
func TestOnLinuxListingUnderHullKeepsASessionWithNoRecordedRuntime(t *testing.T) {
	isolateState(t)
	readIndexAs(t, "linux")
	if err := writeSessionIndex(map[string]sessionEntry{
		"probe@old": {Home: "/ws/old", Sandbox: "brig-probe-old"},
	}); err != nil {
		t.Fatal(err)
	}
	others := OtherRuntimeSessions("hull")
	if len(others) != 1 || others[0].Sandbox != "brig-probe-old" || others[0].Runtime != "nerdctl" ||
		others[0].Ref != "probe@old" {
		t.Fatalf("OtherRuntimeSessions(hull) = %+v, want the entry on nerdctl", others)
	}
	PruneSessions(SandboxesOfOtherRuntimes("hull"))
	if got := WorkspaceOfSandbox("brig-probe-old"); got != "/ws/old" {
		t.Fatalf("ls on hull pruned the session nerdctl booted: %q", got)
	}
}

// On macOS an entry with no runtime still belongs to hull: hull's run, stop
// and rm reach it, and its brig ls neither keeps it as another runtime's nor
// shows it as one.
func TestOnMacOSASessionWithNoRecordedRuntimeIsHulls(t *testing.T) {
	isolateState(t)
	readIndexAs(t, "darwin")
	if err := writeSessionIndex(map[string]sessionEntry{
		"probe@old": {Home: "/ws/old", Sandbox: "brig-probe-old"},
	}); err != nil {
		t.Fatal(err)
	}
	c := &Config{VMName: "brig-probe-old", Runtime: &networkDefaultRuntime{kind: "hull"}}
	if err := c.runtimeRefusal(); err != nil {
		t.Errorf("hull: %v", err)
	}
	if got := OtherRuntimeSessions("hull"); len(got) != 0 {
		t.Errorf("OtherRuntimeSessions(hull) = %+v, want none", got)
	}
	PruneSessions(SandboxesOfOtherRuntimes("hull"))
	if got := WorkspaceOfSandbox("brig-probe-old"); got != "" {
		t.Errorf("ls on hull kept a session of its own whose sandbox it does not list: %q", got)
	}
}

// ls counts a sandbox recorded on its own runtime in another containerd place
// as there: a listing of one namespace cannot see another's. One recorded in
// the place it lists, or in none because brig did not record it yet, is
// pruned as before when it is not listed. One of another runtime, here one an
// older release recorded on nerdctl in a place hull does not list, is left to
// SandboxesOfOtherRuntimes.
func TestSandboxesOfOtherPlaces(t *testing.T) {
	for _, kinds := range [][2]string{{"hull", "nerdctl"}} {
		kind, other := kinds[0], kinds[1]
		t.Run(kind, func(t *testing.T) {
			isolateState(t)
			readIndexAs(t, "linux")
			if err := writeSessionIndex(map[string]sessionEntry{
				"probe@brig":     {Home: "/a", Sandbox: "brig-probe-brig", Runtime: kind, Place: "brig"},
				"probe@here":     {Home: "/b", Sandbox: "brig-probe-here", Runtime: kind, Place: "default"},
				"probe@legacy":   {Home: "/c", Sandbox: "brig-probe-legacy", Runtime: kind},
				"probe@" + other: {Home: "/d", Sandbox: "brig-probe-" + other, Runtime: other, Place: "brig"},
			}); err != nil {
				t.Fatal(err)
			}
			got := SandboxesOfOtherPlaces(kind, "default")
			if len(got) != 1 || got[0] != "brig-probe-brig" {
				t.Errorf("SandboxesOfOtherPlaces(%s, default) = %v, want only the one in namespace brig", kind, got)
			}
		})
	}
}

// A run records the place its runtime keeps the sandbox, so a later listing
// from another place knows the sandbox is not its to prune.
//
// On hull on Linux, which is a containerd client. hull anywhere else keeps no
// sandbox in a containerd place.
func TestARunRecordsThePlaceOfItsSandbox(t *testing.T) {
	for _, kind := range []string{"hull"} {
		t.Run(kind, func(t *testing.T) {
			if goruntime.GOOS != "linux" {
				t.Skip("hull keeps its sandboxes in a containerd place only on Linux")
			}
			isolateState(t)
			t.Setenv("BRIG_POLICY_DIR", t.TempDir())
			t.Setenv("BRIG_HYPERVISOR", "")
			t.Setenv("CONTAINERD_NAMESPACE", "brig")
			t.Setenv("CONTAINERD_ADDRESS", "")
			c, _, err := bootOn(t, testProfile(t, "hypervisor: hvi\n"), kind)
			if err != nil {
				t.Fatal(err)
			}
			entry, ok := recordedEntry(c.VMName)
			if !ok {
				t.Fatalf("no session entry for %s", c.VMName)
			}
			if entry.Place != "brig" {
				t.Errorf("the session of %s records place %q, want brig", c.VMName, entry.Place)
			}
		})
	}
}
