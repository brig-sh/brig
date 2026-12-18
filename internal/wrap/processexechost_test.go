package wrap

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// passLinuxExecHost replaces the check a process sandbox on Linux runs on its
// process.execHost with one that passes, so that a binary under t.TempDir(),
// which hull refuses as lying under /tmp or /var, can be run, and returns the
// specs the check was asked about.
func passLinuxExecHost(t *testing.T) *[]runtime.RunSpec {
	t.Helper()
	var asked []runtime.RunSpec
	prev := checkLinuxExecHost
	checkLinuxExecHost = func(spec runtime.RunSpec, _ runtime.ProcessCaps) error {
		asked = append(asked, spec)
		return nil
	}
	t.Cleanup(func() { checkLinuxExecHost = prev })
	return &asked
}

// hostAgent writes an executable at dir/rel and returns its path and the
// sha256 of what it holds.
func hostAgent(t *testing.T, dir, rel, body string) (string, string) {
	t.Helper()
	bin := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(bin), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte(body), 0o700); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(body))
	return bin, hex.EncodeToString(sum[:])
}

// realPath is p with its links resolved: where the binary is under the
// directory hull shares at the binary's real directory. t.TempDir() is under
// a link on macOS (/var is /private/var).
func realPath(t *testing.T, p string) string {
	t.Helper()
	real, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	return real
}

// A process sandbox on Linux runs the image, with the directory that holds
// process.execHost shared read-only at its own path, so the agent is the
// binary's real path there: `brig run` execs it and `brig sh <ref> x` runs it,
// and the check ran on the binary, beside the workspace the run mounts.
func TestALinuxProcessRunExecsTheHostBinaryByItsPath(t *testing.T) {
	isolateHome(t)
	asked := passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	bin, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\necho one\n")
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n")
	if err := refusedProcess(t, p, Options{}, rt); err != nil {
		t.Fatalf("execHost on Linux: %v", err)
	}
	c := mustLoadProcess(t, p, Options{}, rt)
	if !c.linuxProcess() {
		t.Fatal("the case is not a Linux process run")
	}
	want := realPath(t, bin)
	if got := c.AgentBinary(); got != want {
		t.Errorf("the agent is %q, want %q", got, want)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	last := (*asked)[len(*asked)-1]
	if last.ExecHost != bin || last.ExecHostDir != "" ||
		!slices.ContainsFunc(last.Shares, func(s runtime.Share) bool { return s.Host == c.Workspace }) {
		t.Errorf("the check was asked about %+v", last)
	}
	if err := c.Shell(creds.Set{}, []string{"x", "--version"}); err != nil {
		t.Fatal(err)
	}
	if err := c.Exec(creds.Set{}, []string{"x"}, false); err != nil {
		t.Fatal(err)
	}
	if len(rt.execs) != 2 {
		t.Fatalf("%d execs", len(rt.execs))
	}
	if sh := rt.execs[0].Cmd; !slices.Equal(sh[len(sh)-2:], []string{want, "--version"}) {
		t.Errorf("brig sh <ref> x runs %q", sh)
	}
	// An exec names what it names; on Linux an absolute path is the image's
	// or the shared binary's, and neither goes through sh as on macOS.
	if got := c.hostPathArgv([]string{want}); !slices.Equal(got, []string{want}) {
		t.Errorf("an exec of the binary runs %q", got)
	}
}

// The boot pins the sha256 of process.execHost on Linux as on macOS, and the
// pin is of the host's file at its real path, which the sandbox reads
// through the share.
func TestALinuxProcessRunPinsItsExecHost(t *testing.T) {
	isolateHome(t)
	passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	bin, sum := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\necho one\n")
	c := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n"), Options{}, rt)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	rec := BootRecords()[c.VMName]
	if rec.Isolation != IsolationProcess || rec.AgentBinary == nil || rec.AgentBinary.Path != realPath(t, bin) ||
		rec.AgentBinary.SHA256 != sum {
		t.Fatalf("the boot pinned %+v, want %s at %s", rec.AgentBinary, sum, realPath(t, bin))
	}
	if len(rec.LoopbackPorts) != 0 {
		t.Errorf("a Linux boot recorded loopback ports %v", rec.LoopbackPorts)
	}
	if err := c.Exec(creds.Set{}, []string{"x"}, false); err != nil || rt.replaced != 1 {
		t.Errorf("an exec of the pinned binary: %v, %d execs", err, rt.replaced)
	}
}

// An exec into a Linux process sandbox whose binary changed since the boot is
// refused naming the file, before the runtime is asked, by every exec path.
func TestALinuxExecAfterTheBinaryChangedIsRefused(t *testing.T) {
	isolateHome(t)
	passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	bin, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\necho one\n")
	c := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n"), Options{}, rt)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho two\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"exec":     func() error { return c.Exec(creds.Set{}, []string{"x"}, false) },
		"attached": func() error { _, err := c.ExecAttached(creds.Set{}, []string{"x"}, false); return err },
		"shell":    func() error { return c.Shell(creds.Set{}, nil) },
	} {
		err := run()
		if err == nil || !strings.Contains(err.Error(), bin) ||
			!strings.Contains(err.Error(), "changed since the sandbox was booted") {
			t.Errorf("%s of a changed binary: %v", name, err)
		}
	}
	if rt.replaced != 0 {
		t.Errorf("the runtime was asked to exec %d times", rt.replaced)
	}
}

// The next line to join a sandbox whose agent binary changed since the boot
// is refused before the readiness probe, on both hosts. A hull that pins the
// binary refuses every exec, the probe's too, and a probe that failed would
// restart the sandbox and pin the changed binary anew.
func TestAJoinAfterTheBinaryChangedIsRefusedBeforeTheProbe(t *testing.T) {
	for _, linux := range []bool{false, true} {
		isolateHome(t)
		passLinuxExecHost(t)
		rt := newProcessRuntime(t)
		rt.caps = runtime.ProcessCaps{Init: true, IdleExecHost: true}
		if linux {
			onLinux(t, rt)
		}
		bin, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\necho one\n")
		p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n")
		ws := t.TempDir()
		c := mustLoadProcess(t, p, Options{Workspace: ws}, rt)
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(bin, []byte("#!/bin/sh\necho two\n"), 0o700); err != nil {
			t.Fatal(err)
		}
		boots, probes := rt.boots, len(rt.probes)
		rt.running = true
		next := mustLoadProcess(t, p, Options{Workspace: ws}, rt)
		err := next.EnsureRunning(creds.Set{})
		if err == nil || !strings.Contains(err.Error(), "changed since the sandbox was booted") {
			t.Errorf("linux %v: the join after the change: %v", linux, err)
		}
		if rt.boots != boots || len(rt.probes) != probes {
			t.Errorf("linux %v: %d boots and %d probes after the change", linux, rt.boots-boots,
				len(rt.probes)-probes)
		}
	}
}

// process.execHostDir reaches the spec the runtime boots, beside execHost, so
// hull shares that directory in place of the binary's own, at its real path,
// and the agent is the binary's real path under it.
func TestExecHostDirReachesTheRunSpec(t *testing.T) {
	isolateHome(t)
	asked := passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	dir := t.TempDir()
	bin, _ := hostAgent(t, dir, "sub/agent", "#!/bin/sh\n")
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n  execHostDir: "+dir+"\n")
	c := mustLoadProcess(t, p, Options{}, rt)
	if err := c.sessionRefusal(); err != nil {
		t.Fatal(err)
	}
	if last := (*asked)[len(*asked)-1]; last.ExecHost != bin || last.ExecHostDir != dir {
		t.Errorf("the check was asked about execHost %q in %q", last.ExecHost, last.ExecHostDir)
	}
	if got, want := c.AgentBinary(), realPath(t, bin); got != want {
		t.Errorf("the agent is %q, want %q", got, want)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 1 || rt.lastSpec.ExecHost != bin || rt.lastSpec.ExecHostDir != dir ||
		rt.lastSpec.Isolation != IsolationProcess {
		t.Errorf("%d boots; the boot ran execHost %q in %q as %q", rt.boots, rt.lastSpec.ExecHost,
			rt.lastSpec.ExecHostDir, rt.lastSpec.Isolation)
	}
}

// hull on macOS refuses --exec-host-dir, so the run refuses
// process.execHostDir by name before anything boots, and the Linux check is
// not asked.
func TestAMacOSRunRefusesExecHostDir(t *testing.T) {
	isolateHome(t)
	asked := passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	dir := t.TempDir()
	bin, _ := hostAgent(t, dir, "agent", "#!/bin/sh\n")
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n  execHostDir: "+dir+"\n")
	c := mustLoadProcess(t, p, Options{}, rt)
	if !c.macProcess() {
		t.Fatal("the case is not a macOS process run")
	}
	err := c.sessionRefusal()
	if err == nil || !strings.Contains(err.Error(), "the x profile sets process.execHostDir "+dir) ||
		!strings.Contains(err.Error(), "process.execHostDir is Linux only") {
		t.Fatalf("execHostDir on macOS: %v", err)
	}
	if err := c.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "Linux only") {
		t.Errorf("the boot: %v", err)
	}
	if rt.boots != 0 || len(*asked) != 0 {
		t.Errorf("%d boots, the Linux check asked %d times", rt.boots, len(*asked))
	}
	// The same binary without the directory runs as before.
	p = testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n")
	if err := refusedProcess(t, p, Options{}, newProcessRuntime(t)); err != nil {
		t.Errorf("execHost alone on macOS: %v", err)
	}
}

// A process.execHost that is a link runs as hull's --exec-host runs one, by
// its target: the run passes the check, the agent brig execs is the
// target's real path, and the boot pins that file. A link moved to another
// file since the boot refuses the next exec, naming both paths, before the
// runtime is asked, though the new file is a byte-for-byte copy.
func TestALinuxProcessRunFollowsAnExecHostLink(t *testing.T) {
	isolateHome(t)
	passLinuxExecHost(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	target, sum := hostAgent(t, t.TempDir(), "agent-1.2/agent", "#!/bin/sh\necho one\n")
	link := filepath.Join(t.TempDir(), "bin", "agent")
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+link+"\n")
	if err := refusedProcess(t, p, Options{}, rt); err != nil {
		t.Fatalf("a linked execHost on Linux: %v", err)
	}
	c := mustLoadProcess(t, p, Options{}, rt)
	want := realPath(t, target)
	if got := c.AgentBinary(); got != want {
		t.Errorf("the agent is %q, want the link's target %q", got, want)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if pin := BootRecords()[c.VMName].AgentBinary; pin == nil || pin.Path != want || pin.SHA256 != sum {
		t.Fatalf("the boot pinned %+v, want %s at %s", pin, sum, want)
	}
	if err := c.Exec(creds.Set{}, []string{"x"}, false); err != nil || rt.replaced != 1 {
		t.Fatalf("an exec through the link: %v, %d execs", err, rt.replaced)
	}
	if cmd := rt.execs[len(rt.execs)-1].Cmd; !slices.Contains(cmd, want) {
		t.Errorf("the exec runs %q, want the target %s", cmd, want)
	}

	// The link moved to a copy: the same bytes, another file.
	moved, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\necho one\n")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(moved, link); err != nil {
		t.Fatal(err)
	}
	err := c.Exec(creds.Set{}, []string{"x"}, false)
	if err == nil || !strings.Contains(err.Error(), link+" ("+realPath(t, moved)+")") ||
		!strings.Contains(err.Error(), "was booted pinning "+want) {
		t.Errorf("an exec after the link moved: %v", err)
	}
	if rt.replaced != 1 {
		t.Errorf("the runtime was asked to exec %d times", rt.replaced)
	}
}

// The check of process.execHost on Linux reads the users' homes through
// getent, which a name service that does not answer holds. Load does not
// ask it, so stop, rm, info and logs never wait on it, nor are refused by it;
// the run asks it once, and is refused by it.
func TestOnlyARunChecksTheLinuxExecHost(t *testing.T) {
	isolateHome(t)
	var asked int
	prev := checkLinuxExecHost
	checkLinuxExecHost = func(runtime.RunSpec, runtime.ProcessCaps) error {
		asked++
		return errors.New("the directory is a user's home")
	}
	t.Cleanup(func() { checkLinuxExecHost = prev })
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	bin, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\n")
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n")
	c := mustLoadProcess(t, p, Options{}, rt)
	rt.running = true
	c.Info(creds.Set{})
	_ = c.InfoData(creds.Set{})
	if err := c.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if asked != 0 {
		t.Fatalf("load, info and stop checked the execHost %d times", asked)
	}
	for i := 0; i < 2; i++ {
		if err := c.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "a user's home") {
			t.Errorf("a run with a refused execHost: %v", err)
		}
	}
	if asked != 1 {
		t.Errorf("the run checked the execHost %d times, want once", asked)
	}
}

// The check before a Linux boot is asked with what the hull says its process
// sandbox does, so that a hull that binds the binary alone has the binary
// checked as a file and an older one has its directory checked. The agent is
// the binary's real path either way.
func TestTheLinuxExecHostCheckIsAskedWithTheHullsCaps(t *testing.T) {
	for _, caps := range []runtime.ProcessCaps{{}, {Init: true}, {Init: true, IdleExecHost: true}} {
		isolateHome(t)
		var got []runtime.ProcessCaps
		prev := checkLinuxExecHost
		t.Cleanup(func() { checkLinuxExecHost = prev })
		checkLinuxExecHost = func(_ runtime.RunSpec, c runtime.ProcessCaps) error {
			got = append(got, c)
			return nil
		}
		rt := newProcessRuntime(t)
		rt.caps = caps
		onLinux(t, rt)
		bin, _ := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\n")
		c := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n"), Options{}, rt)
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatal(err)
		}
		checkLinuxExecHost = prev
		if len(got) != 1 || got[0] != caps {
			t.Errorf("caps %+v: the check was asked with %+v", caps, got)
		}
		if a := c.AgentBinary(); a != realPath(t, bin) {
			t.Errorf("caps %+v: the agent is %s", caps, a)
		}
	}
}

// A process sandbox on macOS that names process.execHost boots no image:
// hull is handed the binary and no image. So none is checked, even under
// BRIG_VERIFY=require: neither the registry nor cosign is asked, the boot
// pins the binary, the record says no image booted, and the IMAGE and VERIFY
// rows say what runs instead. The negative: an image run on the same host is
// still checked, and a failed check under require boots nothing.
func TestAMacOSExecHostRunChecksNoImage(t *testing.T) {
	isolateHome(t)
	var asked int
	origT, origD := checkTag, checkDigest
	t.Cleanup(func() { checkTag, checkDigest = origT, origD })
	checkTag = func(p verify.Policy, ref string) verify.Result {
		asked++
		return verify.Result{Outcome: verify.Failed, Policy: p, Image: ref}
	}
	checkDigest = func(p verify.Policy, ref, _ string) verify.Result {
		asked++
		return verify.Result{Outcome: verify.Failed, Policy: p, Image: ref}
	}
	rt := newProcessRuntime(t)
	bin, sum := hostAgent(t, t.TempDir(), "agent", "#!/bin/sh\n")
	c := mustLoadProcess(t, testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n"), Options{}, rt)
	if !c.macExecHost() {
		t.Fatal("the case is not a macOS execHost run")
	}
	c.Verify = verify.Require
	rows := rowsOf(c.envelope(creds.Set{}))
	if !strings.HasPrefix(rows["IMAGE"], "none: process.execHost "+bin) ||
		!strings.Contains(rows["IMAGE"], "nothing is pulled") {
		t.Errorf("the IMAGE row reads %q", rows["IMAGE"])
	}
	if !strings.HasPrefix(rows["VERIFY"], "no image to check") {
		t.Errorf("the VERIFY row reads %q", rows["VERIFY"])
	}
	// brig plan and brig info --json say the same: no image, and no image
	// checked, under require too.
	plan := c.Plan()
	planRows := rowsOf(c.planRows(plan))
	if planRows["IMAGE"] != rows["IMAGE"] || planRows["VERIFY"] != rows["VERIFY"] {
		t.Errorf("the plan's IMAGE and VERIFY rows read %q and %q", planRows["IMAGE"], planRows["VERIFY"])
	}
	info := c.InfoData(creds.Set{})
	for what, got := range map[string]struct {
		img InfoImage
		ver InfoVerify
	}{"plan": {plan.Image, plan.Verify}, "info": {info.Image, info.Verify}} {
		if got.img != (InfoImage{ExecHost: bin}) || got.ver != (InfoVerify{Mode: "no-image", Policy: "execHost"}) {
			t.Errorf("the %s JSON has image %+v and verify %+v", what, got.img, got.ver)
		}
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("an execHost run under require: %v", err)
	}
	if asked != 0 {
		t.Errorf("the image was checked %d times", asked)
	}
	rec := BootRecords()[c.VMName]
	if rec.Image.Verification.Outcome != "no-image" || rec.Image.Digest != "" ||
		rec.AgentBinary == nil || rec.AgentBinary.SHA256 != sum {
		t.Errorf("the boot recorded %+v and %+v", rec.Image, rec.AgentBinary)
	}

	isolateHome(t)
	image := &pinningProcessRuntime{newProcessRuntime(t)}
	c = mustLoadProcess(t, testProfile(t, "isolation: process\n"), Options{}, image)
	c.Verify = verify.Require
	if got := c.Plan(); got.Image != (InfoImage{Ref: c.Image, Pull: c.Pull}) || got.Verify.Mode != "require" {
		t.Errorf("an image run's plan has image %+v and verify %+v", got.Image, got.Verify)
	}
	var refused *VerifyRefusedError
	if err := c.EnsureRunning(creds.Set{}); !errors.As(err, &refused) {
		t.Errorf("an image run under require with a failed check: %v", err)
	}
	if asked == 0 || image.boots != 0 {
		t.Errorf("an image run: checked %d times, %d boots", asked, image.boots)
	}
}

// pinningProcessRuntime is a processRuntime that boots by digest, as hull
// does, so the image check runs as it would on hull.
type pinningProcessRuntime struct{ *processRuntime }

func (r *pinningProcessRuntime) PinsDigest() bool { return true }

func (r *pinningProcessRuntime) LocalDigest(string) (string, error) { return "", nil }
