package runtime

import (
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// hull prints the isolation it ran an instance with, and brig reads it as
// hull wrote it: a microVM, or a record from before the field, is a microVM;
// process is a host process with the mechanism hull named; anything else is
// a boundary brig cannot establish, never a microVM.
func TestParseHullInspectReadsTheIsolationHullRecorded(t *testing.T) {
	cases := []struct {
		record string
		want   Boundary
		says   string
	}{
		{`{"id":"brig-a","isolation":"microvm","boundary":{"type":"microVM","sharedKernel":false}}`, BoundaryVM,
			"hull, in a sandbox that is already up"},
		{`{"id":"brig-a"}`, BoundaryVM, "hull, in a sandbox that is already up"},
		{`{"id":"brig-a","isolation":"process","boundary":{"type":"process","sharedKernel":true,` +
			`"mechanism":"a host process under Seatbelt (sandbox-exec)"}}`, BoundaryProcess,
			"hull, a host process under Seatbelt (sandbox-exec), in a sandbox that is already up: " +
				"the process shares the host kernel"},
		{`{"id":"brig-a","isolation":"process"}`, BoundaryProcess,
			"hull, a host process, in a sandbox that is already up: the process shares the host kernel"},
		{`{"id":"brig-a","isolation":"wasm"}`, BoundaryUnknown, `"wasm"`},
	}
	for _, c := range cases {
		got, err := parseHullInspect([]byte(c.record), "brig-a")
		if err != nil {
			t.Errorf("%s: %v", c.record, err)
			continue
		}
		if got.Boundary != c.want || !strings.Contains(got.Detail, c.says) {
			t.Errorf("%s read as %s (%s), want %s saying %q", c.record, got.Boundary, got.Detail, c.want, c.says)
		}
	}
}

// A process sandbox that is up can only be changed by removing it, so the
// setting a refusal names is the sandbox itself. A microVM has nothing to
// undo.
func TestParseHullInspectNamesTheRunningSandboxAsTheSetting(t *testing.T) {
	got, err := parseHullInspect([]byte(`{"id":"brig-a","isolation":"process"}`), "brig-a")
	if err != nil {
		t.Fatal(err)
	}
	want := "the running sandbox brig-a (brig rm removes it, and the next run boots a new one)"
	if got.Setting != want {
		t.Errorf("setting %q, want %q", got.Setting, want)
	}
	msg := RequireMicroVM(got).Error()
	if !strings.Contains(msg, "a process that shares the host kernel") || !strings.Contains(msg, "Change "+want) {
		t.Errorf("the refusal of a running process sandbox reads %q", msg)
	}
	vm, err := parseHullInspect([]byte(`{"id":"brig-a","isolation":"microvm"}`), "brig-a")
	if err != nil {
		t.Fatal(err)
	}
	if vm.Setting != "" {
		t.Errorf("a microVM names a setting to change: %q", vm.Setting)
	}
}

// The record of another sandbox, or output that is not a record, is an
// error: a boundary read off the wrong instance is the wrong answer.
func TestParseHullInspectRefusesAnotherSandboxsRecord(t *testing.T) {
	for _, out := range []string{
		`{"id":"brig-b","isolation":"microvm"}`,
		`{"isolation":"microvm"}`,
		`[{"id":"brig-a"}]`,
		`instance brig-a`,
	} {
		if got, err := parseHullInspect([]byte(out), "brig-a"); err == nil {
			t.Errorf("%s read as %+v", out, got)
		}
	}
}

// hull keeps a process instance's home and tmp beside its log, and brig finds
// them from the log file inspect names. Both must be directories.
func TestInstanceDirsFollowTheLogFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "instances", "brig-a")
	for _, d := range []string{"home", "tmp"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	bin := stubBin(t, "#!/bin/sh\n[ \"$1\" = inspect ] || exit 1\n"+
		"printf '{\"id\":\"%s\",\"isolation\":\"process\",\"logFile\":\"%s/log\"}\\n' \"$2\" '"+dir+"'\n")
	home, tmp, err := (&hull{bin: bin}).InstanceDirs("brig-a")
	if err != nil {
		t.Fatal(err)
	}
	if home != filepath.Join(dir, "home") || tmp != filepath.Join(dir, "tmp") {
		t.Errorf("home %q, tmp %q, want under %s", home, tmp, dir)
	}

	// A record without the directories, such as a microVM's, names the
	// instance.
	if err := os.RemoveAll(filepath.Join(dir, "tmp")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := (&hull{bin: bin}).InstanceDirs("brig-a"); err == nil || !strings.Contains(err.Error(), "brig-a") {
		t.Errorf("an instance with no tmp: %v", err)
	}
	if _, _, err := instanceDirsOf([]byte(`{"id":"brig-a","isolation":"microvm"}`), "brig-a"); err == nil ||
		!strings.Contains(err.Error(), "brig-a") {
		t.Errorf("a record with no log file: %v", err)
	}
	if _, _, err := (&hull{bin: brokenBin(t)}).InstanceDirs("brig-a"); err == nil {
		t.Error("a hull that could not be asked gave an answer")
	}
}

// hull writes a share's path into the Seatbelt profile and onto its own
// command line, so a path that is relative, not UTF-8, or holds a character
// that does not print is refused, by the name of what it is.
func TestCheckPrintablePathRefusesNonPrintableAndInvalidUTF8(t *testing.T) {
	for _, ok := range []string{"/Users/a/ws", "/Users/a/my project", "/Users/a/προτζεκτ", "/Volumes/Ext/ws"} {
		if err := checkPrintablePath("the workspace", ok); err != nil {
			t.Errorf("%q was refused: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"relative/ws",
		"/Users/a/ws\n(allow default)",
		"/Users/a/ws\t",
		"/Users/a/\x7fws",
		"/Users/a/\u0085ws",
		"/Users/a/\u200bws",
		"/Users/a/\xffws",
	} {
		err := checkPrintablePath("the workspace", bad)
		if err == nil {
			t.Errorf("%q was accepted", bad)
			continue
		}
		if !strings.HasPrefix(err.Error(), "the workspace ") {
			t.Errorf("%q refused without naming what it is: %v", bad, err)
		}
	}
}

// hull refuses an image with no darwin entry for a process run on macOS. The
// community images have none yet, so the refusal says what to do instead,
// and any other boot error is left as it was.
func TestPlatformHintNamesExecHostOnAMissingDarwinEntry(t *testing.T) {
	boot := errors.New("hull run: exit status 1")
	got := platformHint(boot, "error: a process instance runs only darwin/arm64 images, and this image has no platform darwin/arm64")
	if !errors.Is(got, boot) || !strings.Contains(got.Error(), "process.execHost") ||
		!strings.Contains(got.Error(), "no darwin entry") {
		t.Errorf("the platform refusal reads %v", got)
	}
	if got := platformHint(boot, "error: pull access denied"); got != boot {
		t.Errorf("an unrelated refusal was changed: %v", got)
	}
	if got := platformHint(nil, "platform darwin/arm64"); got != nil {
		t.Errorf("a boot that worked got an error: %v", got)
	}
}

// BSD sleep on macOS takes whole seconds and no "infinity", so the keepalive
// is the largest it accepts.
func TestProcessKeepaliveIsTheLongestSleepMacOSTakes(t *testing.T) {
	n, err := strconv.ParseInt(processKeepaliveMac, 10, 64)
	if err != nil || n != math.MaxInt32 {
		t.Errorf("keepalive %q, want %d seconds", processKeepaliveMac, math.MaxInt32)
	}
}

// A hull too old for --isolation is a runtime that cannot do what the run
// needs, and the refusal names the binary and its version.
func TestHullNoProcessErrorIsABadRuntime(t *testing.T) {
	err := error(&HullNoProcessError{Bin: "/opt/hull", Have: "0.3.0"})
	if !errors.Is(err, ErrBadRuntime) {
		t.Error("an old hull is not ErrBadRuntime")
	}
	if !strings.Contains(err.Error(), "/opt/hull is 0.3.0") || !strings.Contains(err.Error(), "drop --isolation process") {
		t.Errorf("the refusal reads %q", err)
	}
}

// processReport is the version report of a hull whose run takes --isolation,
// and a share for a process sandbox on Linux.
const processReport = `{"version":"v0.4.0","capabilities":{"gateway":{"api":true,"egressDefault":true,` +
	`"divert":true,"divertLinkLocal":true},"run":{"hostname":true,"isolation":true,"processShares":true}}}`

// The reports of a hull whose process sandbox runs under hull's init, as
// `hull version --json` prints them under capabilities.run, with processInit
// and processIdle together as hull reports them. On macOS processInitReport
// also takes the proxy. On Linux linuxInitReport takes the shares and a user
// namespace.
const (
	processInitReport = `{"version":"v0.5.0","capabilities":{"gateway":{"api":true,"egressDefault":true,` +
		`"divert":true,"divertLinkLocal":true},"run":{"hostname":true,"isolation":true,"processShares":true,` +
		`"processInit":true,"processIdle":true,"processProxy":true}}}`
	linuxInitReport = `{"version":"v0.5.0","capabilities":{"gateway":{"api":true,"egressDefault":true,` +
		`"divert":true,"divertLinkLocal":true},"run":{"hostname":true,"isolation":true,"processShares":true,` +
		`"processInit":true,"processIdle":true,"processUserns":true}}}`
)

// forgetReport drops what brig kept of bin's version report, now and when
// the test ends. hullReports keeps one answer per binary, so a case that
// changes a double's report after the first question reads the old answer
// without it, and the next test that reuses the path would read this one's.
func forgetReport(t *testing.T, bin string) {
	t.Helper()
	hullReports.Delete(bin)
	t.Cleanup(func() { hullReports.Delete(bin) })
}

// processDouble is a hull that logs every call and answers what a process
// run asks: its version, its report, `run`, `inspect`, `ps`, `logs`, `stop`
// and `rm`. Each answer is a file beside it, so a test changes one without
// quoting shell.
type processDouble struct {
	bin, log, dir string
}

// newProcessDouble writes a hull whose report takes --isolation, whose
// inspect records a process instance, and whose ps lists it running.
//
// The ps table is the one hull prints, header included (hull's
// cmd/hull/instancelist.go, and the hull v0.3.4-0.20261211134013 binary this
// was checked against):
//
//	ID  STATUS  EXIT  PID  IP  CREATED  ISOLATION
//
// ISOLATION is the last column, so Running and List, which read fields 0
// and 1, read a process row as they read a microVM's.
//
// inspect.extra holds JSON members the inspect record carries besides its
// own, such as "init":"hull", and is empty by default.
func newProcessDouble(t *testing.T) *processDouble {
	t.Helper()
	scratchIsolatedDir(t)
	old := processSettle
	processSettle = 0
	t.Cleanup(func() { processSettle = old })
	dir := t.TempDir()
	d := &processDouble{bin: filepath.Join(dir, "hull"), log: filepath.Join(dir, "calls"), dir: dir}
	d.set(t, "version", "hull v0.4.0 (abc1234, 2026-12-11, go1.26.11, darwin/arm64)\n")
	d.set(t, "report", processReport+"\n")
	d.set(t, "isolation", "process")
	d.set(t, "state", "running")
	d.set(t, "run.err", "")
	d.set(t, "run.exit", "0")
	d.set(t, "logs", "")
	d.set(t, "inspect.extra", "")
	script := "#!/bin/sh\n" +
		"D='" + dir + "'\n" +
		"echo \"$*\" >> \"$D/calls\"\n" +
		"case \"$1\" in\n" +
		"--version) cat \"$D/version\"; exit 0;;\n" +
		"version) [ \"$2\" = --json ] && { cat \"$D/report\"; exit 0; }; exit 1;;\n" +
		"run) cat \"$D/run.err\" >&2; exit $(cat \"$D/run.exit\");;\n" +
		"inspect) X=$(cat \"$D/inspect.extra\"); [ -n \"$X\" ] && X=\",$X\"\n" +
		"    printf '{\"id\":\"%s\",\"isolation\":\"%s\",\"logFile\":\"%s/log\"%s," +
		"\"boundary\":{\"type\":\"process\",\"sharedKernel\":true," +
		"\"mechanism\":\"a host process under Seatbelt (sandbox-exec)\"}}\\n' " +
		"\"$2\" \"$(cat \"$D/isolation\")\" \"$D\" \"$X\"; exit 0;;\n" +
		"ps) echo 'ID       STATUS   EXIT  PID   IP  CREATED               ISOLATION'\n" +
		"    echo \"brig-s   $(cat \"$D/state\")  0     4242  -   2026-12-11T10:00:00Z  $(cat \"$D/isolation\")\"; exit 0;;\n" +
		"logs) cat \"$D/logs\"; exit 0;;\n" +
		"esac\n" +
		"exit 0\n"
	if err := os.WriteFile(d.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *processDouble) set(t *testing.T, file, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(d.dir, file), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (d *processDouble) calls() string {
	blob, _ := os.ReadFile(d.log)
	return string(blob)
}

// asked reports whether the double was called with a line that starts with
// verb and a space.
func (d *processDouble) asked(verb string) bool {
	for _, line := range strings.Split(d.calls(), "\n") {
		if strings.HasPrefix(line, verb+" ") {
			return true
		}
	}
	return false
}

// macProcessSpec is a process run on macOS as wrap hands it: the workspace
// and the project at their own paths, the broker's loopback port, and the
// fields a microVM run carries, which a process run must not pass on.
func macProcessSpec() RunSpec {
	return RunSpec{Name: "s", Image: "img", Digest: "sha256:abc", Net: "none",
		Isolation: IsolationModeProcess, IsolationSetting: "--isolation process",
		LoopbackPorts: []int{4242},
		Shares: []Share{
			{Host: "/Users/x/ws", Guest: "/Users/x/ws"},
			{Host: "/Users/x/proj", Guest: "/Users/x/proj"},
		},
		Env: []Var{{Name: "K", Value: "V"}},
		// What a microVM run carries and hull refuses on a process run.
		Mem: 2048, CPUs: 2, Hostname: "s", Hypervisor: "hvi", RootfsType: "block",
		RootfsMode: RootfsModeOverlayBlock, GenericBoot: true,
		BootAssets: BootAssets{Kernel: "/assets/vmlinux", Initrd: "/assets/initrd"},
	}
}

// processVMFlags are the flags hull refuses on a process run on macOS, or
// that make sense for a VM alone.
var processVMFlags = []string{"--mem", "--cpus", "--hostname", "--hypervisor", "--shared-dir", "--rootfs-type",
	"--gui", "--gui-title", "--annotation", "--gateway-sock", "--gateway-cidr", "--no-boot-assets"}

// The whole command line of a process run on macOS, pinned: the isolation,
// no network, the broker's port, each share as a volume at its own path, the
// variables as names with their values in the environment, and the image
// with its digest under the keep-alive. Nothing a microVM run passes.
func TestProcessRunArgsOnMacOSCarryOnlyWhatHullTakes(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	t.Setenv("BRIG_ENV_ARGV", "")
	args, env, err := processRunArgs(macProcessSpec(), ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name s --isolation process --net none --pull missing --allow-loopback-port 4242 " +
		"-v /Users/x/ws -v /Users/x/proj --env K img@sha256:abc sleep 2147483647"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("argv\n got %s\nwant %s", got, want)
	}
	if strings.Join(env, " ") != "K=V" {
		t.Errorf("env %q, want K=V alone", env)
	}
	for _, a := range args {
		for _, f := range processVMFlags {
			if a == f {
				t.Errorf("%s reached a process run: %v", f, args)
			}
		}
	}
	for _, e := range env {
		if strings.HasPrefix(e, "HULL_ROOTFS_MODE=") {
			t.Errorf("the rootfs mode reached a process run: %q", env)
		}
	}
}

// BSD sleep takes no "infinity", so the keep-alive is the largest number of
// seconds it takes, after the image; with execHost, after hull's `--`.
func TestProcessRunArgsEndInAKeepaliveMacOSAccepts(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	args, _, err := processRunArgs(macProcessSpec(), ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if tail := strings.Join(args[len(args)-3:], " "); tail != "img@sha256:abc sleep "+processKeepaliveMac {
		t.Errorf("an image run ends %q", tail)
	}
	spec := macProcessSpec()
	spec.ExecHost = "/opt/agent/bin/codex"
	args, _, err = processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if tail := strings.Join(args[len(args)-4:], " "); tail != "--exec-host /bin/sleep -- "+processKeepaliveMac {
		t.Errorf("an execHost run ends %q", tail)
	}
	for _, a := range args {
		if a == "infinity" {
			t.Errorf("a macOS run was handed a keep-alive BSD sleep refuses: %v", args)
		}
	}
}

// Each loopback port once, in order, and each share as a volume, read-only
// where it is.
func TestProcessRunArgsHandTheLoopbackPortsAndVolumes(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	spec := macProcessSpec()
	spec.LoopbackPorts = []int{5000, 4242, 5000}
	spec.Shares = append(spec.Shares, Share{Host: "/opt/ref", Guest: "/opt/ref", ReadOnly: true})
	args, _, err := processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.Contains(got, "--pull missing --allow-loopback-port 4242 --allow-loopback-port 5000 -v ") {
		t.Errorf("the ports are not each once and in order: %s", got)
	}
	if !strings.Contains(got, "-v /Users/x/ws -v /Users/x/proj -v /opt/ref:ro --env") {
		t.Errorf("the volumes are not the shares: %s", got)
	}

	spec.LoopbackPorts = nil
	args, _, err = processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(args, " "), "--allow-loopback-port") {
		t.Errorf("a run with no routes was allowed a loopback port: %v", args)
	}

	// A port that is not one is refused, not handed to hull.
	spec.LoopbackPorts = []int{0}
	if _, _, err := processRunArgs(spec, ProcessCaps{}, ""); err == nil {
		t.Error("port 0 was handed to hull")
	}
}

// With execHost the instance runs /bin/sleep from the host and no image. The
// agent's directory is a read-only volume when it is under the home, where
// Seatbelt closes reads, and nothing is added for one elsewhere, which is
// readable as the rest of the system is, or for one a share already holds.
func TestProcessRunArgsWithExecHostRunNoImage(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	spec := macProcessSpec()
	spec.ExecHost = "/Users/x/tools/codex"
	args, _, err := processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.Contains(got, "-v /Users/x/proj -v /Users/x/tools:ro --env K") {
		t.Errorf("the agent's directory is not a read-only volume: %s", got)
	}
	if !strings.HasSuffix(got, "--env K --exec-host /bin/sleep -- 2147483647") {
		t.Errorf("an execHost run does not end in the host sleep: %s", got)
	}
	if strings.Contains(got, "img") {
		t.Errorf("an execHost run named the image: %s", got)
	}

	spec.ExecHost = "/opt/agent/bin/codex"
	args, _, err = processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.Join(args, " "), "-v "); n != 2 {
		t.Errorf("an agent outside the home added a volume: %v", args)
	}

	spec.ExecHost = "/Users/x/ws/bin/codex"
	args, _, err = processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(strings.Join(args, " "), "-v "); n != 2 {
		t.Errorf("an agent in a share added a volume: %v", args)
	}
}

// linuxProcessSpec is a process run on Linux: networked, with the limits
// and a stored secret, and the fields a generic microVM boot carries.
func linuxProcessSpec() RunSpec {
	return RunSpec{Name: "brig-s", Image: "ghcr.io/x/img:1", Digest: "sha256:abc", Net: "shared",
		Isolation: IsolationModeProcess, Mem: 2048, CPUs: 2, Hostname: "brig-s",
		GenericBoot: true, Hypervisor: "hvi",
		BootAssets: BootAssets{Kernel: "/assets/vmlinux", Initrd: "/assets/initrd"},
		Env:        []Var{{Name: "API_KEY", Value: "s3cret-value", Secret: true}},
	}
}

// The whole command line of a process run on Linux, pinned: the gateway
// pair and the limits as a microVM's, the snapshotter, and the image under
// GNU sleep's infinity.
func TestLinuxProcessRunArgsJoinTheGateway(t *testing.T) {
	overlayHost(t)
	args, env, err := linuxProcessRunArgs(linuxProcessSpec(), ProcessCaps{}, testGatewaySock, testGatewayCIDR, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name brig-s --isolation process --net shared --pull missing --mem 2048 --cpus 2 " +
		"--hostname brig-s --gateway-sock " + testGatewaySock + " --gateway-cidr " + testGatewayCIDR +
		" --snapshotter overlayfs --env API_KEY ghcr.io/x/img@sha256:abc sleep infinity"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("argv\n got %s\nwant %s", got, want)
	}
	if strings.Join(env, " ") != "API_KEY=s3cret-value" {
		t.Errorf("env %q", env)
	}

	// Offline: no gateway.
	spec := linuxProcessSpec()
	spec.Net = "none"
	args, _, err = linuxProcessRunArgs(spec, ProcessCaps{}, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, " "); !strings.Contains(got, "--net none") || strings.Contains(got, "--gateway") {
		t.Errorf("an offline run: %s", got)
	}

	// A networked run with no gateway would land on hull's CNI bridge.
	if _, _, err := linuxProcessRunArgs(linuxProcessSpec(), ProcessCaps{}, "", "", ""); err == nil {
		t.Error("a networked process run was built with no gateway")
	}
}

// A process run on Linux mounts the workspace at the guest home and the
// project with --shared-dir, as a microVM there does, and passes no boot
// asset or monitor, which hull refuses for a process.
func TestLinuxProcessRunArgsShareTheWorkspace(t *testing.T) {
	overlayHost(t)
	spec := linuxProcessSpec()
	spec.Shares = []Share{{Host: "/host/home", Guest: "/home/agent"}, {Host: "/host/ref", Guest: "/work/ref",
		ReadOnly: true}}
	args, _, err := linuxProcessRunArgs(spec, ProcessCaps{}, testGatewaySock, testGatewayCIDR, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.Contains(got, "--shared-dir /host/home:/home/agent --shared-dir /host/ref:/work/ref:ro") {
		t.Errorf("the shares are not mounted: %s", got)
	}
	for _, a := range args {
		switch a {
		case "--no-boot-assets", "--annotation", "--hypervisor", "--rootfs-type", "--gui":
			t.Errorf("%s reached a process run on Linux: %v", a, args)
		}
	}
	if err := linuxProcessSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("a share on Linux: %v", err)
	}
}

// hull on Linux takes a share for a process sandbox only when its report
// says run.processShares, and brig mounts the workspace into every one, so a
// hull without the key is refused by its binary, its version and the key
// before anything boots, as a bad runtime. The macOS hull is not asked.
func TestALinuxHullWithoutProcessSharesIsRefusedByName(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "version", "hull v0.4.0 (abc1234, 2026-12-11, go1.26.11, linux/amd64)\n")
	d.set(t, "report", `{"version":"v0.4.0","capabilities":{"run":{"hostname":true,"isolation":true}}}`+"\n")
	spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess,
		Shares: []Share{{Host: "/host/home", Guest: "/home/agent"}}}
	h := &hull{bin: d.bin, linux: true}
	err := h.CanRun(spec)
	var noShares *HullNoProcessSharesError
	if !errors.As(err, &noShares) || !errors.Is(err, ErrBadRuntime) {
		t.Fatalf("a hull without run.processShares: %v", err)
	}
	for _, want := range []string{d.bin, "is 0.4.0", "run.processShares", "Upgrade hull"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if err := h.Run(spec); !errors.As(err, &noShares) {
		t.Errorf("Run on a hull without run.processShares: %v", err)
	}
	if d.asked("run") {
		t.Errorf("the hull was asked to boot: %q", d.calls())
	}
	spec.Shares = nil
	if err := (&hull{bin: d.bin}).CanRun(spec); err != nil {
		t.Errorf("the macOS hull was refused for a Linux capability: %v", err)
	}

	withShares := newProcessDouble(t)
	if err := (&hull{bin: withShares.bin, linux: true}).CanRun(spec); err != nil {
		t.Errorf("a hull with run.processShares: %v", err)
	}
}

// A hull whose report does not say run.isolation is refused by its binary
// and version before anything boots, as a bad runtime.
func TestAnOldHullRefusesProcessIsolationByVersion(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "version", "hull v0.3.0 (abc1234, 2026-10-01, go1.26.4, darwin/arm64)\n")
	d.set(t, "report", `{"version":"v0.3.0","capabilities":{"run":{"hostname":true}}}`+"\n")
	spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess}
	for _, linux := range []bool{false, true} {
		h := &hull{bin: d.bin, linux: linux}
		err := h.CanRun(spec)
		var old *HullNoProcessError
		if !errors.As(err, &old) || !errors.Is(err, ErrBadRuntime) {
			t.Fatalf("linux=%v: an old hull: %v", linux, err)
		}
		if !strings.Contains(err.Error(), d.bin) || !strings.Contains(err.Error(), "0.3.0") {
			t.Errorf("linux=%v: the refusal does not name the binary and version: %v", linux, err)
		}
		if err := h.Run(spec); !errors.As(err, &old) {
			t.Errorf("linux=%v: Run on an old hull: %v", linux, err)
		}
	}
	if d.asked("run") {
		t.Errorf("an old hull was asked to boot: %q", d.calls())
	}
	// A microVM run on the same hull is untouched.
	if err := (&hull{bin: d.bin}).CanRun(RunSpec{Name: "brig-s", Image: "img", Net: "none", Hypervisor: "vz"}); err != nil {
		t.Errorf("a microVM run on an old hull: %v", err)
	}
}

// Seatbelt matches loopback ports alone, so an allow rule that names a host
// or a range is a capability the path cannot enforce, on any network the
// spec names.
func TestMacOSProcessRefusesHostAndCIDRAllowRules(t *testing.T) {
	for _, rule := range []Rule{{Host: "example.com"}, {CIDR: "10.0.0.0/8"}} {
		for _, net := range []string{"none", "isolated", ""} {
			spec := RunSpec{Name: "s", Image: "img", Net: net, Isolation: IsolationModeProcess,
				Egress: Egress{Default: "deny", Allow: []Rule{rule}}}
			err := processSupports(spec, ProcessCaps{})
			var ce *CapabilityError
			if !errors.As(err, &ce) {
				t.Fatalf("%+v on %q: %v", rule, net, err)
			}
			if ce.Path != macProcessPath || ce.State != CannotEnforce || ce.Property != EgressPolicy ||
				ce.Why != processEgressWhy {
				t.Errorf("%+v on %q: %+v", rule, net, ce)
			}
			if !strings.Contains(err.Error(), "Seatbelt matches loopback ports only") {
				t.Errorf("the refusal does not quote the Seatbelt reason: %v", err)
			}
		}
	}
}

// A policy that denies, and allows nothing by name, holds on a sandbox that
// reaches no address at all.
func TestMacOSProcessAcceptsADenyOnlyPolicy(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	for _, e := range []Egress{
		{Default: "deny"},
		{Default: "deny", Deny: []Rule{{Host: "example.com"}, {CIDR: "10.0.0.0/8"}}},
		{Default: "allow", Deny: []Rule{{Host: "example.com"}}},
		{},
	} {
		spec := macProcessSpec()
		spec.Egress = e
		if err := processSupports(spec, ProcessCaps{}); err != nil {
			t.Errorf("%+v was refused: %v", e, err)
		}
	}
}

// A published port, a window, a shared network and a route at brig.internal
// are each refused by name, and Run asks hull for nothing but its report
// before it refuses.
func TestMacOSProcessRefusesPublishGUIAndASharedNetwork(t *testing.T) {
	d := newProcessDouble(t)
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
		{"publish", func(s *RunSpec) { s.Publish = pub }, "no gateway to publish a port on"},
		{"gui", func(s *RunSpec) { s.GUI = true }, "graphical window"},
		{"shared", func(s *RunSpec) { s.Net = "shared" }, "has no IP network"},
		{"brig.internal", func(s *RunSpec) { s.Egress.Divert.BrigInternal = true }, "brig.internal"},
		{"divert", func(s *RunSpec) { s.Egress.Divert.Routes = []DivertRoute{{}} }, "brig.internal"},
	} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess}
		c.edit(&spec)
		err := h.Run(spec)
		if err == nil || !strings.Contains(err.Error(), c.says) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	for _, verb := range []string{"run", "inspect", "ps"} {
		if d.asked(verb) {
			t.Errorf("a refused run asked hull to %s: %q", verb, d.calls())
		}
	}
}

// hull mounts a volume at its own path alone, so a share brig would mount
// elsewhere is refused.
func TestMacOSProcessRefusesAShareAtAnotherGuestPath(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	spec := macProcessSpec()
	spec.Shares = []Share{{Host: "/Users/x/ws", Guest: "/home/agent"}}
	err := processSupports(spec, ProcessCaps{})
	if err == nil || !strings.Contains(err.Error(), "/home/agent is not /Users/x/ws") {
		t.Errorf("a share at another path: %v", err)
	}
}

// hull gives writes back under the home and /Volumes alone, and refuses a
// read-write volume anywhere else at boot; brig refuses it first. Read-only,
// it is readable as the rest of the system is. A volume that is or holds the
// home is refused whatever its mode.
func TestMacOSProcessRefusesAReadWriteShareOutsideTheHome(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	for _, host := range []string{"/tmp/ws", "/opt/work", "/Users/y/ws", "/Users/xy/ws"} {
		spec := macProcessSpec()
		spec.Shares = []Share{{Host: host, Guest: host}}
		err := processSupports(spec, ProcessCaps{})
		if err == nil || !strings.Contains(err.Error(), "-v "+host) || !strings.Contains(err.Error(), "/Volumes") {
			t.Errorf("a read-write %s: %v", host, err)
		}
		spec.Shares[0].ReadOnly = true
		if err := processSupports(spec, ProcessCaps{}); err != nil {
			t.Errorf("a read-only %s: %v", host, err)
		}
	}
	for _, host := range []string{"/Users/x/ws", "/Volumes/Ext/ws"} {
		spec := macProcessSpec()
		spec.Shares = []Share{{Host: host, Guest: host}}
		if err := processSupports(spec, ProcessCaps{}); err != nil {
			t.Errorf("a read-write %s: %v", host, err)
		}
	}
	for _, host := range []string{"/Users/x", "/Users", "/Volumes"} {
		spec := macProcessSpec()
		spec.Shares = []Share{{Host: host, Guest: host, ReadOnly: true}}
		if err := processSupports(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "is or holds") {
			t.Errorf("a volume of %s: %v", host, err)
		}
	}
}

// A path hull would write into a Seatbelt profile with a character that does
// not print is refused by the name of what it is, the share or the agent.
func TestMacOSProcessRefusesANonPrintablePath(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	bad := "/Users/x/ws\n(allow default)"
	spec := macProcessSpec()
	spec.Shares = []Share{{Host: bad, Guest: bad}}
	if err := processSupports(spec, ProcessCaps{}); err == nil || !strings.HasPrefix(err.Error(), "the shared directory ") {
		t.Errorf("a share: %v", err)
	}
	spec = macProcessSpec()
	spec.ExecHost = "/Users/x/tools/\x1b[2Jcodex"
	if err := processSupports(spec, ProcessCaps{}); err == nil || !strings.HasPrefix(err.Error(), "process.execHost ") {
		t.Errorf("an execHost: %v", err)
	}
	spec.ExecHost = "/Users/x/codex"
	if err := processSupports(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "would open /Users/x,") {
		t.Errorf("an execHost in the home itself: %v", err)
	}
	spec.ExecHost = "/Users/x/tools/codex"
	if err := processSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("an execHost in a directory of its own: %v", err)
	}
}

// Each --exec-host refusal of hull's is brig's before the boot, in brig's
// words: brig hands hull /bin/sleep and execs the agent beside it, so hull
// never checks the agent binary itself. A binary the agent could write, one
// in hull's store, and one whose directory would open a closed root are
// refused; one beside the shares, under the home or outside it, and one in a
// read-only share, run.
func TestMacOSProcessMirrorsHullsExecHostRefusals(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	for _, tc := range []struct{ bin, want string }{
		{"/Users/x/ws/bin/codex", "inside /Users/x/ws, which the sandbox mounts read-write as its workspace"},
		{"/Users/x/ws/codex", "inside /Users/x/ws, which the sandbox mounts read-write"},
		{"/Users/x/proj/node_modules/.bin/codex", "inside /Users/x/proj, which the sandbox mounts read-write"},
		{"/Users/x/.hull/store/images/x/codex", "inside hull's store /Users/x/.hull/store"},
		{"/Users/x/codex", "hull opens the binary's directory /Users/x for read, and that would open /Users/x,"},
		{"/Users/x/.hull/codex", "and that would open /Users/x/.hull/store,"},
		{"/Volumes/codex", "and that would open /Volumes,"},
	} {
		spec := macProcessSpec()
		spec.ExecHost = tc.bin
		err := processSupports(spec, ProcessCaps{})
		if err == nil || !strings.HasPrefix(err.Error(), "process.execHost "+tc.bin+": ") ||
			!strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.bin, err, tc.want)
		}
	}
	for _, bin := range []string{"/Users/x/tools/codex", "/Users/x/.local/bin/codex", "/opt/agent/bin/codex",
		"/usr/local/bin/codex", "/Volumes/Ext/bin/codex"} {
		spec := macProcessSpec()
		spec.ExecHost = bin
		if err := processSupports(spec, ProcessCaps{}); err != nil {
			t.Errorf("%s: %v", bin, err)
		}
	}
	spec := macProcessSpec()
	spec.Shares[1].ReadOnly = true
	spec.ExecHost = "/Users/x/proj/bin/codex"
	if err := processSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("a binary in a read-only share: %v", err)
	}
	// Seatbelt matches the real path, so a link out of a safe directory into
	// the workspace is refused for where it leads.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	ws, tools := filepath.Join(home, "ws"), filepath.Join(home, "tools")
	for _, d := range []string{filepath.Join(ws, "bin"), tools} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(ws, "bin", "codex"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(ws, "bin", "codex"), filepath.Join(tools, "codex")); err != nil {
		t.Fatal(err)
	}
	spec = RunSpec{Name: "s", Isolation: IsolationModeProcess, Net: "none",
		Shares: []Share{{Host: ws, Guest: ws}}, ExecHost: filepath.Join(tools, "codex")}
	if err := processSupports(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "inside "+ws+",") {
		t.Errorf("a link into the workspace: %v", err)
	}
}

// brig's own directories stay closed to a process sandbox: the state
// directory, with the broker's keys and every sandbox's home, and the
// gateway directory, with the gateways' sockets, wherever the variables put
// them. An execHost whose directory is, holds or lies under one is refused,
// as is a read-only share that is, holds or lies under one, and a read-write
// share that is or holds one. The workspace, a read-write share under the
// state directory, runs.
func TestAProcessSandboxIsRefusedBrigsOwnDirectories(t *testing.T) {
	const own = "brig's own state"
	t.Setenv("HOME", "/Users/x")
	t.Setenv("BRIG_STATE_DIR", "")
	t.Setenv("BRIG_GATEWAY_DIR", "")
	t.Setenv("BRIG_GATEWAY_SOCK", "")
	refused := func(t *testing.T, what string, spec RunSpec, linux bool) {
		t.Helper()
		check := func(spec RunSpec) error { return processSupports(spec, ProcessCaps{}) }
		if linux {
			check = func(spec RunSpec) error { return linuxProcessSupports(spec, ProcessCaps{}) }
		}
		if err := check(spec); err == nil || !strings.Contains(err.Error(), own) {
			t.Errorf("%s: %v, want the refusal naming %s", what, err, own)
		}
	}
	for _, bin := range []string{"/Users/x/.brig/codex", "/Users/x/.brig/host/codex",
		"/Users/x/.brig/host/broker/codex", "/Users/x/.brig/homes/brig-other/bin/codex"} {
		spec := macProcessSpec()
		spec.ExecHost = bin
		refused(t, bin, spec, false)
	}
	for _, share := range []Share{
		{Host: "/Users/x/.brig", Guest: "/Users/x/.brig", ReadOnly: true},
		{Host: "/Users/x/.brig/host", Guest: "/Users/x/.brig/host", ReadOnly: true},
		{Host: "/Users/x/.brig/homes/brig-other", Guest: "/Users/x/.brig/homes/brig-other", ReadOnly: true},
		{Host: "/Users/x/.brig", Guest: "/Users/x/.brig"},
	} {
		spec := macProcessSpec()
		spec.Shares = append(spec.Shares, share)
		refused(t, fmt.Sprintf("the share %+v", share), spec, false)
	}
	spec := macProcessSpec()
	spec.Shares[0] = Share{Host: "/Users/x/.brig/homes/brig-s", Guest: "/Users/x/.brig/homes/brig-s"}
	if err := processSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("the workspace under the state directory: %v", err)
	}

	// Moved by the variables, outside the home.
	t.Setenv("BRIG_STATE_DIR", "/opt/brigstate")
	t.Setenv("BRIG_GATEWAY_DIR", "/srv/gw")
	for _, bin := range []string{"/opt/brigstate/bin/codex", "/opt/codex", "/srv/gw/codex", "/srv/codex"} {
		spec := macProcessSpec()
		spec.ExecHost = bin
		refused(t, bin, spec, false)
	}
	for _, bin := range []string{"/opt/agent/bin/codex", "/Users/x/.brig/codex"} {
		spec := macProcessSpec()
		spec.ExecHost = bin
		if err := processSupports(spec, ProcessCaps{}); err != nil {
			t.Errorf("%s, outside the moved state: %v", bin, err)
		}
	}
	lspec := RunSpec{Name: "brig-s", Image: "img", Net: "shared", Isolation: IsolationModeProcess,
		Shares: []Share{{Host: "/srv/gw", Guest: "/srv/gw", ReadOnly: true}}}
	refused(t, "a Linux share of the gateway directory", lspec, true)
	lspec.Shares = []Share{{Host: "/opt/brigstate/homes/brig-other", Guest: "/ref", ReadOnly: true}}
	refused(t, "a Linux share of another sandbox's home", lspec, true)

	// Seatbelt matches the real path: a link from a safe directory into the
	// state directory is refused for where it leads.
	base, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	state, tools := filepath.Join(base, "state"), filepath.Join(base, "tools")
	for _, d := range []string{filepath.Join(state, "host"), tools} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(state, "host", "codex"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(state, "host", "codex"), filepath.Join(tools, "codex")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_STATE_DIR", state)
	spec = macProcessSpec()
	spec.ExecHost = filepath.Join(tools, "codex")
	refused(t, "a link into the state directory", spec, false)
}

// hull's process isolation on Linux shows no window, and runs a host binary
// only from a directory hull would share: /usr/local/bin lies under /usr. A
// binary in a directory of its own boots. A share, a published port and a
// policy are carried as a microVM's are.
func TestLinuxProcessRefusesExecHostAndAWindow(t *testing.T) {
	spec := RunSpec{Name: "brig-s", Image: "img", Net: "shared", Isolation: IsolationModeProcess,
		Shares: []Share{{Host: "/srv/ref", Guest: "/srv/ref", ReadOnly: true}}}
	if err := linuxProcessSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("a read-only share: %v", err)
	}
	spec.Shares = nil
	spec.ExecHost = "/usr/local/bin/codex"
	if err := linuxProcessSupports(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "lies under /usr, a system directory") {
		t.Errorf("an execHost under /usr: %v", err)
	}

	// The positive case: a binary under t.TempDir(), which lies under /tmp or
	// /var, with the system directories and the passwd homes the test's own.
	d := newProcessDouble(t)
	d.set(t, "version", "hull v0.5.0 (abc1234, 2026-12-11, go1.26.11, linux/amd64)\n")
	overlayHost(t)
	execHostSeams(t, nil, "", os.Getenv("HOME"))
	dir, bin := execHostTool(t)
	boot := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess,
		ExecHost: bin, ExecHostDir: dir}
	if err := (&hull{bin: d.bin, linux: true}).Run(boot); err != nil {
		t.Fatalf("a binary in a directory of its own: %v", err)
	}
	if !strings.Contains(d.calls(), " --shared-dir "+dir+":"+dir+":ro ") {
		t.Errorf("the binary's directory was not shared read-only: %q", d.calls())
	}

	spec.ExecHost = ""
	spec.GUI = true
	if err := linuxProcessSupports(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "graphical window") {
		t.Errorf("a window: %v", err)
	}
	spec.GUI = false
	spec.Publish, _ = ParsePublications([]string{"18080:80"})
	spec.Egress = Egress{Default: "deny", Allow: []Rule{{Host: "example.com"}}}
	if err := linuxProcessSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("a published port and a policy on Linux: %v", err)
	}
	spec.Net = "none"
	if err := linuxProcessSupports(spec, ProcessCaps{}); err == nil {
		t.Error("an offline process run published a port")
	}
}

// A hull that booted the sandbox as anything but a process is not taken at
// its word: the sandbox is stopped and removed, and the run refused.
func TestRunStopsASandboxHullBootedWithAnotherIsolation(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess}

	// The positive control: hull says process, and ps lists it running.
	if err := h.Run(spec); err != nil {
		t.Fatalf("a process boot hull reported as process: %v", err)
	}
	if !d.asked("run") || !strings.Contains(d.calls(), "--isolation process") {
		t.Fatalf("hull was not asked for a process: %q", d.calls())
	}
	if d.asked("stop") || d.asked("rm") {
		t.Errorf("a good boot was stopped: %q", d.calls())
	}

	d.set(t, "isolation", "microvm")
	d.set(t, "calls", "")
	err := h.Run(spec)
	want := "hull booted brig-s as microVM, and brig asked for process isolation; the sandbox was stopped and removed"
	if err == nil || err.Error() != want {
		t.Fatalf("a microVM boot: %v\nwant %s", err, want)
	}
	if !d.asked("stop") || !d.asked("rm") {
		t.Errorf("the microVM was not stopped and removed: %q", d.calls())
	}
}

// A process that exited right after it started leaves nothing to exec in.
// The run says why, with what to change, quotes the first lines of its log,
// and removes the sandbox.
func TestRunRemovesAProcessSandboxThatExitedAtOnce(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "state", "exited")
	d.set(t, "logs", "usage: agent [flags]\nunknown argument: sleep\nl3\nl4\nl5\nl6 not quoted\n")
	h := &hull{bin: d.bin}
	err := h.Run(RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess})
	if err == nil {
		t.Fatal("a process that exited at once was reported as up")
	}
	msg := err.Error()
	for _, want := range []string{"exited right after it started", "ENTRYPOINT", "process.execHost",
		"the sandbox was removed", "unknown argument: sleep", "l5"} {
		if !strings.Contains(msg, want) {
			t.Errorf("the refusal does not say %q: %s", want, msg)
		}
	}
	if strings.Contains(msg, "l6") {
		t.Errorf("more than five lines of the log were quoted: %s", msg)
	}
	if !d.asked("rm") {
		t.Errorf("the exited sandbox was not removed: %q", d.calls())
	}
}

// hull refuses an image with no darwin entry at boot, and the refusal says
// what to do instead, whether the boot's output was held or streamed.
func TestABootRefusedForItsPlatformNamesExecHost(t *testing.T) {
	d := newProcessDouble(t)
	d.set(t, "run.err", "error: image img has no platform darwin/arm64; its index carries linux/amd64, linux/arm64\n")
	d.set(t, "run.exit", "1")
	h := &hull{bin: d.bin}
	for _, progress := range []bool{false, true} {
		spec := RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess}
		var live strings.Builder
		if progress {
			spec.Progress = &live
		}
		err := h.Run(spec)
		if err == nil || !strings.Contains(err.Error(), "process.execHost") ||
			!strings.Contains(err.Error(), "no darwin entry") {
			t.Errorf("progress=%v: %v", progress, err)
		}
	}
	if d.asked("inspect") {
		t.Errorf("a boot that failed was inspected: %q", d.calls())
	}
}

// SandboxIsolation reads `hull inspect` of the sandbox asked, and a hull that
// cannot answer is an error, never a microVM.
func TestHullReadsASandboxIsolationFromInspect(t *testing.T) {
	d := newProcessDouble(t)
	h := &hull{bin: d.bin}
	got, err := h.SandboxIsolation("brig-s")
	if err != nil {
		t.Fatal(err)
	}
	if got.Boundary != BoundaryProcess || !strings.Contains(got.Detail, "Seatbelt") ||
		!strings.Contains(got.Setting, "brig-s") {
		t.Errorf("a process record read as %+v", got)
	}
	if !strings.Contains(d.calls(), "inspect brig-s") {
		t.Errorf("hull was not asked to inspect brig-s: %q", d.calls())
	}
	d.set(t, "isolation", "microvm")
	if got, err := h.SandboxIsolation("brig-s"); err != nil || got.Boundary != BoundaryVM {
		t.Errorf("a microVM record read as %+v, %v", got, err)
	}
	var _ SandboxIsolator = h
	if _, err := (&hull{bin: brokenBin(t)}).SandboxIsolation("brig-s"); err == nil {
		t.Error("a hull that could not be asked gave an isolation")
	}
}

// The ISOLATION row of a process run names the host's mechanism, says it
// shares the host kernel, and carries the setting that chose it; it names
// no backend.
func TestHullReportsAProcessBoundaryPerHost(t *testing.T) {
	spec := RunSpec{Name: "brig-s", Isolation: IsolationModeProcess, Hypervisor: "vz",
		IsolationSetting: "BRIG_ISOLATION=process"}
	for _, c := range []struct {
		linux bool
		says  string
	}{
		{false, "hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel"},
		{true, "hull, a host process under runc through containerd (seccomp, capability set, no_new_privs, " +
			"AppArmor where enforced), with no user namespace: the process shares the host kernel"},
	} {
		// A hull that reports no init: the row reads the report, and the
		// hull on PATH would read as whatever it is.
		h := &hull{bin: newProcessDouble(t).bin, linux: c.linux}
		got := h.Isolation(spec)
		if got.Boundary != BoundaryProcess || got.Detail != c.says || got.Setting != "BRIG_ISOLATION=process" {
			t.Errorf("linux=%v: %+v", c.linux, got)
		}
		if b := h.Backend(spec); b != "" {
			t.Errorf("linux=%v: a process run names backend %q", c.linux, b)
		}
		if RequireMicroVM(got) == nil {
			t.Errorf("linux=%v: a process boundary passed as a microVM", c.linux)
		}
	}
}

// An execHost that is a link into another directory under the home needs that
// directory open too: Seatbelt checks the path the exec resolves to.
func TestProcessRunArgsOpensTheDirectoryAnExecHostLinkResolvesTo(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	bin := filepath.Join(home, ".local", "bin")
	ver := filepath.Join(home, ".local", "share", "claude", "versions")
	for _, d := range []string{bin, ver} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	target := filepath.Join(ver, "1.2.3")
	if err := os.WriteFile(target, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(bin, "claude")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	spec := macProcessSpec()
	spec.ExecHost = link
	args, _, err := processRunArgs(spec, ProcessCaps{}, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	for _, d := range []string{bin, ver} {
		if !strings.Contains(got, "-v "+d+":ro") {
			t.Errorf("%s is not a read-only volume: %s", d, got)
		}
	}
}
