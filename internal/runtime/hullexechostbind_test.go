package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The reports of a hull whose --idle takes --exec-host: processInitReport
// and linuxInitReport with run.processIdleExecHost, which hull prints true
// exactly when it prints processIdle.
var (
	processExecHostReport = strings.Replace(processInitReport, `"processIdle":true`,
		`"processIdle":true,"processIdleExecHost":true`, 1)
	linuxExecHostReport = strings.Replace(linuxInitReport, `"processIdle":true`,
		`"processIdle":true,"processIdleExecHost":true`, 1)
)

// lastRun is the last `run` line a double was called with.
func lastRun(d *processDouble) string {
	var run string
	for _, line := range strings.Split(d.calls(), "\n") {
		if strings.HasPrefix(line, "run ") {
			run = line
		}
	}
	return run
}

// hull reports processIdleExecHost on both hosts, and brig takes it only
// under the init, since it is a mode of --idle: a hull that prints it
// without the init, or without the key, gets the command line from before.
func TestIdleExecHostIsReadUnderTheInitOnBothHosts(t *testing.T) {
	for _, linux := range []bool{false, true} {
		report := processExecHostReport
		if linux {
			report = linuxExecHostReport
		}
		if caps := capsOf(t, report, linux); !caps.IdleExecHost || !caps.Init {
			t.Errorf("linux %v: a hull with the key reports %+v", linux, caps)
		}
		old := processInitReport
		if linux {
			old = linuxInitReport
		}
		if caps := capsOf(t, old, linux); caps.IdleExecHost {
			t.Errorf("linux %v: a hull without the key reports %+v", linux, caps)
		}
		noInit := strings.Replace(processReport, `"processShares":true`,
			`"processShares":true,"processIdle":true,"processIdleExecHost":true`, 1)
		if caps := capsOf(t, noInit, linux); caps.IdleExecHost || caps.Init {
			t.Errorf("linux %v: a hull with the key and no init reports %+v", linux, caps)
		}
	}
}

// On macOS a hull whose --idle takes --exec-host is handed the execHost run
// itself: --idle and --exec-host with the binary's real path and nothing
// after it, no image and no --pull, since nothing is pulled. The keepalive
// /bin/sleep is gone. hull opens the binary's directory, so brig hands no
// volume for it.
func TestAnExecHostRunOnMacOSIsHullsIdleExecHostRun(t *testing.T) {
	caps, old := capsOf(t, processExecHostReport, false), capsOf(t, processInitReport, false)
	t.Setenv("HOME", "/Users/x")
	t.Setenv("BRIG_ENV_ARGV", "")
	for _, bin := range []string{"/opt/agent/bin/codex", "/Users/x/tools/codex"} {
		spec := macProcessSpec()
		spec.ExecHost = bin
		args, env, err := processRunArgs(spec, caps, "")
		if err != nil {
			t.Fatal(err)
		}
		want := "run --detach --name s --isolation process --idle --net none --allow-loopback-port 4242 " +
			"-v /Users/x/ws -v /Users/x/proj --env K --exec-host " + bin
		if got := strings.Join(args, " "); got != want {
			t.Errorf("argv\n got %s\nwant %s", got, want)
		}
		if strings.Join(env, " ") != "K=V" {
			t.Errorf("env %q", env)
		}
	}
	// The old hull's command line is kept word for word: no --idle, the
	// sleep, and the agent's directory under the home as a volume.
	spec := macProcessSpec()
	spec.ExecHost = "/Users/x/tools/codex"
	args, _, err := processRunArgs(spec, old, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name s --isolation process --net none --pull missing --allow-loopback-port 4242 " +
		"-v /Users/x/ws -v /Users/x/proj -v /Users/x/tools:ro --env K --exec-host /bin/sleep -- " +
		processKeepaliveMac
	if got := strings.Join(args, " "); got != want {
		t.Errorf("a hull without the key\n got %s\nwant %s", got, want)
	}
}

// A process.execHost that is a link is handed to hull by its real path, and
// hull opens that directory. brig still execs the path the profile names,
// so the directory the link sits in is a read-only volume when it is under
// the home, and the one the link leads to is not, since hull opens it.
func TestAMacOSExecHostLinkIsBoundByItsRealPath(t *testing.T) {
	caps := capsOf(t, processExecHostReport, false)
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
	args, _, err := processRunArgs(spec, caps, "")
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.HasSuffix(got, " --exec-host "+target) {
		t.Errorf("hull is not handed the real path %s: %s", target, got)
	}
	if !strings.Contains(got, "-v "+bin+":ro") {
		t.Errorf("the link's directory %s is not a read-only volume: %s", bin, got)
	}
	if strings.Contains(got, "-v "+ver) {
		t.Errorf("the directory hull opens was handed as a volume too: %s", got)
	}
}

// The boot on macOS hands the stub hull what the argv says, per capability:
// the idle --exec-host run on a hull that takes it, and the /bin/sleep
// keepalive on one that does not. Either way the sandbox is checked as a
// process that stayed up.
func TestAMacOSExecHostBootHandsHullTheArgvPerCapability(t *testing.T) {
	for _, c := range []struct {
		report, tail string
		idle         bool
	}{
		{processExecHostReport, " --exec-host /opt/agent/bin/codex", true},
		{processInitReport, " --exec-host /bin/sleep -- " + processKeepaliveMac, false},
		{processReport, " --exec-host /bin/sleep -- " + processKeepaliveMac, false},
	} {
		d := newProcessDouble(t)
		d.set(t, "report", c.report+"\n")
		forgetReport(t, d.bin)
		spec := macProcessSpec()
		spec.ExecHost = "/opt/agent/bin/codex"
		// The double's home is a scratch one, which the workspace is not
		// under.
		spec.Shares = nil
		// The name the double's ps lists.
		spec.Name = "brig-s"
		if err := (&hull{bin: d.bin}).Run(spec); err != nil {
			t.Fatalf("the boot: %v", err)
		}
		run := lastRun(d)
		if !strings.HasSuffix(run, c.tail) || strings.Contains(run, " --idle ") != c.idle {
			t.Errorf("%.40s...: hull was asked to run %q", c.report[strings.Index(c.report, `"run"`):], run)
		}
		if strings.Contains(run, "img") || strings.Contains(run, "--pull") == c.idle {
			t.Errorf("an execHost run named the image, or --pull on a hull that binds: %q", run)
		}
	}
}

// On Linux a hull whose --idle takes --exec-host is handed the binary by its
// real path beside --idle, and with process.execHostDir, --exec-host-dir as
// the profile names it. The image runs with no command, and brig shares no
// directory for the binary: hull's bind is the file alone, or the directory,
// nosuid and nodev, and without the mounts below it.
func TestLinuxProcessRunArgsBindTheExecHostOnAHullThatTakesIt(t *testing.T) {
	overlayHost(t)
	execHostSeams(t, nil, "", scratchHome(t))
	dir, bin := execHostTool(t)
	link := filepath.Join(t.TempDir(), "codex")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	caps := capsOf(t, linuxExecHostReport, true)
	spec := linuxProcessSpec()
	spec.ExecHost = link
	args, _, err := linuxProcessRunArgs(spec, caps, testGatewaySock, testGatewayCIDR, execHostShare(spec))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	want := "run --detach --name brig-s --isolation process --idle --net shared --pull missing --mem 2048 " +
		"--cpus 2 --hostname brig-s --gateway-sock " + testGatewaySock + " --gateway-cidr " + testGatewayCIDR +
		" --snapshotter overlayfs --exec-host " + bin + " --env API_KEY ghcr.io/x/img@sha256:abc"
	if got != want {
		t.Errorf("argv\n got %s\nwant %s", got, want)
	}

	spec.ExecHostDir = dir
	args, _, err = linuxProcessRunArgs(spec, caps, testGatewaySock, testGatewayCIDR, execHostShare(spec))
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(args, " ")
	if !strings.Contains(got, " --exec-host "+bin+" --exec-host-dir "+dir+" ") ||
		strings.Contains(got, "--shared-dir "+dir) {
		t.Errorf("with process.execHostDir: %s", got)
	}

	// The hull before the key keeps the share and gets neither flag.
	args, _, err = linuxProcessRunArgs(spec, capsOf(t, linuxInitReport, true), testGatewaySock, testGatewayCIDR,
		execHostShare(spec))
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(args, " ")
	if !strings.Contains(got, " --shared-dir "+dir+":"+dir+":ro ") || strings.Contains(got, "--exec-host") {
		t.Errorf("a hull without the key: %s", got)
	}

	// And the boot hands the stub hull what the argv says, per capability.
	for _, c := range []struct {
		report string
		bound  bool
	}{{linuxExecHostReport, true}, {linuxInitReport, false}, {processReport, false}} {
		d := newProcessDouble(t)
		d.set(t, "version", "hull v0.5.0 (abc1234, 2026-12-11, go1.26.11, linux/amd64)\n")
		d.set(t, "report", c.report+"\n")
		forgetReport(t, d.bin)
		execHostSeams(t, nil, "", os.Getenv("HOME"))
		boot := spec
		boot.Net, boot.Shares = "none", nil
		if err := (&hull{bin: d.bin, linux: true}).Run(boot); err != nil {
			t.Fatalf("the boot: %v", err)
		}
		run := lastRun(d)
		bound := strings.Contains(run, " --exec-host "+bin+" --exec-host-dir "+dir+" ") &&
			strings.HasSuffix(run, " ghcr.io/x/img@sha256:abc") && strings.Contains(run, " --idle ")
		shared := strings.Contains(run, " --shared-dir "+dir+":"+dir+":ro ") && !strings.Contains(run, "--exec-host")
		if bound != c.bound || shared == c.bound {
			t.Errorf("bound %v: hull was asked to run %q", c.bound, run)
		}
	}
}

// A binary hull binds alone shows the sandbox nothing of its directory, so
// the directory rules do not apply to it: a binary in a system directory or
// under a home runs. What hull refuses of the file is refused before the
// boot, with the rule: one in hull's or containerd's state, one under a
// read-write share, and a read-write share whose mount point would hold it.
// On a hull without the key, the same binary is refused by its directory.
func TestALinuxExecHostBoundAloneIsCheckedAsAFile(t *testing.T) {
	home := scratchHome(t)
	_, bin := execHostTool(t)
	sys := filepath.Dir(bin)
	execHostSeams(t, []string{sys}, "u:x:1000:1000::"+filepath.Dir(sys)+":/bin/sh\n", home)
	bound := ProcessCaps{Init: true, IdleExecHost: true}
	spec := RunSpec{ExecHost: bin}
	if err := CheckLinuxExecHost(spec, bound); err != nil {
		t.Errorf("a binary bound alone in a system directory under a home: %v", err)
	}
	if err := CheckLinuxExecHost(spec, ProcessCaps{Init: true}); err == nil ||
		!strings.Contains(err.Error(), "brig shares the directory of process.execHost") {
		t.Errorf("a hull without the key: %v", err)
	}
	// With process.execHostDir hull binds the directory, and the directory
	// rules hold, said as hull's bind.
	withDir := RunSpec{ExecHost: bin, ExecHostDir: sys}
	if err := CheckLinuxExecHost(withDir, bound); err == nil ||
		!strings.Contains(err.Error(), "hull binds process.execHostDir "+sys+" read-only into the sandbox") {
		t.Errorf("process.execHostDir on a hull that binds: %v", err)
	}

	for _, c := range []struct {
		what string
		spec RunSpec
		want string
	}{
		{"under a read-write share", RunSpec{ExecHost: bin,
			Shares: []Share{{Host: filepath.Dir(filepath.Dir(bin)), Guest: "/home/agent"}}},
			"mounts read-write"},
		{"under a read-write share's mount point", RunSpec{ExecHost: bin,
			Shares: []Share{{Host: home, Guest: filepath.Dir(filepath.Dir(bin))}}},
			"would hold the binary's mount point"},
		{"in hull's state", RunSpec{ExecHost: filepath.Join(home, ".local", "state", "hull", "codex")},
			"hull's or containerd's state"},
		{"in containerd's state", RunSpec{ExecHost: "/var/lib/containerd/io.containerd/codex"},
			"/var/lib/containerd"},
	} {
		err := CheckLinuxExecHost(c.spec, bound)
		if err == nil || !strings.Contains(err.Error(), c.want) ||
			!strings.Contains(err.Error(), "hull binds the binary") {
			t.Errorf("%s: %v, want the refusal naming %q", c.what, err, c.want)
		}
	}
	// A read-only share neither holds nor mounts over it.
	ro := RunSpec{ExecHost: bin, Shares: []Share{{Host: filepath.Dir(bin), Guest: "/x", ReadOnly: true}}}
	if err := CheckLinuxExecHost(ro, bound); err != nil {
		t.Errorf("under a read-only share: %v", err)
	}
}
