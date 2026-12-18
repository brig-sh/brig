package runtime

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// capsOf is what a hull that prints report says its process sandbox does,
// read through ProcessCaps as runProcess reads it, on Linux when linux is
// set.
func capsOf(t *testing.T, report string, linux bool) ProcessCaps {
	t.Helper()
	d := newProcessDouble(t)
	d.set(t, "report", report+"\n")
	forgetReport(t, d.bin)
	return (&hull{bin: d.bin, linux: linux}).ProcessCaps()
}

// The two modes of a process run, by the report that selects each: hull's
// init idling with --idle, and the sleep keepalive on a hull without it.
var processModes = []struct {
	name, mac, linux string
	idle             bool
}{
	{"idle", processInitReport, linuxInitReport, true},
	{"keepalive", processReport, processReport, false},
}

// On a hull whose init idles, an image run on macOS is handed --idle among
// the run flags and ends at the image: no command, so neither the image's
// ENTRYPOINT and CMD nor a sleep runs, and the init holds the instance up.
func TestProcessRunArgsWithIdlePassIdleAndNoCommandOnMacOS(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	t.Setenv("BRIG_ENV_ARGV", "")
	caps := capsOf(t, processInitReport, false)
	if !caps.Init {
		t.Fatalf("processInitReport reads %+v", caps)
	}
	args, env, err := processRunArgs(macProcessSpec(), caps, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name s --isolation process --idle --net none --pull missing " +
		"--allow-loopback-port 4242 -v /Users/x/ws -v /Users/x/proj --env K img@sha256:abc"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("argv\n got %s\nwant %s", got, want)
	}
	if hasArg(args, "sleep") || hasArg(args, processKeepaliveMac) {
		t.Errorf("an idle run was handed the keepalive: %v", args)
	}
	if strings.Join(env, " ") != "K=V" {
		t.Errorf("env %q", env)
	}
}

// A hull that reports neither key gets the command line from before hull's
// init on both hosts, word for word as with no capabilities at all.
func TestProcessRunArgsWithoutInitAreUnchanged(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	t.Setenv("BRIG_ENV_ARGV", "")
	overlayHost(t)
	for _, linux := range []bool{false, true} {
		if caps := capsOf(t, processReport, linux); caps != (ProcessCaps{}) {
			t.Fatalf("linux=%v: processReport reads %+v", linux, caps)
		}
	}
	args, _, err := processRunArgs(macProcessSpec(), capsOf(t, processReport, false), "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name s --isolation process --net none --pull missing --allow-loopback-port 4242 " +
		"-v /Users/x/ws -v /Users/x/proj --env K img@sha256:abc sleep 2147483647"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("macOS argv\n got %s\nwant %s", got, want)
	}
	args, _, err = linuxProcessRunArgs(linuxProcessSpec(), capsOf(t, processReport, true), testGatewaySock,
		testGatewayCIDR, "")
	if err != nil {
		t.Fatal(err)
	}
	want = "run --detach --name brig-s --isolation process --net shared --pull missing --mem 2048 --cpus 2 " +
		"--hostname brig-s --gateway-sock " + testGatewaySock + " --gateway-cidr " + testGatewayCIDR +
		" --snapshotter overlayfs --env API_KEY ghcr.io/x/img@sha256:abc sleep infinity"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("Linux argv\n got %s\nwant %s", got, want)
	}
}

// On Linux, as on macOS, a hull whose init idles is handed --idle and the
// run ends at the image.
func TestLinuxProcessRunArgsWithIdlePassIdleAndNoCommand(t *testing.T) {
	overlayHost(t)
	caps := capsOf(t, linuxInitReport, true)
	if !caps.Init || !caps.Userns {
		t.Fatalf("linuxInitReport reads %+v", caps)
	}
	args, _, err := linuxProcessRunArgs(linuxProcessSpec(), caps, testGatewaySock, testGatewayCIDR, "")
	if err != nil {
		t.Fatal(err)
	}
	want := "run --detach --name brig-s --isolation process --idle --net shared --pull missing --mem 2048 " +
		"--cpus 2 --hostname brig-s --gateway-sock " + testGatewaySock + " --gateway-cidr " + testGatewayCIDR +
		" --snapshotter overlayfs --env API_KEY ghcr.io/x/img@sha256:abc"
	if got := strings.Join(args, " "); got != want {
		t.Errorf("argv\n got %s\nwant %s", got, want)
	}
	if hasArg(args, "sleep") || hasArg(args, "infinity") {
		t.Errorf("an idle run was handed the keepalive: %v", args)
	}
}

// The negative test: in no mode, on either host, does an image run end at a
// bare image without --idle, which would have hull run the image's own CMD as
// the sandbox. Every argv has --idle and nothing after the image, or the
// sleep after it and no --idle. Every combination of the capabilities is
// tried, not only those a report gives. The keepalive replaces the CMD alone;
// TestAnImageEntrypointRunsOnlyUnderTheKeepalive covers the ENTRYPOINT.
func TestAnImageCommandNeverRunsInAnyMode(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	overlayHost(t)
	var all []ProcessCaps
	for i := 0; i < 16; i++ {
		all = append(all, ProcessCaps{Init: i&1 != 0, Userns: i&2 != 0, Proxy: i&4 != 0, IdleExecHost: i&8 != 0})
	}
	for _, m := range processModes {
		all = append(all, capsOf(t, m.mac, false), capsOf(t, m.linux, true))
	}
	check := func(host string, caps ProcessCaps, args []string, image string) {
		t.Helper()
		at := -1
		for i, a := range args {
			if a == image {
				at = i
			}
		}
		if at < 0 {
			t.Errorf("%s %+v: the image is not on the command line: %v", host, caps, args)
			return
		}
		idle, command := hasArg(args[:at], "--idle"), args[at+1:]
		switch {
		case idle && len(command) == 0:
		case !idle && len(command) > 0 && command[0] == "sleep":
		default:
			t.Errorf("%s %+v: --idle %v, command %q: the image's own CMD would run: %v",
				host, caps, idle, command, args)
		}
		if idle != caps.Init {
			t.Errorf("%s %+v: --idle %v", host, caps, idle)
		}
	}
	for _, caps := range all {
		args, _, err := processRunArgs(macProcessSpec(), caps, "")
		if err != nil {
			t.Fatal(err)
		}
		check("macOS", caps, args, "img@sha256:abc")
		spec := linuxProcessSpec()
		spec.Net = "none"
		args, _, err = linuxProcessRunArgs(spec, caps, "", "", "")
		if err != nil {
			t.Fatal(err)
		}
		check("Linux", caps, args, "ghcr.io/x/img@sha256:abc")
	}
}

// A hull on macOS whose --idle does not take --exec-host starts an instance
// only from an image or from an --exec-host binary, which it runs as the
// instance's command. So an execHost run hands it /bin/sleep in both modes
// such a hull has, and never --idle, which it refuses beside --exec-host.
// TestAnExecHostRunOnMacOSIsHullsIdleExecHostRun covers the hull that takes
// it.
func TestAnExecHostRunOnMacOSKeepsSleepAndNoIdle(t *testing.T) {
	t.Setenv("HOME", "/Users/x")
	for _, m := range processModes {
		spec := macProcessSpec()
		spec.ExecHost = "/opt/agent/bin/codex"
		args, _, err := processRunArgs(spec, capsOf(t, m.mac, false), "")
		if err != nil {
			t.Fatal(err)
		}
		if tail := strings.Join(args[len(args)-4:], " "); tail != "--exec-host /bin/sleep -- "+processKeepaliveMac {
			t.Errorf("%s: an execHost run ends %q", m.name, tail)
		}
		if hasArg(args, "--idle") {
			t.Errorf("%s: an execHost run was handed --idle: %v", m.name, args)
		}
		if hasArg(args, "img@sha256:abc") {
			t.Errorf("%s: an execHost run named the image: %v", m.name, args)
		}
	}
}

// The negative test of a boot: a sandbox that quit right after it started
// is stopped and removed in every mode, on both hosts, and the refusal says
// that mode's reason. With --idle it was hull's init that quit, and the log
// is quoted; with the keepalive it is the image's ENTRYPOINT taking the
// keepalive as its arguments.
func TestAProcessSandboxThatExitsAtOnceIsStoppedAndNamedPerMode(t *testing.T) {
	overlayHost(t)
	for _, linux := range []bool{false, true} {
		for _, m := range processModes {
			t.Run(fmt.Sprintf("linux=%v/%s", linux, m.name), func(t *testing.T) {
				d := newProcessDouble(t)
				report := m.mac
				if linux {
					report = m.linux
					d.set(t, "version", "hull v0.5.0 (abc1234, 2026-12-17, go1.26.11, linux/amd64)\n")
				}
				d.set(t, "report", report+"\n")
				forgetReport(t, d.bin)
				d.set(t, "state", "exited")
				d.set(t, "logs", "hull-init: cannot idle: \x1b[31mno pid 1\x1b[0m\nl2\n")
				h := &hull{bin: d.bin, linux: linux}
				err := h.Run(RunSpec{Name: "brig-s", Image: "img", Net: "none", Isolation: IsolationModeProcess})
				if err == nil {
					t.Fatal("a process that exited at once was reported as up")
				}
				msg := err.Error()
				if !d.asked("run") {
					t.Fatalf("hull was not asked to boot: %q", d.calls())
				}
				if got := strings.Contains(d.calls(), " --idle "); got != m.idle {
					t.Errorf("--idle on the boot is %v: %q", got, d.calls())
				}
				if !d.asked("stop") || !d.asked("rm") {
					t.Errorf("the exited sandbox was not stopped and removed: %q", d.calls())
				}
				wants := []string{"exited right after it started", "the sandbox was removed", "Its log begins",
					"no pid 1"}
				refuses := []string{"\x1b"}
				if m.idle {
					wants = append(wants, "hull's init quit at once", "--idle")
					refuses = append(refuses, "ENTRYPOINT", "keepalive arguments")
				} else {
					wants = append(wants, "ENTRYPOINT", "keepalive arguments")
					refuses = append(refuses, "hull's init quit")
					if !linux {
						wants = append(wants, "process.execHost")
					}
				}
				for _, want := range wants {
					if !strings.Contains(msg, want) {
						t.Errorf("the refusal does not say %q: %s", want, msg)
					}
				}
				for _, not := range refuses {
					if strings.Contains(msg, not) {
						t.Errorf("the refusal says %q: %q", not, msg)
					}
				}
			})
		}
	}
}

// withEntrypoint makes d a hull whose image has an ENTRYPOINT, as hull runs
// one: a run without --idle starts the ENTRYPOINT with the command brig
// handed as its arguments, and an agent that does not take a sleep for its
// arguments exits at once, which ps then says. Under --idle hull's init
// ignores the ENTRYPOINT and the instance stays up. What the ENTRYPOINT was
// started with is kept in d's entrypoint.ran.
func withEntrypoint(t *testing.T, d *processDouble) {
	t.Helper()
	inner := d.bin + ".inner"
	if err := os.Rename(d.bin, inner); err != nil {
		t.Fatal(err)
	}
	script := "#!/bin/sh\nD='" + d.dir + "'\n" +
		"if [ \"$1\" = run ]; then\n" +
		"  case \" $* \" in\n" +
		"  *' --idle '*) ;;\n" +
		"  *) printf '%s\\n' \"$*\" > \"$D/entrypoint.ran\"; echo exited > \"$D/state\";;\n" +
		"  esac\n" +
		"fi\n" +
		"exec '" + inner + "' \"$@\"\n"
	if err := os.WriteFile(d.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// An image with an ENTRYPOINT, in both modes and on both hosts. Under --idle
// hull's init ignores it: the boot stays up and the ENTRYPOINT never ran.
// Under the keepalive hull runs the ENTRYPOINT with brig's sleep as its
// arguments, which is why a process image must leave ENTRYPOINT empty on a
// hull without --idle; an agent there exits at once, and brig stops and
// removes the sandbox, with the refusal naming the ENTRYPOINT.
func TestAnImageEntrypointRunsOnlyUnderTheKeepalive(t *testing.T) {
	overlayHost(t)
	for _, linux := range []bool{false, true} {
		for _, m := range processModes {
			t.Run(fmt.Sprintf("linux=%v/%s", linux, m.name), func(t *testing.T) {
				d := newProcessDouble(t)
				report, keepalive := m.mac, "sleep "+processKeepaliveMac
				if linux {
					report, keepalive = m.linux, "sleep infinity"
					d.set(t, "version", "hull v0.5.0 (abc1234, 2026-12-17, go1.26.11, linux/amd64)\n")
				}
				d.set(t, "report", report+"\n")
				forgetReport(t, d.bin)
				withEntrypoint(t, d)
				h := &hull{bin: d.bin, linux: linux}
				err := h.Run(RunSpec{Name: "brig-s", Image: "img", Digest: "sha256:abc", Net: "none",
					Isolation: IsolationModeProcess})
				ran, _ := os.ReadFile(filepath.Join(d.dir, "entrypoint.ran"))
				if m.idle {
					if err != nil {
						t.Fatalf("an image with an ENTRYPOINT under --idle: %v", err)
					}
					if len(ran) != 0 {
						t.Errorf("under --idle the image's ENTRYPOINT ran with %q", ran)
					}
					if d.asked("stop") || d.asked("rm") {
						t.Errorf("an idle sandbox was stopped or removed: %q", d.calls())
					}
					return
				}
				if !strings.HasSuffix(strings.TrimSpace(string(ran)), "img@sha256:abc "+keepalive) {
					t.Errorf("under the keepalive the ENTRYPOINT ran with %q, want the image and %q", ran, keepalive)
				}
				if err == nil {
					t.Fatal("an ENTRYPOINT that exited at once was reported as up")
				}
				for _, want := range []string{"exited right after it started",
					"hull runs the image's ENTRYPOINT with brig's keepalive arguments", "leave ENTRYPOINT empty",
					"the sandbox was removed"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not say %q: %v", want, err)
					}
				}
				if !d.asked("stop") || !d.asked("rm") {
					t.Errorf("the exited sandbox was not stopped and removed: %q", d.calls())
				}
			})
		}
	}
}

// The ISOLATION row of a process run on macOS names hull's init where the
// hull has one, and the gateway's proxy where it reports one, and never an
// address or a port. A hull with neither keeps today's row.
func TestTheProcessRowNamesTheInitAndTheProxy(t *testing.T) {
	spec := RunSpec{Name: "brig-s", Isolation: IsolationModeProcess, IsolationSetting: "--isolation process",
		Net: "isolated"}
	for _, c := range []struct {
		report string
		want   string
	}{
		{processReport, "hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel"},
		{processInitReport, "hull, a host process under Seatbelt (sandbox-exec), under hull's init, egress " +
			"through its gateway's HTTP proxy: the process shares the host kernel"},
	} {
		d := newProcessDouble(t)
		d.set(t, "report", c.report+"\n")
		forgetReport(t, d.bin)
		got := (&hull{bin: d.bin}).Isolation(spec)
		if got.Boundary != BoundaryProcess || got.Detail != c.want || got.Setting != "--isolation process" {
			t.Errorf("%s: %+v\nwant %s", c.report, got, c.want)
		}
		if strings.Contains(got.Detail, "user namespace") {
			t.Errorf("a macOS row names a user namespace: %s", got.Detail)
		}
	}
	// An offline run joins no gateway, so its row names no proxy even on a
	// hull that has one.
	d := newProcessDouble(t)
	d.set(t, "report", processInitReport+"\n")
	forgetReport(t, d.bin)
	off := spec
	off.Net = "none"
	if got := (&hull{bin: d.bin}).Isolation(off); strings.Contains(got.Detail, "proxy") ||
		!strings.Contains(got.Detail, "under hull's init") {
		t.Errorf("an offline run's row: %s", got.Detail)
	}
	// The init alone, without the proxy, names no proxy.
	got := processIsolation(false, "", ProcessCaps{Init: true})
	if !strings.Contains(got.Detail, "under hull's init") || strings.Contains(got.Detail, "proxy") {
		t.Errorf("the init without the proxy: %s", got.Detail)
	}
	for i := 0; i < 8; i++ {
		caps := ProcessCaps{Init: i&1 != 0, Userns: i&2 != 0, Proxy: i&4 != 0}
		for _, linux := range []bool{false, true} {
			d := processIsolation(linux, "", caps).Detail
			if strings.Contains(d, "127.0.0.1") || strings.ContainsAny(d, "0123456789") {
				t.Errorf("linux=%v %+v: the row names an address or port: %s", linux, caps, d)
			}
		}
	}
}

// On Linux the row says whether hull maps a user namespace for a process,
// and says so when it does not; it never names the proxy, which is a macOS
// hull's.
func TestTheLinuxProcessRowNamesTheUserNamespace(t *testing.T) {
	spec := RunSpec{Name: "brig-s", Isolation: IsolationModeProcess}
	mech := "hull, a host process under runc through containerd (seccomp, capability set, no_new_privs, " +
		"AppArmor where enforced)"
	for _, c := range []struct {
		report, want string
	}{
		{processReport, mech + ", with no user namespace: the process shares the host kernel"},
		{linuxInitReport, mech + ", under hull's init, in a user namespace when the host maps one: " +
			"the process shares the host kernel"},
		// A Linux hull that printed the proxy key still has no proxy.
		{processInitReport, mech + ", under hull's init, with no user namespace: the process shares the host kernel"},
	} {
		d := newProcessDouble(t)
		d.set(t, "report", c.report+"\n")
		forgetReport(t, d.bin)
		got := (&hull{bin: d.bin, linux: true}).Isolation(spec)
		if got.Boundary != BoundaryProcess || got.Detail != c.want {
			t.Errorf("%s: %+v\nwant %s", c.report, got, c.want)
		}
		if strings.Contains(got.Detail, "proxy") {
			t.Errorf("a Linux row names a proxy: %s", got.Detail)
		}
	}
}

// What one run got is in its inspect record, and the row of a sandbox that
// is up says it: hull's init, a user namespace, or why there is none, and
// the proxy by name. hull's words are quoted without a rune that does not
// print, and the proxy's address never reaches the row.
func TestParseHullInspectNamesUsernsAndItsFallback(t *testing.T) {
	base := "hull, a host process, in a sandbox that is already up: the process shares the host kernel"
	for _, c := range []struct {
		extra, want string
	}{
		{``, base},
		{`,"init":"none","userns":""`, base},
		{`,"init":"hull","userns":"on"`, base + "; under hull's init; in a user namespace"},
		{`,"init":"hull","userns":"off","usernsFallback":"no subuid range for ananos"`,
			base + "; under hull's init; without a user namespace: no subuid range for ananos"},
		{`,"init":"hull","userns":"off","usernsFallback":"no \u001b[31msubuid\u001b[0m range\u0007"`,
			base + "; under hull's init; without a user namespace: no [31msubuid[0m range"},
		{`,"userns":"off"`, base + "; without a user namespace"},
		{`,"init":"hull","proxyAddr":"127.0.0.1:5000","loopbackAddr":"127.0.0.1"`,
			base + "; under hull's init; egress through its gateway's proxy"},
	} {
		record := `{"id":"brig-a","isolation":"process"` + c.extra + `}`
		got, err := parseHullInspect([]byte(record), "brig-a")
		if err != nil {
			t.Errorf("%s: %v", record, err)
			continue
		}
		if got.Boundary != BoundaryProcess || got.Detail != c.want {
			t.Errorf("%s read as %q\nwant %q", record, got.Detail, c.want)
		}
		for _, not := range []string{"127.0.0.1", "5000", "\x1b", "\a"} {
			if strings.Contains(got.Detail, not) {
				t.Errorf("%s: the row says %q: %q", record, not, got.Detail)
			}
		}
	}
	// The mechanism is hull's words too.
	got, err := parseHullInspect([]byte(`{"id":"brig-a","isolation":"process","boundary":`+
		`{"mechanism":"a host \u001b]0;pwned\u0007process"}}`), "brig-a")
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(got.Detail, "\x1b\a") {
		t.Errorf("a control rune from hull reached the row: %q", got.Detail)
	}
}
