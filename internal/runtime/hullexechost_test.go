package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// execHostSeams sets what CheckLinuxExecHost reads to known values for the
// test: the system directories sys, a passwd file of passwd and no getent,
// $HOME, no SUDO_USER or SUDO_UID, and brig's directories under home. home
// may be a lexical path that does not exist.
func execHostSeams(t *testing.T, sys []string, passwd, home string) {
	t.Helper()
	oldSys, oldPasswd, oldGetent := execHostSystemDirs, passwdPath, getentPath
	t.Cleanup(func() { execHostSystemDirs, passwdPath, getentPath = oldSys, oldPasswd, oldGetent })
	execHostSystemDirs = sys
	passwdPath = filepath.Join(t.TempDir(), "passwd")
	if err := os.WriteFile(passwdPath, []byte(passwd), 0o600); err != nil {
		t.Fatal(err)
	}
	getentPath = filepath.Join(t.TempDir(), "no-getent")
	t.Setenv("HOME", home)
	t.Setenv("SUDO_USER", "")
	t.Setenv("SUDO_UID", "")
	t.Setenv("BRIG_STATE_DIR", "")
	t.Setenv("BRIG_GATEWAY_DIR", "")
	t.Setenv("BRIG_GATEWAY_SOCK", "")
}

// execHostTool writes an executable at <dir>/bin/codex under a directory of
// the test's own, with its links resolved, and returns both.
func execHostTool(t *testing.T) (dir, bin string) {
	t.Helper()
	dir = filepath.Join(evalOr(t.TempDir()), "tools")
	bin = filepath.Join(dir, "bin", "codex")
	if err := os.MkdirAll(filepath.Dir(bin), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, bin
}

// On a hull whose --idle does not take --exec-host, a binary in a directory
// of its own, named with execHostDir, is shared with the sandbox as that
// directory, read-only at its own path, and hull is handed neither
// --exec-host nor --exec-host-dir: the agent is execed beside the keepalive.
// On a hull whose init idles the image also runs with --idle and no command.
// TestLinuxProcessRunArgsBindTheExecHostOnAHullThatTakesIt covers the hull
// that takes it.
func TestLinuxProcessRunArgsShareTheExecHostDirectoryReadOnly(t *testing.T) {
	overlayHost(t)
	execHostSeams(t, nil, "", scratchHome(t))
	dir, bin := execHostTool(t)
	spec := linuxProcessSpec()
	spec.ExecHost, spec.ExecHostDir = bin, dir
	if err := linuxProcessSupports(spec, ProcessCaps{}); err != nil {
		t.Fatalf("a binary in a directory of its own: %v", err)
	}
	share := dir + ":" + dir + ":ro"
	args, _, err := linuxProcessRunArgs(spec, ProcessCaps{}, testGatewaySock, testGatewayCIDR, execHostShare(spec))
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(args, " ")
	if !strings.Contains(got, " --shared-dir "+share+" ") {
		t.Errorf("the directory is not shared read-only: %s", got)
	}
	for _, flag := range []string{"--exec-host", "--exec-host-dir"} {
		if hasArg(args, flag) {
			t.Errorf("hull was handed %s: %s", flag, got)
		}
	}
	if !strings.HasSuffix(got, " ghcr.io/x/img@sha256:abc sleep infinity") {
		t.Errorf("a hull without an init does not run the keepalive: %s", got)
	}

	// Without execHostDir the share is the directory of the binary.
	spec.ExecHostDir = ""
	if d := execHostShare(spec); d != filepath.Dir(bin) {
		t.Errorf("the default share is %s, not %s", d, filepath.Dir(bin))
	}
	spec.ExecHostDir = dir

	caps := capsOf(t, linuxInitReport, true)
	args, _, err = linuxProcessRunArgs(spec, caps, testGatewaySock, testGatewayCIDR, execHostShare(spec))
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(args, " ")
	if !hasArg(args, "--idle") || args[len(args)-1] != "ghcr.io/x/img@sha256:abc" {
		t.Errorf("under an init that idles the image does not run with --idle and no command: %s", got)
	}
	if !strings.Contains(got, " --shared-dir "+share+" ") || hasArg(args, "--exec-host") {
		t.Errorf("under an init that idles: %s", got)
	}

	// And the boot hands hull what the argv says.
	d := newProcessDouble(t)
	d.set(t, "version", "hull v0.5.0 (abc1234, 2026-12-11, go1.26.11, linux/amd64)\n")
	d.set(t, "report", linuxInitReport+"\n")
	forgetReport(t, d.bin)
	execHostSeams(t, nil, "", os.Getenv("HOME"))
	spec.Net = "none"
	spec.Shares = nil
	if err := (&hull{bin: d.bin, linux: true}).Run(spec); err != nil {
		t.Fatalf("the boot: %v", err)
	}
	var run string
	for _, line := range strings.Split(d.calls(), "\n") {
		if strings.HasPrefix(line, "run ") {
			run = line
		}
	}
	if !strings.Contains(run, " --idle ") || !strings.Contains(run, " --shared-dir "+share+" ") ||
		strings.Contains(run, "--exec-host") || !strings.HasSuffix(run, " ghcr.io/x/img@sha256:abc") {
		t.Errorf("hull was asked to run %q", run)
	}
}

// Each directory hull refuses for --exec-host-dir is refused before the
// boot, with the rule that refuses it. The paths are lexical: none of them
// needs to exist.
func TestLinuxExecHostDirMirrorsHullsRefusals(t *testing.T) {
	const root = "/brig-exechost-test"
	const passwd = "# users\n" +
		"alice:x:1000:1000:Alice:/home/alice:/bin/sh\n" +
		"nobody:x:65534:65534:nobody:/:/usr/sbin/nologin\n"
	home := root + "/home/x"
	refused := func(t *testing.T, sys []string, spec RunSpec, want string) {
		t.Helper()
		execHostSeams(t, sys, passwd, home)
		err := CheckLinuxExecHost(spec, ProcessCaps{})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("execHostDir %s, execHost %s: %v\nwant it to say %q", spec.ExecHostDir, spec.ExecHost, err, want)
		}
	}
	tool := func(dir string) RunSpec {
		return RunSpec{Name: "brig-s", Image: "img", Isolation: IsolationModeProcess,
			ExecHost: filepath.Join(dir, "bin", "codex"), ExecHostDir: dir}
	}

	refused(t, execHostSystemDirs, tool("/"), "that is /")
	for _, sys := range execHostSystemDirs {
		refused(t, execHostSystemDirs, tool(sys), "is or lies under "+sys+", a system directory")
		refused(t, execHostSystemDirs, tool(sys+"/tool"), "is or lies under "+sys+", a system directory")
	}
	// A passwd home, as the directory, under it, and holding it.
	refused(t, nil, tool("/home/alice"), "the home /home/alice")
	refused(t, nil, tool("/home/alice/tools"), "the home /home/alice")
	refused(t, nil, tool("/home"), "the home /home/alice")
	// $HOME. The sudo user's, and getent's, are in
	// TestLinuxExecHostHomesAreReadAsHullReadsThem.
	refused(t, nil, tool(home+"/tools"), "the home "+home)
	// hull's store, under it and holding it.
	refused(t, nil, tool(home+"/.hull/store/tools"), "hull's store "+home+"/.hull/store")
	refused(t, nil, tool(home+"/.hull"), "hull's store")
	// containerd's state, under it and holding it.
	refused(t, nil, tool("/var/lib/containerd/tools"), "containerd's state /var/lib/containerd")
	refused(t, nil, tool("/run/containerd"), "containerd's state /run/containerd")
	refused(t, nil, tool("/var/lib"), "containerd's state /var/lib/containerd")
	// brig's own directories.
	refused(t, nil, tool(home+"/.brig/tools"), "brig's own state")
	t.Run("state", func(t *testing.T) {
		execHostSeams(t, nil, passwd, home)
		t.Setenv("BRIG_STATE_DIR", root+"/state")
		t.Setenv("BRIG_GATEWAY_DIR", root+"/gw")
		for _, dir := range []string{root + "/state/tools", root + "/gw/tools", root + "/state"} {
			if err := CheckLinuxExecHost(tool(dir), ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "brig's own state") {
				t.Errorf("%s: %v", dir, err)
			}
		}
	})

	// The shares. A read-write share that holds D, and one inside it.
	data := root + "/data"
	spec := tool(data + "/tools")
	spec.Shares = []Share{{Host: data, Guest: data}}
	refused(t, nil, spec, "read-write")
	spec.Shares = []Share{{Host: data, Guest: "/home/agent"}}
	refused(t, nil, spec, "the binary is inside "+data+", which the sandbox mounts read-write")
	spec.ExecHost = data + "/tools/bin/codex"
	spec.Shares = []Share{{Host: data + "/tools/cache", Guest: "/home/agent/cache"}}
	refused(t, nil, spec, "overlaps "+data+"/tools/cache, which the sandbox mounts read-write")
	// The binary in a read-write share.
	spec.Shares = []Share{{Host: data + "/tools/bin", Guest: "/home/agent/bin"}}
	refused(t, nil, spec, "the binary is inside "+data+"/tools/bin")
	// A read-write share whose mount point holds D's.
	spec.Shares = []Share{{Host: root + "/ws", Guest: data}}
	refused(t, nil, spec, "which holds it")
	// Any share mounted under D.
	spec.Shares = []Share{{Host: root + "/ref", Guest: data + "/tools/ref", ReadOnly: true}}
	refused(t, nil, spec, "would be mounted at "+data+"/tools/ref")
	// A read-only share beside D, and none, pass.
	spec.Shares = []Share{{Host: root + "/ref", Guest: root + "/ref", ReadOnly: true}}
	execHostSeams(t, nil, passwd, home)
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err != nil {
		t.Errorf("a read-only share beside the directory: %v", err)
	}
	// A user whose home is / counts for / alone.
	spec.Shares = nil
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err != nil {
		t.Errorf("a directory of its own: %v", err)
	}

	// A directory that is not absolute or does not print.
	refused(t, nil, RunSpec{ExecHost: "/x/tools/codex", ExecHostDir: "tools"}, "is not an absolute path")
	refused(t, nil, tool("/x/to\x01ols"), "U+0001")
	refused(t, nil, RunSpec{ExecHost: "codex"}, "is not an absolute path")
	// No execHost is no check.
	if err := CheckLinuxExecHost(RunSpec{ExecHostDir: "/"}, ProcessCaps{}); err != nil {
		t.Errorf("no execHost: %v", err)
	}
}

// The directory must hold the binary's real path: one beside it, the
// directory itself, and a binary whose real path leaves it are refused, and
// the refusal names the real path. A link is followed as hull's --exec-host
// follows it: without execHostDir the directory of its target is shared, and
// with one that holds the target the run passes, wherever the link is.
func TestLinuxExecHostDirMustHoldTheBinary(t *testing.T) {
	execHostSeams(t, nil, "", "/brig-exechost-test/home/x")
	for _, spec := range []RunSpec{
		{ExecHost: "/brig-exechost-test/other/codex", ExecHostDir: "/brig-exechost-test/tools"},
		{ExecHost: "/brig-exechost-test/tools", ExecHostDir: "/brig-exechost-test/tools"},
		{ExecHost: "/brig-exechost-test/toolsx/codex", ExecHostDir: "/brig-exechost-test/tools"},
	} {
		if err := CheckLinuxExecHost(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "does not hold the binary") {
			t.Errorf("execHost %s in %s: %v", spec.ExecHost, spec.ExecHostDir, err)
		}
	}
	if err := CheckLinuxExecHost(RunSpec{ExecHost: "/brig-exechost-test/tools/bin/codex",
		ExecHostDir: "/brig-exechost-test/tools"}, ProcessCaps{}); err != nil {
		t.Errorf("a binary below the directory: %v", err)
	}

	// A link in the directory whose target is outside it.
	dir, bin := execHostTool(t)
	other := filepath.Join(filepath.Dir(dir), "other")
	if err := os.MkdirAll(other, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(other, "codex")
	if err := os.Symlink(bin, link); err != nil {
		t.Fatal(err)
	}
	if err := CheckLinuxExecHost(RunSpec{ExecHost: link, ExecHostDir: other}, ProcessCaps{}); err == nil ||
		!strings.Contains(err.Error(), "process.execHostDir "+other+" does not hold the binary, whose real path is "+
			bin+";") {
		t.Errorf("a link out of the directory: %v", err)
	}
	// Without execHostDir the directory of the link's target is shared, at
	// its real path, and holds the binary brig execs there.
	for _, exe := range []string{link, bin} {
		spec := RunSpec{ExecHost: exe}
		if err := CheckLinuxExecHost(spec, ProcessCaps{}); err != nil {
			t.Errorf("%s with the default directory: %v", exe, err)
		}
		if got := execHostShare(spec); got != filepath.Dir(bin) {
			t.Errorf("%s shares %s, want %s", exe, got, filepath.Dir(bin))
		}
	}
	// A directory that holds the link's target passes, though it does not
	// hold the link, and is shared as it is.
	spec := RunSpec{ExecHost: link, ExecHostDir: dir}
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err != nil {
		t.Errorf("a link into the named directory: %v", err)
	}
	if got := execHostShare(spec); got != dir {
		t.Errorf("a link into %s shares %s", dir, got)
	}
}

// D and the binary are checked as named and as their links resolve: a link
// to a refused directory is refused, and so is a refused path that links to
// one that would pass.
func TestLinuxExecHostIsCheckedAsNamedAndResolved(t *testing.T) {
	home := scratchHome(t)
	dir, _ := execHostTool(t)
	base := filepath.Dir(dir)
	link := filepath.Join(base, "link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	spec := RunSpec{ExecHost: filepath.Join(link, "bin", "codex"), ExecHostDir: link}

	execHostSeams(t, []string{filepath.Join(base, "other")}, "", home)
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err != nil {
		t.Fatalf("the positive control: %v", err)
	}
	// A directory named by a link is shared at its real path, as hull binds
	// --exec-host-dir.
	if got := execHostShare(spec); got != dir {
		t.Errorf("the link %s is shared as %s, want %s", link, got, dir)
	}
	// Resolved: the link's target is a system directory.
	execHostSeams(t, []string{dir}, "", home)
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), dir+" is or lies under "+dir) {
		t.Errorf("a link to a system directory: %v", err)
	}
	// Named: the link is a system directory, its target is not.
	execHostSeams(t, []string{link}, "", home)
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), link+" is or lies under "+link) {
		t.Errorf("a system directory that links elsewhere: %v", err)
	}
	// Resolved: the target is a passwd home.
	execHostSeams(t, nil, "bob:x:1001:1001::"+dir+":/bin/sh\n", home)
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "the home "+dir) {
		t.Errorf("a link to a home: %v", err)
	}
	// Resolved: the binary is a link into a read-write share.
	execHostSeams(t, nil, "", home)
	ws := filepath.Join(base, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatal(err)
	}
	inWS := filepath.Join(ws, "codex")
	if err := os.WriteFile(inWS, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tools := filepath.Join(base, "tools2")
	if err := os.MkdirAll(tools, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(inWS, filepath.Join(tools, "codex")); err != nil {
		t.Fatal(err)
	}
	spec = RunSpec{ExecHost: filepath.Join(tools, "codex"), ExecHostDir: base, Shares: []Share{{Host: ws, Guest: "/home/agent"}}}
	if err := CheckLinuxExecHost(spec, ProcessCaps{}); err == nil || !strings.Contains(err.Error(), "read-write") {
		t.Errorf("a link into a read-write share: %v", err)
	}
}

// stubGetent writes a getent that answers `getent passwd` with enumerated
// and `getent passwd <key>` with the line byKey holds for the key, exiting 2,
// getent's not found, for any other key, as hull's own test stub does. It
// returns its path.
func stubGetent(t *testing.T, enumerated string, byKey map[string]string) string {
	t.Helper()
	var b strings.Builder
	b.WriteString("#!/bin/sh\n[ \"$1\" = passwd ] || exit 1\n")
	b.WriteString("if [ $# -eq 1 ]; then printf '%s' '" + enumerated + "'; exit 0; fi\n")
	b.WriteString("case \"$2\" in\n")
	for k, line := range byKey {
		b.WriteString(k + ") printf '%s\\n' '" + line + "' ;;\n")
	}
	b.WriteString("*) exit 2 ;;\nesac\n")
	p := filepath.Join(t.TempDir(), "getent")
	if err := os.WriteFile(p, []byte(b.String()), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// The homes D may not touch are hull's: what getent passwd enumerates and
// the passwd file lists, $HOME, and the homes of the sudo user and of the
// user brig runs as, each looked up through getent, so a user an SSSD or
// LDAP source serves without enumerating counts too. Without getent the file
// alone is read, and with neither source the run is refused, as hull refuses
// it, rather than checked against no homes at all.
func TestLinuxExecHostHomesAreReadAsHullReadsThem(t *testing.T) {
	const root = "/brig-exechost-test"
	home := root + "/home/x"
	uid := strconv.Itoa(os.Getuid())
	tool := func(dir string) RunSpec {
		return RunSpec{ExecHost: filepath.Join(dir, "bin", "codex"), ExecHostDir: dir}
	}
	enumerated := "alice:x:1000:1000::" + root + "/alice:/bin/sh\n"
	byKey := map[string]string{
		"carol": "carol:x:1002:1002::" + root + "/carol:/bin/sh",
		"1002":  "carol:x:1002:1002::" + root + "/carol:/bin/sh",
		uid:     "me:x:" + uid + ":" + uid + "::" + root + "/me:/bin/sh",
	}
	setup := func(t *testing.T) {
		t.Helper()
		execHostSeams(t, nil, "bob:x:1001:1001::"+root+"/bob:/bin/sh\n", home)
		getentPath = stubGetent(t, enumerated, byKey)
	}
	refused := func(t *testing.T, dir, want string) {
		t.Helper()
		if err := CheckLinuxExecHost(tool(dir), ProcessCaps{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("execHostDir %s: %v\nwant it to say %q", dir, err, want)
		}
	}
	passes := func(t *testing.T, dir string) {
		t.Helper()
		if err := CheckLinuxExecHost(tool(dir), ProcessCaps{}); err != nil {
			t.Errorf("execHostDir %s: %v", dir, err)
		}
	}

	t.Run("getent", func(t *testing.T) {
		setup(t)
		// Enumerated by getent, listed by the file, and the uid brig runs
		// as, looked up by getent.
		refused(t, root+"/alice/tools", "the home "+root+"/alice")
		refused(t, root+"/bob/tools", "the home "+root+"/bob")
		refused(t, root+"/me/tools", "the home "+root+"/me")
		// carol is not enumerated: her home counts only as the sudo user's,
		// by name or by uid.
		passes(t, root+"/carol/tools")
		t.Setenv("SUDO_USER", "carol")
		refused(t, root+"/carol/tools", "the home "+root+"/carol")
		t.Setenv("SUDO_USER", "")
		t.Setenv("SUDO_UID", "1002")
		refused(t, root+"/carol/tools", "the home "+root+"/carol")
	})
	t.Run("no getent", func(t *testing.T) {
		setup(t)
		getentPath = filepath.Join(t.TempDir(), "no-getent")
		refused(t, root+"/bob/tools", "the home "+root+"/bob")
		passes(t, root+"/alice/tools")
		passes(t, root+"/me/tools")
	})
	t.Run("no database", func(t *testing.T) {
		setup(t)
		getentPath = filepath.Join(t.TempDir(), "no-getent")
		passwdPath = filepath.Join(t.TempDir(), "no-passwd")
		refused(t, root+"/tools", "brig cannot read the users' home directories")
		// The default directory is checked against the homes too.
		if err := CheckLinuxExecHost(RunSpec{ExecHost: root + "/tools/codex"}, ProcessCaps{}); err == nil ||
			!strings.Contains(err.Error(), "read the passwd database") {
			t.Errorf("the default directory without a passwd database: %v", err)
		}
	})
	t.Run("getent fails", func(t *testing.T) {
		setup(t)
		getentPath = filepath.Join(t.TempDir(), "getent")
		if err := os.WriteFile(getentPath, []byte("#!/bin/sh\necho down >&2\nexit 1\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		// The file is still read, so the run is checked against its homes.
		refused(t, root+"/bob/tools", "the home "+root+"/bob")
	})
	// A name service that does not answer holds the check for
	// getentTimeout, and then the file is read as when getent fails. With
	// no file either, the run is refused.
	t.Run("getent hangs", func(t *testing.T) {
		setup(t)
		old := getentTimeout
		getentTimeout = 200 * time.Millisecond
		t.Cleanup(func() { getentTimeout = old })
		getentPath = filepath.Join(t.TempDir(), "getent")
		if err := os.WriteFile(getentPath, []byte("#!/bin/sh\nexec sleep 30\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		start := time.Now()
		refused(t, root+"/bob/tools", "the home "+root+"/bob")
		passes(t, root+"/alice/tools")
		// Each check asks getent up to three times: the database, the
		// SUDO_USER and the user brig runs as.
		if took := time.Since(start); took > 10*getentTimeout+5*time.Second {
			t.Errorf("the checks took %s against a getent that never answers", took)
		}
		passwdPath = filepath.Join(t.TempDir(), "no-passwd")
		if err := CheckLinuxExecHost(RunSpec{ExecHost: root + "/tools/codex"}, ProcessCaps{}); err == nil ||
			!strings.Contains(err.Error(), "no answer within") {
			t.Errorf("a hung getent and no passwd file: %v", err)
		}
	})
	// A run checks its binary several times, and the name service is asked
	// once for all of them: each later check reads the homes the first one
	// read, while what they are read from stays the same.
	t.Run("asked once", func(t *testing.T) {
		setup(t)
		calls := filepath.Join(t.TempDir(), "calls")
		counting := filepath.Join(t.TempDir(), "getent")
		if err := os.WriteFile(counting, []byte("#!/bin/sh\necho x >>"+calls+"\nexec "+getentPath+" \"$@\"\n"),
			0o755); err != nil {
			t.Fatal(err)
		}
		getentPath = counting
		asked := func() int {
			b, _ := os.ReadFile(calls)
			return strings.Count(string(b), "x")
		}
		refused(t, root+"/alice/tools", "the home "+root+"/alice")
		first := asked()
		if first == 0 {
			t.Fatal("getent was not asked")
		}
		refused(t, root+"/alice/tools", "the home "+root+"/alice")
		passes(t, root+"/carol/tools")
		if n := asked(); n != first {
			t.Errorf("three checks asked getent %d times, the first %d", n, first)
		}
		// The sudo user is part of what the homes are read from.
		t.Setenv("SUDO_USER", "carol")
		refused(t, root+"/carol/tools", "the home "+root+"/carol")
		if asked() == first {
			t.Error("a new SUDO_USER read the homes of the one before")
		}
	})
}

// hull refuses --exec-host-dir outside Linux, and brig refuses
// process.execHostDir on macOS by name, before anything boots, whatever the
// hull says its process sandbox does.
func TestExecHostDirIsRefusedOnMacOS(t *testing.T) {
	d := newProcessDouble(t)
	t.Setenv("HOME", "/Users/x")
	spec := macProcessSpec()
	spec.ExecHost = "/opt/tools/bin/codex"
	spec.ExecHostDir = "/opt/tools"
	for _, caps := range []ProcessCaps{{}, {Init: true, Proxy: true}} {
		if err := processSupports(spec, caps); err == nil || !strings.Contains(err.Error(), "process.execHostDir is Linux only") {
			t.Errorf("caps %+v: %v", caps, err)
		}
	}
	if err := (&hull{bin: d.bin}).Run(spec); err == nil || !strings.Contains(err.Error(), "process.execHostDir") {
		t.Errorf("Run: %v", err)
	}
	if d.asked("run") {
		t.Errorf("hull was asked to boot: %q", d.calls())
	}
	spec.ExecHostDir = ""
	if err := processSupports(spec, ProcessCaps{}); err != nil {
		t.Errorf("the positive control, execHost alone: %v", err)
	}
}

// hull refuses every top-level directory that starts with lib, and a system
// directory by its real path; brig mirrors both, which its own list cannot
// show.
func TestExecHostUnderSystemDirMirrorsHullsLibPrefixAndRealPaths(t *testing.T) {
	old := execHostSystemDirs
	t.Cleanup(func() { execHostSystemDirs = old })
	execHostSystemDirs = []string{"/lib"}
	for _, d := range []string{"/libexec", "/libexec/tools", "/library/x"} {
		if execHostUnderSystemDir(d) == "" {
			t.Errorf("%s is not refused", d)
		}
	}
	if got := execHostUnderSystemDir("/data/tools"); got != "" {
		t.Errorf("/data/tools refused as %s", got)
	}
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(root, "data", "srv")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "srv")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	execHostSystemDirs = []string{link}
	if got := execHostUnderSystemDir(filepath.Join(real, "tools")); got == "" {
		t.Errorf("a path under the real path of a system directory is not refused")
	}
}

func TestExecHostRefusesAContainerdRootFromTheDaemonConfig(t *testing.T) {
	cfg := filepath.Join(t.TempDir(), "config.toml")
	body := "version = 2\nroot = \"/data/containerd\"\nstate = '/data/run/containerd'\n[plugins]\nroot = \"/ignored\"\n"
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	old := containerdConfigPath
	containerdConfigPath = cfg
	defer func() { containerdConfigPath = old }()
	dirs := execHostStateDirs(nil)
	for _, want := range []string{"/data/containerd", "/data/run/containerd"} {
		if !slices.Contains(dirs, want) {
			t.Errorf("%s is not refused: %v", want, dirs)
		}
	}
	if slices.Contains(dirs, "/ignored") {
		t.Errorf("a key under a table was read: %v", dirs)
	}
}
