package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// process.execHost on Linux. hull runs an --exec-host binary inside the
// image there, and --exec-host-dir DIR binds DIR read-only at its real path
// in place of the binary alone; hull refuses a DIR that would show the
// instance more than the tool (hull's docs/process-isolation.md, "--exec-host
// on Linux").
//
// On a hull whose --idle takes --exec-host (run.processIdleExecHost, which
// ProcessCaps reads as IdleExecHost), brig hands hull the binary by its real
// path, with --exec-host-dir for process.execHostDir, beside --idle. hull
// binds the file alone, read-only, nosuid and nodev, or DIR without the
// mounts below it, pins the binary's sha256 and checks it at every exec, and
// its init idles; brig execs the binary by its real path, as it does every
// agent. CheckLinuxExecHost refuses before the boot what hull refuses for
// that bind: a binary in hull's or containerd's state or under a read-write
// share, and with process.execHostDir, every DIR hull refuses.
//
// On an older hull brig hands hull neither flag: --exec-host would make the
// agent the instance's command, and that hull refuses it beside --idle. brig
// keeps the instance up with hull's init or the sleep keepalive and execs the
// agent beside it, as it does for every other process sandbox. hull's
// --shared-dir takes a directory and no single file, so brig shares the
// directory that holds the binary, D, read-only at its real path, where hull
// would bind --exec-host-dir: process.execHostDir with its links resolved,
// or the directory the binary's real path is in. brig execs the binary by
// its real path under D and pins that file, so a process.execHost that is a
// link works as hull's --exec-host takes one. CheckLinuxExecHost refuses,
// before anything boots, every D hull refuses for --exec-host-dir, and every
// binary hull refuses for --exec-host.
//
// That share is not hull's --exec-host-dir mount. That one binds D without
// the mounts below it, nosuid and nodev. --shared-dir binds D and every
// mount below it, read-only and with neither flag, so the sandbox also sees
// what is mounted under D, and a setuid file or a device node in D is left
// to no_new_privs and the device cgroup. A hull with IdleExecHost is never
// handed that share.

// execHostSystemDirs are the directories hull refuses for --exec-host-dir,
// as each is and everything under it. A test replaces them, so that a
// directory under t.TempDir(), which is under /tmp or /var, can be shared.
var execHostSystemDirs = []string{"/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/usr", "/etc",
	"/boot", "/dev", "/proc", "/sys", "/run", "/var", "/srv", "/mnt", "/opt", "/tmp"}

// getentPath and passwdPath are where the users and their homes are read, as
// hull reads them: getent passwd, through the name service switch, so an
// SSSD or LDAP user counts, and the passwd file beside it, or alone on a host
// without getent. A test replaces both.
var (
	getentPath = "/usr/bin/getent"
	passwdPath = "/etc/passwd"
)

// getentTimeout bounds one `getent passwd`. A name service that does not
// answer, an LDAP server out of reach behind nslcd or SSSD, would otherwise
// hold the run for as long as NSS keeps trying. One that runs out is a
// getent that failed: the passwd file is read in its place, and a run with
// neither is refused. A test shortens it.
var getentTimeout = 5 * time.Second

// containerdState is containerd's state by default, which holds the
// instance's own root file system. When brig shares D with --shared-dir, not
// --exec-host, hull's check against the directories the daemon reports does
// not run for it, so brig adds the root and state that the daemon's config
// file sets (containerdConfigPath), and a layout set any other way is not
// checked. With --exec-host hull runs that check too.
var containerdState = []string{"/var/lib/containerd", "/run/containerd"}

// containerdConfigPath is containerd's config file. A test replaces it.
var containerdConfigPath = "/etc/containerd/config.toml"

var containerdConfigDir = regexp.MustCompile(`^(root|state)\s*=\s*["']([^"']+)["']`)

// containerdConfigDirs returns the root and state set at the top level of
// containerd's config file, or none when it is unreadable or sets neither.
func containerdConfigDirs() []string {
	b, err := os.ReadFile(containerdConfigPath)
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			break // past the top-level keys
		}
		if m := containerdConfigDir.FindStringSubmatch(line); m != nil && filepath.IsAbs(m[2]) {
			out = append(out, filepath.Clean(m[2]))
		}
	}
	return out
}

// execHostUnderSystemDir returns the system directory d is or lies under, by
// its name or by its real path, or "". Like hull's underSystemDir, it also
// takes every top-level directory whose name starts with lib (/libexec,
// /library), and each listed directory as resolved, so a /srv that is a link
// to /data/srv refuses /data/srv/tools.
func execHostUnderSystemDir(d string) string {
	if len(execHostSystemDirs) > 0 {
		first, _, _ := strings.Cut(strings.TrimPrefix(d, "/"), "/")
		if strings.HasPrefix(first, "lib") {
			return "/" + first
		}
	}
	for _, sys := range execHostSystemDirs {
		for _, c := range []string{sys, evalLoose(sys)} {
			if d == c || within(d, c) {
				return c
			}
		}
	}
	return ""
}

// execHostStateDirs are the directories hull refuses D to overlap: containerd's
// state, and under each of homes, hull's state and containerd's per-user
// data, and $XDG_STATE_HOME/hull.
func execHostStateDirs(homes []string) []string {
	out := slices.Clone(containerdState)
	add := func(p string) {
		for _, c := range []string{filepath.Clean(p), evalLoose(filepath.Clean(p))} {
			if !slices.Contains(out, c) {
				out = append(out, c)
			}
		}
	}
	for _, d := range containerdConfigDirs() {
		add(d)
	}
	for _, h := range homes {
		if h != "/" {
			add(filepath.Join(h, ".local", "share", "containerd"))
			add(filepath.Join(h, ".local", "state", "hull"))
		}
	}
	if st := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(st) {
		add(filepath.Join(st, "hull"))
	}
	return out
}

// CheckLinuxExecHost refuses a process.execHost that hull on Linux would
// refuse, with the rule that refuses it, and returns nil for a run without
// one. The binary is taken at its real path, so a link is followed as hull's
// --exec-host follows it. caps is what the hull says its process sandbox
// does: with caps.IdleExecHost and no process.execHostDir hull binds the
// binary alone, and only the file is checked (checkLinuxExecHostFile).
// Otherwise D, the directory the sandbox reads, is process.execHostDir,
// checked as named and as resolved, as hull checks --exec-host-dir, or else
// the directory of the binary's real path, which brig shares on a hull
// without caps.IdleExecHost.
func CheckLinuxExecHost(spec RunSpec, caps ProcessCaps) error {
	if spec.ExecHost == "" {
		return nil
	}
	if err := checkPrintablePath("process.execHost", spec.ExecHost); err != nil {
		return err
	}
	realBin := evalLoose(filepath.Clean(spec.ExecHost))
	if err := checkPrintablePath("process.execHost", realBin); err != nil {
		return err
	}
	if caps.IdleExecHost && spec.ExecHostDir == "" {
		return checkLinuxExecHostFile(spec, realBin)
	}
	what, dir := "the directory of process.execHost", filepath.Dir(realBin)
	if spec.ExecHostDir != "" {
		what, dir = "process.execHostDir", filepath.Clean(spec.ExecHostDir)
		if err := checkPrintablePath(what, spec.ExecHostDir); err != nil {
			return err
		}
	}
	realDir := evalLoose(dir)
	if err := checkPrintablePath(what, realDir); err != nil {
		return err
	}
	how := "brig shares %s %s read-only with the sandbox"
	if caps.IdleExecHost {
		how = "hull binds %s %s read-only into the sandbox"
	}
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("process.execHost %s: %s, and %s",
			spec.ExecHost, fmt.Sprintf(how, what, dir), fmt.Sprintf(format, a...))
	}
	// Only a named directory can miss the binary: the default is the
	// binary's own. Both sides are real paths, as hull compares them.
	if !within(realBin, realDir) {
		return fmt.Errorf("process.execHost %s: process.execHostDir %s does not hold the binary, whose real "+
			"path is %s; name a directory that holds it", spec.ExecHost, dir, realBin)
	}
	homes, err := execHostHomes()
	if err != nil {
		return fmt.Errorf("process.execHost %s: brig cannot read the users' home directories, which %s %s "+
			"may not be, hold or lie under: %w", spec.ExecHost, what, dir, err)
	}
	dirs := []string{dir}
	if realDir != dir {
		dirs = append(dirs, realDir)
	}
	const elsewhere = "put the binary in a directory of its own and name that with process.execHostDir"
	for _, d := range dirs {
		if d == "/" {
			return refuse("that is /, which would show the sandbox the whole host; %s", elsewhere)
		}
		if s := execHostUnderSystemDir(d); s != "" {
			return refuse("%s is or lies under %s, a system directory hull refuses to share as a whole; %s",
				d, s, elsewhere)
		}
		if store := hullStore(userHome()); store != "" && overlaps(d, store) {
			return refuse("%s overlaps hull's store %s, which holds the images and the other instances; %s",
				d, store, elsewhere)
		}
		if b := brigDirOf(d, true); b != "" {
			return refuse("%s is, holds or lies under %s, brig's own state (the credential broker's keys, the "+
				"gateways' sockets, every sandbox's home), which a process sandbox must not see; %s", d, b, elsewhere)
		}
		for _, home := range homes {
			// A user whose home is / counts for / alone, which is refused
			// above.
			if home != "/" && overlaps(d, home) {
				return refuse("%s is, holds or lies under the home %s, which a process sandbox must not see; %s",
					d, home, elsewhere)
			}
		}
		for _, s := range execHostStateDirs(homes) {
			if overlaps(d, s) {
				return refuse("%s overlaps containerd's state %s, which holds the instance's own root file "+
					"system; %s", d, s, elsewhere)
			}
		}
	}
	for _, s := range spec.Shares {
		hosts := []string{filepath.Clean(s.Host)}
		if r := evalLoose(hosts[0]); r != hosts[0] {
			hosts = append(hosts, r)
		}
		// D is mounted at its real path, so that is where a share's mount
		// point would sit under it or hold it.
		guest := filepath.Clean(s.Guest)
		if guest == realDir || within(guest, realDir) {
			return refuse("the volume %s would be mounted at %s, which is or lies under %s; hull refuses a "+
				"share under the directory; %s", s.Host, s.Guest, realDir, elsewhere)
		}
		if s.ReadOnly {
			continue
		}
		if within(realDir, guest) {
			return refuse("the read-write volume %s is mounted at %s, which holds it, so the agent could change "+
				"what the binary loads; %s", s.Host, s.Guest, elsewhere)
		}
		for _, h := range hosts {
			if realBin == h || within(realBin, h) {
				return refuse("the binary is inside %s, which the sandbox mounts read-write as its "+
					"workspace or its project, so the agent could change it; give it a binary it cannot "+
					"write, or run the sandbox as a microVM", h)
			}
			for _, d := range dirs {
				if overlaps(d, h) {
					return refuse("%s overlaps %s, which the sandbox mounts read-write as its workspace or "+
						"its project, so the agent could change what the binary loads; %s", d, h, elsewhere)
				}
			}
		}
	}
	return nil
}

// checkLinuxExecHostFile is CheckLinuxExecHost for a binary hull binds
// alone, read-only at its real path realBin: --exec-host with --idle and no
// --exec-host-dir. Nothing else of its directory reaches the sandbox, so the
// directory rules do not apply, and these are hull's refusals of the file
// (hull's resolveLinuxExecHost): a binary in hull's or containerd's state,
// which holds the instance's own root file system, one under a read-write
// share, which the agent could change, and a read-write share that would
// hold the bind's mount point. brig also refuses one in its own directories.
// The state is listed for $HOME and the sudo user's home, as hull lists it,
// so no passwd database is read.
func checkLinuxExecHostFile(spec RunSpec, realBin string) error {
	refuse := func(format string, a ...any) error {
		return fmt.Errorf("process.execHost %s: hull binds the binary %s alone, read-only, into the sandbox, "+
			"and %s", spec.ExecHost, realBin, fmt.Sprintf(format, a...))
	}
	var homes []string
	if h := os.Getenv("HOME"); filepath.IsAbs(h) {
		homes = append(homes, filepath.Clean(h))
	}
	if e, ok := sudoUser(); ok && filepath.IsAbs(e.home) {
		homes = append(homes, filepath.Clean(e.home))
	}
	// Each as named and as resolved, as hull resolves them.
	for _, s := range execHostStateDirs(homes) {
		for _, d := range []string{s, evalLoose(s)} {
			if realBin == d || within(realBin, d) {
				return refuse("it is under %s, which holds hull's or containerd's state; put the binary elsewhere", d)
			}
		}
	}
	if b := brigDirOf(realBin, true); b != "" {
		return refuse("it is under %s, brig's own state (the credential broker's keys, the gateways' sockets, "+
			"every sandbox's home), which a process sandbox must not see; put the binary elsewhere", b)
	}
	for _, s := range spec.Shares {
		if s.ReadOnly {
			continue
		}
		hosts := []string{filepath.Clean(s.Host)}
		if r := evalLoose(hosts[0]); r != hosts[0] {
			hosts = append(hosts, r)
		}
		for _, h := range hosts {
			if realBin == h || within(realBin, h) {
				return refuse("it is inside %s, which the sandbox mounts read-write as its workspace or its "+
					"project, so the agent could change it; give it a binary it cannot write, or run the "+
					"sandbox as a microVM", h)
			}
		}
		if guest := filepath.Clean(s.Guest); within(realBin, guest) {
			return refuse("the read-write volume %s is mounted at %s, which would hold the binary's mount "+
				"point; put the binary elsewhere", s.Host, s.Guest)
		}
	}
	return nil
}

// execHostShare is the directory brig shares read-only, at its own path,
// for spec's process.execHost on Linux: process.execHostDir with its links
// resolved, at its real path as hull would bind --exec-host-dir, or the
// directory of the binary's real path. Either holds the binary's real path, which is
// what brig execs. "" without an execHost.
func execHostShare(spec RunSpec) string {
	if spec.ExecHost == "" {
		return ""
	}
	if spec.ExecHostDir != "" {
		return evalLoose(filepath.Clean(spec.ExecHostDir))
	}
	return filepath.Dir(evalLoose(filepath.Clean(spec.ExecHost)))
}

// evalLoose is p with the links of its deepest existing ancestor resolved
// and the rest appended, so that a path that does not exist yet resolves as
// the directory above it does: /etc/tool is /private/etc/tool on macOS
// whether or not tool is there.
func evalLoose(p string) string {
	if real, err := filepath.EvalSymlinks(p); err == nil {
		return real
	}
	parent := filepath.Dir(p)
	if parent == p {
		return p
	}
	return filepath.Join(evalLoose(parent), filepath.Base(p))
}

// overlaps reports whether a and b are the same directory, or one lies
// under the other. Both are clean absolute paths.
func overlaps(a, b string) bool {
	return a == b || within(a, b) || within(b, a)
}

// execHostHomes are the homes D may not be, hold or lie under, as hull lists
// them: every home the passwd database lists (getent passwd and passwdPath),
// $HOME, and the homes of the user sudo ran brig for and of the user brig
// runs as, each looked up through getent, so an SSSD or LDAP user's home
// counts even where that source does not enumerate its users. Each is
// cleaned, as named and as resolved. A database neither source can give is
// an error, as it is for hull, so a home is never missed.
//
// The answer is kept for the rest of the brig invocation, keyed by what it
// was read from, so the run's several checks ask the name service once: a
// name service out of reach holds a run for one getentTimeout per lookup,
// not one per check.
func execHostHomes() ([]string, error) {
	key := execHostHomesKey{getentPath, passwdPath, os.Getenv("HOME"), os.Getenv("SUDO_USER"),
		os.Getenv("SUDO_UID"), os.Getuid()}
	homesCache.Lock()
	defer homesCache.Unlock()
	if r, ok := homesCache.m[key]; ok {
		return slices.Clone(r.homes), r.err
	}
	homes, err := readExecHostHomes()
	if homesCache.m == nil {
		homesCache.m = map[execHostHomesKey]execHostHomesResult{}
	}
	homesCache.m[key] = execHostHomesResult{homes, err}
	return slices.Clone(homes), err
}

// execHostHomesKey is what execHostHomes reads the homes from, and
// execHostHomesResult what it read.
type (
	execHostHomesKey struct {
		getent, passwd, home, sudoUser, sudoUID string
		uid                                     int
	}
	execHostHomesResult struct {
		homes []string
		err   error
	}
)

// homesCache holds execHostHomes' answers for this process.
var homesCache struct {
	sync.Mutex
	m map[execHostHomesKey]execHostHomesResult
}

// readExecHostHomes reads the homes execHostHomes keeps.
func readExecHostHomes() ([]string, error) {
	entries, err := passwdEntries()
	if err != nil {
		return nil, err
	}
	var out []string
	add := func(h string) {
		if h == "" || !filepath.IsAbs(h) {
			return
		}
		h = filepath.Clean(h)
		for _, p := range []string{h, evalLoose(h)} {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	for _, e := range entries {
		add(e.home)
	}
	add(os.Getenv("HOME"))
	if e, ok := sudoUser(); ok {
		add(e.home)
	}
	if e, ok := lookupPasswd(strconv.Itoa(os.Getuid()), func(e passwdEntry) bool {
		return e.uid == strconv.Itoa(os.Getuid())
	}); ok {
		add(e.home)
	}
	return out, nil
}

// passwdEntry is one user of the passwd database: name, uid and home.
type passwdEntry struct{ name, uid, home string }

// sudoUser is the user sudo ran brig for, by SUDO_USER or else SUDO_UID,
// looked up as hull looks it up.
func sudoUser() (passwdEntry, bool) {
	if name := os.Getenv("SUDO_USER"); name != "" && !strings.ContainsAny(name, ":\n") {
		if e, ok := lookupPasswd(name, func(e passwdEntry) bool { return e.name == name }); ok {
			return e, true
		}
	}
	if id, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32); err == nil {
		uid := strconv.FormatUint(id, 10)
		return lookupPasswd(uid, func(e passwdEntry) bool { return e.uid == uid })
	}
	return passwdEntry{}, false
}

// errNoGetent is a host without getent at getentPath.
var errNoGetent = errors.New("no getent")

// getent runs `getent passwd` with keys and returns what it printed, or an
// error when it does not answer within getentTimeout. Exit status 2 is
// getent's "not found", which is no entry rather than an error.
func getent(keys ...string) ([]byte, error) {
	if _, err := os.Stat(getentPath); err != nil {
		return nil, errNoGetent
	}
	ctx, cancel := context.WithTimeout(context.Background(), getentTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, getentPath, append([]string{"passwd"}, keys...)...)
	// A child of getent that keeps its output open past the kill would hold
	// Output anyway. See agentCallWaitDelay.
	cmd.WaitDelay = time.Second
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return nil, fmt.Errorf("%s passwd: no answer within %s", getentPath, getentTimeout)
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 2 {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%s passwd: %w %s", getentPath, err, strings.TrimSpace(stderr.String()))
	}
	return out, nil
}

// passwdEntries lists the passwd database: every entry getent passwd
// enumerates, and every entry of passwdPath. It is an error when neither
// can be read.
func passwdEntries() ([]passwdEntry, error) {
	enumerated, gerr := getent()
	out := parsePasswd(enumerated)
	data, ferr := os.ReadFile(passwdPath)
	out = append(out, parsePasswd(data)...)
	if gerr != nil && ferr != nil {
		return nil, fmt.Errorf("read the passwd database: %w", errors.Join(gerr, ferr))
	}
	return out, nil
}

// lookupPasswd is the entry for key, a name or a decimal uid, that match
// takes: through getent, or from passwdPath when there is no getent or it
// fails.
func lookupPasswd(key string, match func(passwdEntry) bool) (passwdEntry, bool) {
	out, err := getent(key)
	if err != nil {
		out, _ = os.ReadFile(passwdPath)
	}
	for _, e := range parsePasswd(out) {
		if match(e) {
			return e, true
		}
	}
	return passwdEntry{}, false
}

// parsePasswd reads the entries of passwd(5) lines, skipping comments and
// lines it cannot read.
func parsePasswd(data []byte) []passwdEntry {
	var out []passwdEntry
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Split(line, ":")
		if len(f) < 7 {
			continue
		}
		if _, err := strconv.ParseUint(f[2], 10, 32); err != nil {
			continue
		}
		out = append(out, passwdEntry{name: f[0], uid: f[2], home: f[5]})
	}
	return out
}

// errExecHostDirMacOS refuses process.execHostDir on macOS, where hull
// refuses --exec-host-dir: the sandbox reads the binary's directory already.
var errExecHostDirMacOS = errors.New("process.execHostDir is Linux only: hull refuses --exec-host-dir on " +
	"macOS, where a process sandbox reads the binary's directory already; drop it from the profile")
