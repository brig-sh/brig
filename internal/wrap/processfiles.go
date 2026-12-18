package wrap

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	pathpkg "path"
	"slices"
	"strings"
	"syscall"

	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// A process sandbox has no kernel of its own, so the volumes: of a profile
// cannot be mounted in it: there is no tmpfs to cover a directory with and no
// root to mount as. What they are for is kept another way.
//
// The agent's HOME is the workspace, as the guest home is the workspace in a
// microVM: hull mounts it read-write at its own path on macOS and at the
// profile's guestHome on Linux, and brig hands HOME to every process it
// starts there. So every profile path under the home is the workspace's own,
// and a hostmount is simply the workspace file at its path.
//
// What brig delivers that must not reach the workspace goes in a directory
// private to the instance, which hull removes with it: brig-private under
// hull's instance tmp on macOS (<store>/instances/<id>/tmp/brig-private), a
// directory brig delivers into and nothing else does, and the container's
// /dev/shm on Linux, a tmpfs of the container's own mount namespace that goes
// when its processes do. There:
//
//   - a tmpfs with at: and no hostmount under it is a 0700 directory at its
//     at:, and a files: binding under it lands in it 0600. A value of the
//     environment that names the at: names that directory;
//   - on Linux, the brig CA and the MCP configuration, at their /brig paths.
//     A macOS process sandbox reaches no brig.internal and has neither.
//
// A tmpfs with no at:, or with a hostmount under it, is the workspace's own
// directory: the hostmounts are what a hole in the tmpfs keeps, and they are
// workspace files. A value naming its at: names that directory. A files:
// binding under one would land on workspace disk, so a process run refuses
// it before anything boots (processFileRefusal).
//
// Each path brig puts in the private directory is listed, as it is written,
// in a manifest there (deliveredManifest). On macOS the instance tmp outlives
// a stop until the instance is removed, so brig stop and rm remove what the
// manifest lists, and the whole private directory when the manifest cannot
// be read as brig writes it (removeDelivered). hull removes the directory
// with the instance either way: brig's removal is an extra, never the only
// line. On Linux the tmpfs goes with the container's processes, and brig
// reads nothing back from it: the agent owns /dev/shm, manifest included.
//
// The difference from a microVM is worth saying plainly. On macOS the private
// directory is on host disk, not in memory, until the instance is removed;
// and the tmpfs a microVM would keep in memory is, when it holds a hostmount,
// a directory of the workspace. A process sandbox is a weaker boundary chosen
// by name, and this is part of what it costs.

// linuxPrivateRoot is the private directory of a process sandbox on Linux:
// the container's /dev/shm, which containerd's default spec mounts as a tmpfs
// of the container's own, mode 1777, so the instance's user, who is not root,
// writes there and nothing written there reaches host disk.
const linuxPrivateRoot = "/dev/shm"

// macPrivateDir is the private directory of a process sandbox on macOS,
// under hull's instance tmp: brig's alone to deliver into, so brig may remove
// the whole of it once the sandbox is down.
const macPrivateDir = "brig-private"

// deliveredManifest is the manifest of what brig delivered into the private
// directory of a process sandbox, in that directory: one path a line, each
// relative to the directory.
const deliveredManifest = ".brig-delivered"

// maxManifest and maxManifestLine bound the manifest brig reads back, and a
// line of it. The agent can write it, so a manifest past either is not read
// at all: brig removes the whole private directory instead.
const (
	maxManifest     = 64 << 10
	maxManifestLine = 1024
)

// privateRoot is the private directory of this process sandbox, or "" when
// the run is not one, or on macOS before the instance exists.
func (c *Config) privateRoot() string {
	switch {
	case c.linuxProcess():
		return linuxPrivateRoot
	case c.macProcess() && c.instanceTmp != "":
		return path(c.instanceTmp, macPrivateDir)
	}
	return ""
}

// privatePath is where a process sandbox keeps p, an absolute path brig
// delivers to: the at: of a private tmpfs, or the brig CA's or the MCP
// configuration's path. It is p in a microVM.
func (c *Config) privatePath(p string) string {
	if !c.processIsolation() {
		return p
	}
	return c.privateRoot() + p
}

// privateTmpfs reports whether a process sandbox keeps the tmpfs t in its
// private directory: t has an at:, and no hostmount lies under it.
func (c *Config) privateTmpfs(t profile.Volume) bool {
	if t.At == "" {
		return false
	}
	for _, h := range c.Profile.HostMounts() {
		if profile.Under(h.Path, t.Path) {
			return false
		}
	}
	return true
}

// processTarget is where a files: binding at rel lands in a process sandbox,
// and false when it is under no private tmpfs: such a binding is refused
// before the boot. See processFileRefusal.
func (c *Config) processTarget(rel string) (string, bool) {
	t, at, ok := c.relocatedIn(rel)
	if !ok || !c.privateTmpfs(t) {
		return "", false
	}
	return c.privatePath(at), true
}

// processFileRefusal refuses a process run whose profile delivers a files:
// binding the process sandbox could only write to workspace disk: one under
// a tmpfs with no at:, or under one with a hostmount, which a process
// sandbox keeps in the workspace. A binding whose secret is routed through
// the broker is gone from the profile by now, and needs no file.
func (c *Config) processFileRefusal() error {
	for _, b := range c.Profile.Files {
		if _, ok := c.processTarget(b.Path); ok {
			continue
		}
		why := "is under no tmpfs with an at:"
		if t, _, ok := c.relocatedIn(b.Path); ok {
			why = fmt.Sprintf("is under the tmpfs %s, which has a hostmount under it", t.Path)
		}
		return fmt.Errorf("%s delivers %s as the file %s, which %s. A process sandbox has no tmpfs: it "+
			"keeps such a directory in the workspace, so the credential would land on host disk. Route "+
			"the secret through the credential broker (docs/broker.md), give the file a tmpfs of its own "+
			"with an at: and no hostmount under it, or run it as a microVM",
			c.profileNoun(), b.Ref, b.Path, why)
	}
	return nil
}

// fillInstanceDirs reads where hull keeps the tmp of this process sandbox on
// macOS, its private directory, which exists once the sandbox does.
func (c *Config) fillInstanceDirs() error {
	if c.Runtime == nil {
		return errors.New("no runtime to ask where the instance's tmp is")
	}
	r, ok := c.Runtime.(runtime.InstanceDirReader)
	if !ok {
		return fmt.Errorf("%s cannot say where the process sandbox %s keeps its tmp", c.Runtime.Kind(), c.VMName)
	}
	_, tmp, err := r.InstanceDirs(c.VMName)
	if err != nil {
		return err
	}
	c.instanceTmp = tmp
	return nil
}

// processDirScript makes, in a process sandbox, each directory $2, $4, ...
// 0700, after listing $3, $5, ... in the manifest $1. It runs as the
// sandbox's own user, so it can do nothing the agent could not. Every path
// is absolute, so none reads as an option.
const processDirScript = `set -eu
umask 077
m=$1
shift
mkdir -p -- "${m%/*}"
touch -- "$m"
while [ $# -gt 1 ]; do
  grep -qxF -- "$2" "$m" || printf '%s\n' "$2" >> "$m"
  mkdir -p -- "$1"
  chmod 700 "$1"
  shift 2
done`

// processFileScript writes the file $1 from stdin, with the mode $2 as chmod
// takes it, and checks that $3 bytes landed, after listing $5 in the
// manifest $4. umask 077 and noclobber, so the file is created by this open,
// never one the agent left, and is never readable by anyone else for a
// moment. Nothing is chowned: the file is the sandbox user's, which is the
// agent's.
const processFileScript = `set -eu
umask 077
mkdir -p -- "${4%/*}"
touch -- "$4"
grep -qxF -- "$5" "$4" || printf '%s\n' "$5" >> "$4"
mkdir -p -- "${1%/*}"
rm -f -- "$1"
set -C
cat > "$1"
chmod "$2" "$1"
size=$(wc -c < "$1" | tr -d ' \t')
[ "$size" = "$3" ] || { echo "it holds $size bytes after delivery, not the $3 written, so the sandbox has no usable credential where it expects one" >&2; exit 1; }`

// manifestEntry is p, a path in the private directory, as the manifest
// lists it: relative to the directory.
func (c *Config) manifestEntry(p string) string {
	return strings.TrimPrefix(strings.TrimPrefix(p, c.privateRoot()), "/")
}

// makePrivateDirs makes each of dirs, paths in the private directory, 0700,
// and lists them in the manifest.
func (c *Config) makePrivateDirs(dirs ...string) error {
	if len(dirs) == 0 {
		return nil
	}
	cmd := []string{"sh", "-c", processDirScript, "sh", path(c.privateRoot(), deliveredManifest)}
	for _, d := range dirs {
		cmd = append(cmd, d, c.manifestEntry(d))
	}
	if _, err := c.Runtime.Output(runtime.ExecSpec{Name: c.VMName, Cmd: cmd}); err != nil {
		return fmt.Errorf("could not make %s in the process sandbox %s: %w", strings.Join(dirs, ", "), c.VMName, err)
	}
	return nil
}

// deliverProcessFiles lays out the private tmpfs directories of a process
// sandbox and writes its files there. See the comment at the top of this
// file.
//
// Idempotent, as deliverSecretFiles is: called on a boot and on every join,
// so a rotated credential reaches a running agent. A binding that did not
// resolve leaves nothing behind, not even an empty file.
func (c *Config) deliverProcessFiles() error {
	p := c.Profile
	if !slices.ContainsFunc(p.Tmpfs(), c.privateTmpfs) && len(p.Files) == 0 {
		return nil
	}
	if c.macProcess() && c.instanceTmp == "" {
		if err := c.fillInstanceDirs(); err != nil {
			return fmt.Errorf("cannot find the tmp of the process sandbox %s: %w", c.VMName, err)
		}
	}
	var dirs []string
	for _, t := range p.Tmpfs() {
		if c.privateTmpfs(t) {
			dirs = append(dirs, c.privatePath(t.At))
		}
	}
	if err := c.makePrivateDirs(dirs...); err != nil {
		return err
	}
	for _, b := range p.Files {
		r, err := profile.ParseRef(b.Ref)
		if err != nil {
			return fmt.Errorf("file %s: %w", b.Path, err)
		}
		if _, ok := c.secrets.Values[r.Name]; !ok {
			continue
		}
		if err := c.writeProcessFile(b, r.Name); err != nil {
			return err
		}
	}
	return nil
}

// writeProcessFile writes one resolved file in one exec: see
// processFileScript. The value goes in on stdin, never in argv.
func (c *Config) writeProcessFile(b profile.FileBinding, name string) error {
	target, ok := c.processTarget(b.Path)
	if !ok {
		// Load refused this run already; a Config built some other way
		// still writes nothing to the workspace.
		return c.processFileRefusal()
	}
	mode, err := b.FileMode()
	if err != nil {
		return fmt.Errorf("file %s: %w", b.Path, err)
	}
	value := c.secrets.Values[name]
	if len(value) == 0 {
		return fmt.Errorf("%s resolved to an empty value, so the sandbox would have an empty "+
			"credential where it expects one", b.Path)
	}
	if l, ok := c.Runtime.(runtime.FeedLimiter); ok && l.MaxFeed() > 0 && len(value) > l.MaxFeed() {
		return fmt.Errorf("%s is %d bytes and this version of %s takes at most %d in one exec, "+
			"so brig cannot write it through one open file; install a newer %s",
			b.Path, len(value), c.Runtime.Kind(), l.MaxFeed(), c.Runtime.Kind())
	}
	if err := c.Runtime.Feed(runtime.ExecSpec{
		Name: c.VMName,
		Cmd: []string{"sh", "-c", processFileScript, "sh", target,
			fmt.Sprintf("%04o", mode.Perm()), fmt.Sprint(len(value)),
			path(c.privateRoot(), deliveredManifest), c.manifestEntry(target)},
		Stdin: strings.NewReader(value),
	}); err != nil {
		return fmt.Errorf("could not write %s in the sandbox: %w", b.Path, err)
	}
	return nil
}

// removeDelivered removes, host-side, what brig delivered into the private
// directory of a process sandbox on macOS: what its manifest lists, and the
// manifest. It reads what was delivered, not what the profile declares, so a
// Brigfile target's Config, which has no profile, removes the same, and needs
// no state of brig's that a prune could drop: the manifest is in the
// directory it lists.
//
// An extra, not the line of defence: hull removes the instance's tmp with the
// instance. It runs for any sandbox whose runtime can say where a process
// instance's tmp is, which is hull on macOS, and does nothing for one that
// has none: a microVM, a removed instance. Quiet unless a removal fails.
//
// The agent can write the directory, the manifest among it, so nothing it
// wrote is trusted. The walk goes through an os.Root at the instance's tmp,
// and another at the private directory, checked to be the directory the tmp
// holds under that name: a path that would leave it is refused, a link is
// removed as a link and never followed. A manifest that is not as brig
// writes it, too long, a line too long, or a line that is not a plain
// relative path inside the directory, is not read in part: the whole private
// directory goes instead, which holds nothing but what brig delivered and
// what the agent wrote under it, as a microVM's tmpfs goes at its stop. It
// runs once the sandbox is stopped, so nothing in it is in use.
//
// Linux is left out by name: the private directory is the container's
// /dev/shm, which the agent owns, and goes with the container's processes.
// brig acts on no host path from what the agent could write there.
func (c *Config) removeDelivered() {
	if c.Runtime == nil || processOnLinux(c.Runtime) {
		return
	}
	r, ok := c.Runtime.(runtime.InstanceDirReader)
	if !ok {
		return
	}
	_, tmp, err := r.InstanceDirs(c.VMName)
	if err != nil {
		return
	}
	root, err := os.OpenRoot(tmp)
	if err != nil {
		return
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(macPrivateDir); errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err := removeListed(root); err != nil {
		if err := root.RemoveAll(macPrivateDir); err != nil {
			c.warnf("could not remove what brig delivered into the process sandbox %s: %v", c.VMName, err)
		}
		return
	}
	// The directory itself once it is empty. What the agent wrote under it
	// outside the deliveries stays for hull's rm.
	_ = root.Remove(macPrivateDir)
}

// removeListed removes what the manifest of the private directory under tmp
// lists, the directories mkdir -p made on the way once they are empty, and
// the manifest. Any error, from the directory, the manifest or a removal, is
// returned for removeDelivered to remove the whole directory instead.
func removeListed(tmp *os.Root) error {
	held, err := tmp.Lstat(macPrivateDir)
	if err != nil {
		return err
	}
	if !held.IsDir() {
		return fmt.Errorf("%s is not a directory", macPrivateDir)
	}
	dir, err := tmp.OpenRoot(macPrivateDir)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	// The name was looked at without following it, and opened again: a
	// directory swapped in between is not the one brig looked at.
	if opened, err := dir.Stat("."); err != nil || !os.SameFile(held, opened) {
		return fmt.Errorf("%s changed while brig opened it", macPrivateDir)
	}
	entries, err := readManifest(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := dir.RemoveAll(e); err != nil {
			return err
		}
	}
	for _, e := range entries {
		for d := pathpkg.Dir(e); d != "."; d = pathpkg.Dir(d) {
			if dir.Remove(d) != nil {
				break
			}
		}
	}
	if err := dir.Remove(deliveredManifest); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

// readManifest reads the manifest under root: at most maxManifest bytes, each
// line at most maxManifestLine, each a clean path relative to root that does
// not leave it, as brig writes it. Anything else is an error, and nothing of
// it is returned: the agent can write the file.
func readManifest(root *os.Root) ([]string, error) {
	f, err := root.OpenFile(deliveredManifest, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", deliveredManifest)
	}
	blob, err := io.ReadAll(io.LimitReader(f, maxManifest+1))
	if err != nil {
		return nil, err
	}
	if len(blob) > maxManifest {
		return nil, fmt.Errorf("%s is longer than %d bytes", deliveredManifest, maxManifest)
	}
	if len(blob) == 0 {
		return nil, nil
	}
	if blob[len(blob)-1] != '\n' {
		return nil, fmt.Errorf("%s does not end in a newline", deliveredManifest)
	}
	var out []string
	for _, line := range strings.Split(string(blob[:len(blob)-1]), "\n") {
		if len(line) > maxManifestLine {
			return nil, fmt.Errorf("%s holds a line longer than %d bytes", deliveredManifest, maxManifestLine)
		}
		if line == "" || line == "." || line == deliveredManifest || pathpkg.Clean(line) != line ||
			pathpkg.IsAbs(line) || line == ".." || strings.HasPrefix(line, "../") {
			return nil, fmt.Errorf("%s holds %q, which is not a path brig delivered", deliveredManifest, line)
		}
		out = append(out, line)
	}
	return out, nil
}

// rewritePrivateEnv maps, on a process sandbox, every value of vars that
// names a path brig moved: one at or under the at: of a private tmpfs, the
// brig CA or the MCP configuration, to that path in the private directory,
// so CLAUDE_CONFIG_DIR=/brig/claude names <private>/brig/claude; and one
// under the at: of a tmpfs kept in the workspace to that directory there, so
// the same value names <home>/.claude when a hostmount sits under it. On
// macOS before the instance exists there is no private directory to name,
// and a value that would name one is left out rather than pointing the agent
// at a host path outside its sandbox.
func (c *Config) rewritePrivateEnv(vars []runtime.Var) []runtime.Var {
	if !c.processIsolation() {
		return vars
	}
	type move struct{ from, to string }
	var private []string
	var kept []move
	for _, t := range c.Profile.Tmpfs() {
		switch {
		case t.At == "":
		case c.privateTmpfs(t):
			private = append(private, slashClean(t.At))
		default:
			kept = append(kept, move{slashClean(t.At), path(c.guestHome(), slashClean(t.Path))})
		}
	}
	private = append(private, pathpkg.Dir(injector.GuestCAPath), pathpkg.Dir(GuestMCPConfigPath))
	out := make([]runtime.Var, 0, len(vars))
	for _, v := range vars {
		if underAt(v.Value, private) {
			if c.privateRoot() == "" {
				continue
			}
			v.Value = c.privatePath(v.Value)
		} else {
			for _, m := range kept {
				if underAt(v.Value, []string{m.from}) {
					v.Value = m.to + strings.TrimPrefix(v.Value, m.from)
					break
				}
			}
		}
		out = append(out, v)
	}
	return out
}

// underAt reports whether value is one of ats or a path under one.
func underAt(value string, ats []string) bool {
	for _, at := range ats {
		if value == at || strings.HasPrefix(value, at+"/") {
			return true
		}
	}
	return false
}
