package wrap

import (
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// persistRoot is where a hostmount is pinned while the tmpfs goes over it.
//
// Under /run rather than anywhere in the workspace, so the pin never reaches
// host disk and never survives a boot.
//
// It is not out of the agent's reach. The shipped profiles run the guest as
// root, so the agent can write here too. A root guest can rewrite its own
// mount table either way, and which host paths are exposed is decided
// host-side, so this path keeps the pin off the workspace rather than away
// from the agent.
const persistRoot = "/run/brig/persist"

// guestRootUser is who the mounting execs run as. The mount syscall is the
// only privileged thing here; every target is created under a directory root
// already owns, so nothing else needs the privilege. On a profile whose guest
// is root this is the account the agent runs as anyway.
const guestRootUser = "root"

// deliverSecretFiles mounts the profile's volumes: and writes its files: into
// the guest.
//
// The order is the design. volumes: covers the agent's config directory with
// a tmpfs, so a credential written there cannot reach host disk. files: then
// writes it into that tmpfs as an ordinary file, never a bind mount on its own
// path: agents rewrite a credential file atomically (temp file, then rename),
// and rename onto a mountpoint returns EBUSY.
//
// Called on the already-running path as well as after a fresh boot, so every
// step below is idempotent: a mount is skipped when the path is already a
// mountpoint, and rewriting a credential the agent already read is how a
// rotated one reaches a live session.
//
// It clears the resolved values on the way out. Defence in depth rather than
// a control -- a Go process memory dump is already game over -- but retaining
// a plaintext refresh token for the process lifetime is the wrong default to
// write down.
func (c *Config) deliverSecretFiles() error {
	defer func() { c.secrets = creds.Resolution{} }()
	// A path of its own, with only what holds no credential of the host, so a
	// delivery added below does not reach such a sandbox. See hostcreds.go.
	if c.NoHostCredentials {
		if err := c.ensureGuestProject(); err != nil {
			return err
		}
		if len(c.Profile.Volumes) == 0 {
			return nil
		}
		if err := c.mountVolumes(); err != nil {
			return err
		}
		if err := c.verifyVolumes(); err != nil {
			return err
		}
		if err := c.seedGuestState(); err != nil {
			return err
		}
		return c.releaseTmpfs()
	}
	// The brig CA first, for a guest that reaches its routes at
	// brig.internal. It is no secret, and needs no tmpfs: see
	// briginternal.go.
	if err := c.deliverBrigCA(); err != nil {
		return err
	}
	// And the guest's MCP configuration, which names the token's variable
	// and holds no secret either.
	if err := c.deliverMCPConfig(); err != nil {
		return err
	}
	// The project of a projectDir: none run, before the early return below:
	// a profile with no files or volumes needs it as much as one with them.
	if err := c.ensureGuestProject(); err != nil {
		return err
	}
	// And the session token of a gcp route, in the file gcloud reads it
	// from. It is the token the guest already has in its environment.
	if err := c.deliverGCPToken(); err != nil {
		return err
	}
	if len(c.Profile.Volumes) == 0 && len(c.Profile.Files) == 0 {
		return nil
	}
	if err := c.mountVolumes(); err != nil {
		return err
	}
	if err := c.verifyVolumes(); err != nil {
		return err
	}
	if err := c.writeSecretFiles(); err != nil {
		return err
	}
	return c.releaseTmpfs()
}

// releaseTmpfs hands each covered directory to the guest user.
//
// Last, and unconditionally. The cover leaves the directory root-owned so that
// a guest that is not root plants nothing in it while brig is writing a
// credential there, which also means such an agent cannot write its own state
// into it until this runs -- including on a profile with no files: binding at
// all, where nothing else would ever hand it over. Where the guest is root, as
// on claude-code, the ownership holds nothing back: secretFileScript is what
// keeps the value on the tmpfs there.
func (c *Config) releaseTmpfs() error {
	var roots []string
	for _, t := range c.Profile.Tmpfs() {
		roots = append(roots, c.mountTarget(t.Path))
	}
	return c.chownGuest(roots, c.Profile.GuestUser())
}

// prepareVolumeTargets creates each hostmount's host-side path, before
// anything covers it.
//
// Host-side and through the workspace root, which is what makes it safe. Every
// one of these paths is inside the workspace, which the sandbox has had write
// access to for weeks; a root-run `mount --bind` that followed a planted
// symlink here would be an arbitrary-write primitive reaching whatever the
// link named on the host. os.Root refuses an escaping link outright and
// workspaceRoot.exists refuses one that stays inside, so a link anywhere on
// the path fails the run naming the path rather than being repaired.
//
// Run before the sandbox is created, not only before delivery: a container
// runtime takes its mounts at create time, so a source that does not exist yet
// is a boot that fails or a directory the runtime invents.
func (c *Config) prepareVolumeTargets() error {
	if len(c.Profile.Volumes) == 0 {
		return nil
	}
	r, err := c.openWorkspace()
	if err != nil {
		return err
	}
	defer func() { _ = r.Close() }()
	return c.ensureVolumeTargets(r)
}

// ensureVolumeTargets walks every volume path through the root and makes each
// the right kind, refusing a symlink at any component.
//
// It takes the root rather than opening its own so the boot's second pass can
// run it against the handle it already holds: the hostmount sources are paths
// inside the workspace, so the guest owns every component the way it owns the
// home and the project, and a source checked when the run began can be a symlink
// by the time it is handed to the runtime one restart later. Re-running this
// immediately before the share is built is the second look the workspace and the
// project already get, and the one a hostmount source lacked. ensureTarget
// refuses a symlink at any component, leaves an existing well-typed target
// alone, and recreates one the guest removed -- so a clean run is unchanged, a
// deleted source is remade empty rather than bound as whatever took its place,
// and a symlinked one is refused before its source reaches the runtime.
func (c *Config) ensureVolumeTargets(r *workspaceRoot) error {
	if len(c.Profile.Volumes) == 0 {
		return nil
	}
	for _, v := range profile.MountOrder(c.Profile.Volumes) {
		wantFile := v.Kind == profile.VolumeHostMount && v.File
		if err := ensureTarget(r, v.Path, wantFile); err != nil {
			return err
		}
	}
	return nil
}

// ensureTarget creates one volume path in the workspace as the right kind,
// refusing a symlink at any component rather than writing through it.
//
// What is already there wins over what the profile guessed: a bind mount fails
// when the target is a directory and the source a file, and the workspace is
// where that state actually lives. file: is consulted only for a path that
// does not exist yet, which is the one case nothing else can answer.
func ensureTarget(r *workspaceRoot, rel string, wantFile bool) error {
	parts := strings.Split(slashClean(rel), "/")
	for i := range parts {
		prefix := strings.Join(parts[:i+1], "/")
		present, err := r.exists("mount", prefix)
		if err != nil {
			return err
		}
		last := i == len(parts)-1
		if present {
			if !last {
				continue
			}
			// A leaf that is there decides its own kind, and a mismatch is
			// worth naming: it is the difference between the bind working and
			// the run failing with the kernel's own opaque EINVAL.
			info, err := r.lstat(prefix)
			if err != nil {
				return err
			}
			if info.IsDir() == wantFile {
				return fmt.Errorf("volume %s is a %s in the workspace but the profile "+
					"declares it as a %s; a bind mount onto the wrong kind of target fails",
					r.path(prefix), kindWord(!info.IsDir()), kindWord(wantFile))
			}
			return nil
		}
		if last && wantFile {
			// 0600 rather than the agent's own default: brig is creating a
			// file the agent has not written yet, and the narrower mode is
			// the one that cannot be a mistake.
			return r.writeFile(prefix, nil, 0o600)
		}
		if err := r.mkdirAll(prefix, 0o700); err != nil {
			return err
		}
	}
	return nil
}

func kindWord(file bool) string {
	if file {
		return "file"
	}
	return "directory"
}

// mountVolumes does the three phases, in the one order that works.
//
// Once tmpfs covers the directory the host copies underneath are unreachable,
// so brig pins every hostmount first -- binding it to a path outside the
// directory about to be covered -- and bound back in afterwards. Proven in a
// guest in this order; any other loses the state it was meant to keep.
//
// A tmpfs with at: covers nothing in the home, so it needs no pin: its
// hostmounts are bound straight from their path in the home share to the same
// relative path under at:.
func (c *Config) mountVolumes() error {
	mounted, err := c.guestMountpoints()
	if err != nil {
		return err
	}
	p := c.Profile

	// A tmpfs that is already there is either a re-delivery or a container
	// runtime that took it at create time. Either way the host copies below it
	// are already gone, so pinning is not something to retry -- it is
	// something that had to happen before this moment.
	//
	// The same holds for a relocated one, for a different reason: once it is
	// handed to the guest user, a bind under it would be root following
	// whatever the agent left at the target. So hostmounts are bound only
	// under a tmpfs this pass mounted, while root still owns it.
	var cover []profile.Volume
	for _, v := range p.Tmpfs() {
		if mounted[c.mountTarget(v.Path)] {
			continue
		}
		// A sandbox booted before the profile named at: still has the tmpfs
		// in the home, over the very paths the hostmounts would be bound
		// from. Binding from there would hand the agent memory it believes
		// persists, so the sandbox has to be made again.
		if v.At != "" && mounted[c.guestPath(v.Path)] {
			return fmt.Errorf("%s is mounted in the guest home by an older version of this "+
				"profile, which now mounts it at %s, and a running sandbox cannot move it. "+
				"Stop the sandbox and run again: brig rm %s", v.Path, v.At, c.VMName)
		}
		cover = append(cover, v)
	}
	// coveredBy is the tmpfs this pass mounts above a hostmount, if any.
	coveredBy := func(h profile.Volume) (profile.Volume, bool) {
		var found profile.Volume
		ok := false
		for _, t := range cover {
			if profile.Under(h.Path, t.Path) && (!ok || profile.Under(t.Path, found.Path)) {
				found, ok = t, true
			}
		}
		return found, ok
	}
	pinning := func(h profile.Volume) bool {
		t, ok := coveredBy(h)
		return ok && t.At == ""
	}
	relocating := func(h profile.Volume) bool {
		t, ok := coveredBy(h)
		return ok && t.At != ""
	}

	if len(cover) > 0 {
		// Phase 1: pin, before anything covers the directory.
		for _, h := range p.HostMounts() {
			if !pinning(h) || mounted[pinPath(h.Path)] {
				continue
			}
			if err := c.createGuestTarget(pinPath(h.Path), h.File); err != nil {
				return err
			}
			if err := c.guestRoot("mount", "--bind", c.guestPath(h.Path), pinPath(h.Path)); err != nil {
				return fmt.Errorf("could not pin %s before covering it: %w", h.Path, err)
			}
		}
		// Phase 2: cover. Left root-owned until releaseTmpfs, which says why.
		for _, t := range cover {
			// A relocated mount point is not in the home, so nothing has
			// made it yet on a runtime that did not create it at boot.
			if t.At != "" {
				if err := c.guestRoot("mkdir", "-p", t.At); err != nil {
					return fmt.Errorf("could not create %s for %s: %w", t.At, t.Path, err)
				}
			}
			if err := c.guestRoot("mount", "-t", "tmpfs", "-o", t.TmpfsOptions(),
				"tmpfs", c.mountTarget(t.Path)); err != nil {
				return fmt.Errorf("could not make %s ephemeral: %w", t.Path, err)
			}
		}
		// Phase 3: bind the pinned paths back in, and the hostmounts under a
		// relocated tmpfs in from the home share.
		for _, h := range p.HostMounts() {
			if relocating(h) {
				target := c.mountTarget(h.Path)
				if err := c.createGuestTarget(target, h.File); err != nil {
					return err
				}
				if err := c.guestRoot("mount", "--bind", c.guestPath(h.Path), target); err != nil {
					return fmt.Errorf("could not bind %s into %s: %w", h.Path, target, err)
				}
				continue
			}
			if !pinning(h) {
				continue
			}
			if err := c.createGuestTarget(c.guestPath(h.Path), h.File); err != nil {
				return err
			}
			if err := c.guestRoot("mount", "--bind", pinPath(h.Path), c.guestPath(h.Path)); err != nil {
				return fmt.Errorf("could not bind %s back in after covering it: %w", h.Path, err)
			}
		}
		if mounted, err = c.guestMountpoints(); err != nil {
			return err
		}
	}

	// Every hostmount must be a mountpoint by now, whoever made it. A
	// hostmount that is not one is a path the agent writes to believing it
	// persists, under a tmpfs that throws it away at shutdown -- silent, and
	// only noticed when someone goes looking for last week's sessions.
	for _, h := range p.HostMounts() {
		if !mounted[c.mountTarget(h.Path)] {
			return fmt.Errorf("%s is not mounted and the ephemeral directory above it "+
				"already is, so what the sandbox writes there would be lost at shutdown. "+
				"Stop the sandbox and run again: brig rm %s", h.Path, c.VMName)
		}
	}
	return nil
}

// verifyVolumes fails the run on anything that is not what it must be.
//
// Each check carries one guarantee: the covered directory really is tmpfs,
// each hostmount survived the cover (it reads as the host share, so "not
// tmpfs" is the assertion), and there is no swap for the tmpfs to be paged out
// to. Checked rather than assumed -- from the host, a mount that silently did
// not happen looks exactly like one that did.
func (c *Config) verifyVolumes() error {
	for _, v := range c.Profile.Tmpfs() {
		fstype, err := c.guestFstype(c.mountTarget(v.Path))
		if err != nil {
			return err
		}
		if fstype != "tmpfs" {
			return fmt.Errorf("%s should be ephemeral and reads as %s, so anything written "+
				"there reaches host disk; refusing to hand the sandbox a credential",
				v.Path, fstype)
		}
	}
	for _, v := range c.Profile.HostMounts() {
		fstype, err := c.guestFstype(c.mountTarget(v.Path))
		if err != nil {
			return err
		}
		if fstype == "tmpfs" {
			return fmt.Errorf("%s should be kept on the host and reads as tmpfs, so the "+
				"ephemeral mount covered it and the sandbox would lose that state at "+
				"shutdown", v.Path)
		}
	}
	// A tmpfs page that reached swap is a credential on a disk brig never
	// wrote to. There is no swap in the guest today, so this is not a
	// mitigation but a tripwire: if one ever appears, the run stops rather
	// than the guarantee quietly weakening.
	swaps, err := c.guestOutput("cat", "/proc/swaps")
	if err != nil {
		return fmt.Errorf("could not check the guest for swap: %w", err)
	}
	if lines := nonEmptyLines(swaps); len(lines) > 1 {
		return fmt.Errorf("the guest has swap enabled (%s), so an ephemeral mount can be "+
			"paged to disk; refusing to hand the sandbox a credential", lines[1])
	}
	return nil
}

// writeSecretFiles puts each resolved secret where its binding says.
//
// An ordinary file, owned by the guest user, with the binding's mode, and the
// value on stdin -- never in argv, because the guest agent logs every exec's
// argv, and on some backends that log is a host file that outlives the
// sandbox.
func (c *Config) writeSecretFiles() (err error) {
	var pending []profile.FileBinding
	for _, b := range c.Profile.Files {
		r, refErr := profile.ParseRef(b.Ref)
		if refErr != nil {
			return fmt.Errorf("file %s: %w", b.Path, refErr)
		}
		if _, ok := c.secrets.Values[r.Name]; !ok {
			// An unresolved binding leaves NOTHING behind: no file, and above
			// all no empty one. An empty file at a credential path is
			// indistinguishable from a real leak to whoever finds it, and it
			// is a login prompt the agent cannot explain.
			continue
		}
		pending = append(pending, b)
	}
	if len(pending) == 0 {
		return nil
	}

	// Hold the directories root-owned across the write: see releaseTmpfs.
	// Handed back even when a later one is refused, or the refusal would lock
	// an agent that is already running out of its own tmpfs.
	held, err := c.holdCredentialDirs(c.credentialDirs(pending))
	defer func() {
		if release := c.chownGuest(held, c.Profile.GuestUser()); err == nil {
			err = release
		}
	}()
	if err != nil {
		return err
	}

	for _, b := range pending {
		if err := c.writeSecretFile(b); err != nil {
			return err
		}
	}
	return nil
}

// secretFileScript creates the credential file $1, checks it and fills it from
// stdin. $2 is its owner, $3 its mode as chmod takes it, $4 the same mode as
// stat prints it, and $5 the size of the value.
//
// A root guest can replace the path at any moment, so every check after the
// create is of descriptor 3, and the value goes through it too. stat -f,
// stat -L, chown and chmod follow /proc/self/fd/3 to the open file.
//
//   - cd holds the parent directory, so a parent replaced later is not used.
//     The tmpfs check comes before rm and the create, which are relative to it.
//   - set -C creates with O_EXCL, which follows no link. It still opens an
//     existing file that is not a regular one, so the type is checked before
//     the owner, the mode or the value is written.
//   - The size is checked because a Feed can report success and deliver
//     nothing.
//
// A root guest that replaces stat, sh or /proc defeats the checks. It can also
// read the credential and copy it out.
const secretFileScript = `set -eu
umask 077
die() { echo "$*" >&2; exit 1; }
cd -P -- "${1%/*}"
fs=$(stat -f -c %T .)
[ "$fs" = tmpfs ] || die "its directory sits on $fs rather than an ephemeral mount, so writing a credential there would put it on host disk"
file="./${1##*/}"
rm -f -- "$file"
set -C
exec 3> "$file"
fd=/proc/self/fd/3
fs=$(stat -f -c %T "$fd")
[ "$fs" = tmpfs ] || die "it sits on $fs rather than an ephemeral mount, so writing a credential there would put it on host disk"
kind=$(stat -L -c %F "$fd")
case "$kind" in
regular*) ;;
*) die "it is a $kind and must be a regular file before a credential goes into it" ;;
esac
chown "$2" "$fd"
chmod "$3" "$fd"
got=$(stat -L -c '%U|%a' "$fd")
[ "$got" = "$2|$4" ] || die "it is $got and must be $2|$4 before a credential goes into it"
cat >&3
size=$(stat -L -c %s "$fd")
[ "$size" = "$5" ] || die "it holds $size bytes after delivery, not the $5 written, so the sandbox has no usable credential where it expects one"`

// writeSecretFile creates one file, checks it and fills it, in one exec: see
// secretFileScript.
//
// The answer is the exec's exit status. urunc's exec can drop the output of a
// command that exits at once, and an empty answer must not read as a check
// that passed.
func (c *Config) writeSecretFile(b profile.FileBinding) error {
	r, err := profile.ParseRef(b.Ref)
	if err != nil {
		return err
	}
	mode, err := b.FileMode()
	if err != nil {
		return fmt.Errorf("file %s: %w", b.Path, err)
	}
	value := c.secrets.Values[r.Name]
	// Refused before the file exists. An empty file at a credential path is
	// indistinguishable from a real leak to whoever finds it, and a login
	// prompt the agent cannot explain. The check used to come after the
	// write, by size, and leave the file behind.
	if len(value) == 0 {
		return fmt.Errorf("%s resolved to an empty value, so the sandbox would have an empty "+
			"credential where it expects one", b.Path)
	}
	// Also refused before the file exists. A second Feed is a second exec,
	// which would have to open the path again.
	if l, ok := c.Runtime.(runtime.FeedLimiter); ok && l.MaxFeed() > 0 && len(value) > l.MaxFeed() {
		return fmt.Errorf("%s is %d bytes and this version of %s takes at most %d in one exec, "+
			"so brig cannot write it through one open file; install a newer %s",
			b.Path, len(value), c.Runtime.Kind(), l.MaxFeed(), c.Runtime.Kind())
	}
	// The value goes in on stdin. Never argv: see runtime.Var.Secret for
	// why brig treats a stored credential in a log file as a different
	// severity of leak from an ambient one.
	if err := c.Runtime.Feed(runtime.ExecSpec{
		Name: c.VMName,
		User: guestRootUser,
		Cmd: []string{"sh", "-c", secretFileScript, "sh", c.mountTarget(b.Path), c.Profile.GuestUser(),
			fmt.Sprintf("%04o", mode.Perm()), fmt.Sprintf("%o", mode.Perm()), fmt.Sprint(len(value))},
		Stdin: strings.NewReader(value),
	}); err != nil {
		return fmt.Errorf("could not write %s in the sandbox: %w", b.Path, err)
	}
	return nil
}

// credentialDirs is every directory between a tmpfs root and a credential's
// own parent, deepest last.
//
// The whole chain rather than just the parent: locking .claude while
// .claude/x is the agent's to write leaves the same window one level down.
// Validation guarantees each of these is inside a tmpfs and outside any
// hostmount, so nothing here is a host path.
func (c *Config) credentialDirs(files []profile.FileBinding) []string {
	var out []string
	for _, t := range c.Profile.Tmpfs() {
		out = append(out, c.mountTarget(t.Path))
		for _, b := range files {
			if !profile.Under(b.Path, t.Path) {
				continue
			}
			for dir := slashDir(b.Path); profile.Under(dir, t.Path); dir = slashDir(dir) {
				if guest := c.mountTarget(dir); !slices.Contains(out, guest) {
					out = append(out, guest)
				}
			}
		}
	}
	return out
}

// credentialDirScript makes $1 a directory of root's, and refuses a $1 that is
// a link or anything but a directory.
//
// The tmpfs starts empty, so a directory between it and a credential is there
// only if something made it. On a sandbox that is up it can also be whatever
// the agent left. Root following a link there would change the owner of a
// directory brig did not make, and the credential would go into it, so a link
// is refused rather than repaired. mkdir has no -p: the parent is there, and
// a plain mkdir fails on a link that appeared since the check. The mode is the
// tmpfs's own.
//
// The chmod is what makes the chown hold: a directory the agent had opened to
// everyone stays open under a new owner, and the agent could still swap what is
// in it. It comes second, because the owner can set the mode back.
//
// The reason for a refusal is the exit status, since a command that fails
// hands back nothing it printed.
const credentialDirScript = `set -e
[ ! -L "$1" ] || exit 41
[ ! -e "$1" ] || [ -d "$1" ] || exit 42
[ -d "$1" ] || mkdir -m 0700 -- "$1"
chown -h root "$1"
chmod go-w -- "$1"`

// credentialDirRefusals is what each status of credentialDirScript means. Any
// other is a command in it that failed.
var credentialDirRefusals = map[int]string{41: "it is a link", 42: "it is not a directory"}

// holdCredentialDirs makes each of dirs a directory of root's, creating the
// ones that are missing, and returns those it took, also on an error.
//
// Shallowest first, so a directory is checked and made only once root has its
// parent, where a guest that is not root can no longer swap it.
func (c *Config) holdCredentialDirs(dirs []string) (held []string, err error) {
	for _, dir := range shallowestFirst(dirs) {
		if err := c.guestRoot("sh", "-c", credentialDirScript, "sh", dir); err != nil {
			var exit *exec.ExitError
			if errors.As(err, &exit) && credentialDirRefusals[exit.ExitCode()] != "" {
				// A stop, which empties the tmpfs. brig sh delivers too, so it
				// cannot be used to remove what is there.
				err = fmt.Errorf("%s. Stop the sandbox and run again: %s",
					credentialDirRefusals[exit.ExitCode()], c.stopCommand())
			}
			return held, fmt.Errorf("could not make %s a directory for a credential in the sandbox: %w", dir, err)
		}
		held = append(held, dir)
	}
	return held, nil
}

func shallowestFirst(dirs []string) []string {
	ordered := slices.Clone(dirs)
	slices.SortStableFunc(ordered, func(a, b string) int {
		return strings.Count(a, "/") - strings.Count(b, "/")
	})
	return ordered
}

// chownGuest hands a set of directories to the guest user, deepest first so a
// parent is never handed over while root still has a child below it. chown -h
// never follows a link, as in credentialDirScript.
func (c *Config) chownGuest(dirs []string, user string) error {
	ordered := shallowestFirst(dirs)
	slices.Reverse(ordered)
	for _, dir := range ordered {
		if err := c.guestRoot("chown", "-h", user, dir); err != nil {
			return fmt.Errorf("could not hand %s to %s in the sandbox: %w", dir, user, err)
		}
	}
	return nil
}

// createGuestTarget makes a mount target of the right kind under a directory
// root already owns -- /run/brig/persist, or a tmpfs brig has not handed over
// yet. Neither is writable by the agent, so no symlink can be waiting.
func (c *Config) createGuestTarget(target string, file bool) error {
	if file {
		return c.guestRoot("sh", "-c", `set -e; mkdir -p -- "$(dirname "$1")"; `+
			`[ -e "$1" ] || : > "$1"`, "sh", target)
	}
	return c.guestRoot("mkdir", "-p", target)
}

// guestMountpoints reads the guest's own mount table.
//
// /proc/self/mountinfo rather than `mountpoint -q`: a minimal image may not
// carry the binary, and a missing binary reads as "not mounted", which would
// stack a second mount on every run until the guest ran out. The kernel's own
// table cannot be absent.
func (c *Config) guestMountpoints() (map[string]bool, error) {
	out, err := c.guestOutput("cat", "/proc/self/mountinfo")
	if err != nil {
		return nil, fmt.Errorf("could not read the sandbox's mount table: %w", err)
	}
	points := map[string]bool{}
	for _, line := range nonEmptyLines(out) {
		fields := strings.Fields(line)
		if len(fields) > 4 {
			points[fields[4]] = true
		}
	}
	return points, nil
}

// guestFstype is `stat -f -c %T`: tmpfs for what brig mounted, fuseblk for the
// host share underneath it.
func (c *Config) guestFstype(target string) (string, error) {
	out, err := c.guestOutput("stat", "-f", "-c", "%T", target)
	if err != nil {
		return "", fmt.Errorf("could not check what %s sits on in the sandbox: %w", target, err)
	}
	return strings.TrimSpace(out), nil
}

// guestPath is one volume or file path as the guest sees it: guestHome plus
// the profile's relative path, always slash-separated.
func (c *Config) guestPath(rel string) string { return path(c.Profile.GuestHome, rel) }

// mountTarget is where the guest sees a volume or file path once the volumes
// are mounted: under a tmpfs's at: when one covers it, else guestPath.
//
// guestPath stays the answer for where the workspace copy is, which is what a
// hostmount under a relocated tmpfs is bound FROM. Everything that mounts,
// checks or writes the covered side goes through here, so a profile's
// relative paths mean the same thing wherever its tmpfs lives. The deepest
// relocated tmpfs wins, so a path is translated by the mount it really sits on.
func (c *Config) mountTarget(rel string) string {
	var best profile.Volume
	for _, t := range c.Profile.Tmpfs() {
		if t.At == "" || (rel != t.Path && !profile.Under(rel, t.Path)) {
			continue
		}
		if best.At == "" || profile.Under(t.Path, best.Path) {
			best = t
		}
	}
	if best.At == "" {
		return c.guestPath(rel)
	}
	if rel == best.Path {
		return best.At
	}
	return best.At + strings.TrimPrefix(slashClean(rel), slashClean(best.Path))
}

// slashClean and slashDir are the two path helpers this file needs, spelled
// out because the package already has its own `path` function and importing
// the standard one would shadow it.
func slashClean(p string) string { return filepath.ToSlash(filepath.Clean(p)) }

func slashDir(p string) string {
	i := strings.LastIndex(p, "/")
	if i < 0 {
		return "."
	}
	return p[:i]
}

// pinPath is where one hostmount waits out the cover. The path is escaped
// rather than flattened: two distinct volume paths must not collide on one pin
// and quietly swap each other's contents.
func pinPath(rel string) string {
	escaped := strings.ReplaceAll(rel, "%", "%25")
	return persistRoot + "/" + strings.ReplaceAll(escaped, "/", "%2F")
}

func (c *Config) guestRoot(argv ...string) error {
	_, err := c.guestOutput(argv...)
	return err
}

func (c *Config) guestOutput(argv ...string) (string, error) {
	return c.Runtime.Output(runtime.ExecSpec{Name: c.VMName, User: guestRootUser, Cmd: argv})
}

func nonEmptyLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) != "" {
			out = append(out, line)
		}
	}
	return out
}

// createTimeVolumes is what a runtime that cannot mount after boot needs at
// create time instead.
//
// hull execs into the guest as root, so brig mounts there in the order the
// design requires -- pin, cover, bind back -- and passing these to it would
// mount the same paths twice by two mechanisms. A container runtime has no
// privileged exec to mount with, so the tmpfs and the hostmounts have to be
// part of the create request; runc orders mounts by destination depth, which
// is the same rule MountOrder applies.
// home is the workspace path the boot just re-checked and holds a handle to,
// not c.Workspace read afresh: a hostmount source is built under it, so the path
// handed to the runtime is the one ensureVolumeTargets verified, the same way
// shares threads the checked home and project rather than re-reading the config.
// They are equal today, and passing the checked one keeps them equal if the held
// path ever stops being c.Workspace verbatim.
func (c *Config) createTimeVolumes(home string) (tmpfs []string, shares []runtime.Share) {
	if c.Runtime.Kind() == "hull" {
		return nil, nil
	}
	for _, v := range profile.MountOrder(c.Profile.Volumes) {
		switch v.Kind {
		case profile.VolumeTmpfs:
			tmpfs = append(tmpfs, c.mountTarget(v.Path)+":"+v.TmpfsOptions())
		case profile.VolumeHostMount:
			// The host side is a bare path, and nothing checks that it still
			// names the directory prepareVolumeTargets made. The workspace gets
			// that check from verifyStillOurs, and a hostmount gets none. On a
			// restart the guest is still running while brig prepares these
			// paths, so that is the window a swapped component has.
			//
			// The tmpfs cover is the only thing between the guest and that
			// gap. It hides the host directories under it from the guest's
			// view of its home, and every hostmount in a shipped profile sits
			// under the .claude cover. Nothing in this code adds a check of its
			// own, so a new profile's volumes: get read against this comment
			// before the profile ships.
			shares = append(shares, runtime.Share{
				Host:  filepath.Join(home, filepath.FromSlash(v.Path)),
				Guest: c.mountTarget(v.Path),
			})
		}
	}
	return tmpfs, shares
}
