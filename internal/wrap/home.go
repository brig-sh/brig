package wrap

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/runtime"
)

// A run that names no workspace gets a guest home brig creates for it, under
// the state directory and named after the sandbox. That home belongs to the
// sandbox: `brig rm` deletes it with the sandbox, so the next run of the same
// command starts clean. A home named with --home or BRIG_WORKSPACE outside
// that directory is the user's, and brig never deletes it.
//
// Which of the two a session has is recorded in the session index. An entry
// without the flag keeps its home, and that includes every session started by
// a release that put homes in ~/brig.

// homesDirName is the directory under stateDir that holds ephemeral homes.
const homesDirName = "homes"

// homesDir returns the absolute path of the directory brig creates ephemeral
// guest homes in.
func homesDir() (string, error) {
	dir, err := stateDir()
	if err != nil {
		return "", err
	}
	return filepath.Abs(filepath.Join(dir, homesDirName))
}

// homeName returns the homes directory and the name of home inside it, or
// false when home is not a direct child of it.
func homeName(home string) (dir, name string, ok bool) {
	dir, err := homesDir()
	if err != nil {
		return "", "", false
	}
	rel, err := filepath.Rel(dir, home)
	if err != nil || rel == "." || rel == ".." ||
		strings.ContainsRune(rel, filepath.Separator) {
		return "", "", false
	}
	return dir, rel, true
}

// sandboxExists returns whether the runtime holds a sandbox named vmName,
// running or stopped. It is an error when the runtime cannot say, which
// includes a nil runtime and one that does not implement runtime.Exister.
func sandboxExists(rt runtime.Runtime, vmName string) (bool, error) {
	ex, ok := rt.(runtime.Exister)
	if !ok {
		return false, errors.New("the runtime cannot say whether a stopped sandbox exists")
	}
	return ex.Exists(vmName)
}

// removeHome deletes an ephemeral guest home. It returns false when there was
// nothing to delete.
//
// The home has to be a direct child of homesDir, and it is deleted through an
// os.Root opened there. A symlink the guest left in the home is removed, never
// followed. Directories are made writable first: a guest leaves read-only
// trees behind (a Go module cache, for instance), and RemoveAll cannot unlink
// the entries of a directory it may not write.
func removeHome(home string) (bool, error) {
	dir, name, ok := homeName(home)
	if !ok {
		return false, fmt.Errorf("the guest home %s is not under the homes "+
			"directory, so brig left it in place", home)
	}
	return RemoveHomeIn(dir, name)
}

// RemoveHomeIn deletes the guest home name, a direct child of dir, as
// removeHome does. It is for the host agent, which keeps the homes of the
// sandboxes it creates in a directory of its own.
func RemoveHomeIn(dir, name string) (bool, error) {
	root, err := os.OpenRoot(dir)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer func() { _ = root.Close() }()
	if _, err := root.Lstat(name); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	// WalkDir hands a directory to the callback before it reads it, so each
	// directory is writable and readable by the time its entries are listed.
	// A symlink is not a directory entry, so it is never chmod-ed or walked.
	_ = fs.WalkDir(root.FS(), name, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
			_ = root.Chmod(p, 0o700)
		}
		return nil
	})
	if err := root.RemoveAll(name); err != nil {
		return false, fmt.Errorf("could not delete the guest home %s: %w", filepath.Join(dir, name), err)
	}
	return true, nil
}

// ephemeralEntry returns the index entry of the session carrying vmName when
// its home is one brig created, and false otherwise.
//
// A session of a Brigfile target is also found through the project index,
// whose entry `brig ls` never prunes: its home is always one brig created.
// Only a project sandbox is looked up there, so a profile's sandbox reads
// sessions.json alone, as it always has.
func ephemeralEntry(vmName string) (sessionEntry, bool) {
	for _, entry := range readSessionIndex() {
		if entry.Sandbox == vmName && entry.Ephemeral {
			return entry, true
		}
	}
	if IsProjectSandbox(vmName) {
		if ps, ok := LookupProject(vmName); ok {
			return sessionEntry{Home: ps.Home, Sandbox: vmName, Ephemeral: true}, true
		}
	}
	return sessionEntry{}, false
}

// EphemeralHomeOf returns the guest home `brig rm` would delete with vmName,
// or "" when it would keep it or there is none on disk.
func EphemeralHomeOf(vmName string) string {
	entry, ok := ephemeralEntry(vmName)
	if !ok {
		return ""
	}
	if _, err := os.Lstat(entry.Home); err != nil {
		return ""
	}
	return entry.Home
}

// DropEphemeralHome deletes the guest home of vmName when brig created it, and
// returns the path it deleted, or "" when there was nothing to delete.
//
// Call it only after the runtime has removed the sandbox, and before
// ForgetSandbox drops the record it reads.
//
// For a session of a Brigfile target it also drops the project entry, and
// does that first. A home whose delete fails is then a home no session owns,
// which the next run deletes. The other order could leave an entry naming a
// home that is gone. An entry that cannot be dropped keeps its home.
func DropEphemeralHome(vmName string) (string, error) {
	if IsProjectSandbox(vmName) {
		if ps, ok := LookupProject(vmName); ok {
			if _, err := ForgetProject(vmName); err != nil {
				return "", err
			}
			if removed, err := removeHome(ps.Home); err != nil || !removed {
				return "", err
			}
			return ps.Home, nil
		}
	}
	entry, ok := ephemeralEntry(vmName)
	if !ok {
		return "", nil
	}
	removed, err := removeHome(entry.Home)
	if err != nil || !removed {
		return "", err
	}
	return entry.Home, nil
}

// reapOrphanHome deletes an ephemeral home that no session owns before a run
// boots on it.
//
// Such a home is left behind when its sandbox went away without `brig rm`,
// through the runtime's own CLI or a reinstall, and `brig ls` pruned the
// entry. Booting on it would hand a new sandbox the old guest state. The
// runtime has to say the sandbox does not exist, stopped or running: a
// listing that leaves stopped sandboxes out makes `brig ls` prune the entry
// of a stopped one, and that sandbox still owns its home. A runtime that
// cannot say deletes nothing. A home the run named is never reaped, even
// inside the homes directory.
func (c *Config) reapOrphanHome() {
	if !c.EphemeralHome || c.homeRemembered || c.homeGiven {
		return
	}
	// A session of a Brigfile target owns its home while the project index
	// has its entry. hull says "instance not found" for a sandbox whose
	// metadata it cannot read, and a recreate removes the sandbox on purpose
	// and keeps the home for the next boot.
	if IsProjectSandbox(c.VMName) {
		if _, owned := LookupProject(c.VMName); owned {
			return
		}
	}
	if _, err := os.Lstat(c.Workspace); err != nil {
		return
	}
	// A run that waited for another looked for its session before that one
	// recorded it. See sandboxlock.go.
	if _, owned := ephemeralEntry(c.VMName); owned {
		return
	}
	if exists, err := sandboxExists(c.Runtime, c.VMName); err != nil || exists {
		return
	}
	if removed, err := removeHome(c.Workspace); err != nil {
		c.warnf("%v", err)
	} else if removed {
		c.warnf("%s", notice.New("deleted the guest home "+c.Workspace+", which no sandbox owned").
			Note("its sandbox was removed outside brig, or an earlier run stopped before it booted"))
	}
}

// mayDeleteHome returns whether this run may delete the guest home, as one no
// sandbox owned or after a boot that failed. It is false for a home that is on
// record or that the run named. See reapOrphanHome and dropUnbootedHome.
func (c *Config) mayDeleteHome() bool {
	if !c.EphemeralHome || c.homeRemembered || c.homeGiven {
		return false
	}
	if _, owned := LookupProject(c.VMName); owned && IsProjectSandbox(c.VMName) {
		return c.createsEphemeralHome()
	}
	return true
}

// createsEphemeralHome returns whether this run is about to create an
// ephemeral home that no session owns. Call it before PrepareWorkspace.
func (c *Config) createsEphemeralHome() bool {
	if !c.EphemeralHome || c.homeRemembered || c.homeGiven {
		return false
	}
	_, err := os.Lstat(c.Workspace)
	return errors.Is(err, os.ErrNotExist)
}

// dropUnbootedHome deletes the ephemeral home this run created, after a boot
// that failed.
//
// The session is recorded only once the runtime has booted the sandbox.
// Before that, `brig rm` finds nothing to remove, so no later command would
// delete the home. It stays when the index records a session for it, and when
// the runtime holds a sandbox of this name or cannot say whether it does: that
// sandbox may have the home mounted.
func (c *Config) dropUnbootedHome() {
	if _, owned := ephemeralEntry(c.VMName); owned {
		return
	}
	if exists, err := sandboxExists(c.Runtime, c.VMName); err != nil || exists {
		return
	}
	if removed, err := removeHome(c.Workspace); err != nil {
		c.warnf("%v", err)
	} else if removed {
		c.progressf("deleted the guest home %s, since no sandbox booted on it",
			c.Workspace)
	}
}

// ephemeralNotice tells the user that this run's guest home goes with the
// sandbox. It prints only when brig is about to create that home, so it
// shows once per session.
func (c *Config) ephemeralNotice() {
	if !c.EphemeralHome {
		return
	}
	if _, err := os.Lstat(c.Workspace); err == nil {
		return
	}
	// A target has no ref, and its profile's name is the repository's word:
	// `brig rm <that name>` would remove your own session of that profile.
	// Its project is set by its Brigfile, or is /work for projectDir: none,
	// and its home is always brig's own, so there is no other way
	// to keep work to offer.
	if c.target != nil {
		rows := notice.New("the guest home of "+c.subject()+" is temporary").
			Note("`%s` deletes it and every file in it", c.target.RmCommand)
		if c.ProjectOnGuest {
			rows.Note("%s is in the sandbox and goes when the sandbox stops", c.GuestProject)
		} else {
			rows.Note("only %s is shared with it", c.Project)
		}
		c.warnf("%s", rows)
		return
	}
	ref := sessionKey(c.Profile.Name, c.Slug)
	rows := notice.New("the guest home of "+ref+" is temporary").
		Note("`brig rm %s` deletes it and every file in it", ref)
	switch {
	case c.Project != "":
		// The project is on the host and outlives the sandbox. What goes is
		// everything the agent kept outside it.
		rows.Note("only %s is shared with it", c.Project).
			Do("to keep the guest home", "brig run "+ref+" "+c.Project+" --home <dir>")
	default:
		rows.Do("to keep your work, share a project", "brig run "+ref+" <dir>").
			Do("to keep the guest home", "brig run "+ref+" --home <dir>")
	}
	c.warnf("%s", rows)
	if c.legacyHome != "" {
		// --home takes the base, and a named session appends its slug to it.
		c.warnf("%s", notice.New("the default guest home moved").
			Note("the old one is %s", c.legacyHome).
			Do("to keep using it", "brig run "+ref+" --home "+legacyDefaultWorkspace(c.Profile, "")))
	}
}
