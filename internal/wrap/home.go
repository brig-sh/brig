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

// Every sandbox has a persist directory brig creates for it, under the state
// directory and named after the sandbox. It belongs to the sandbox: `brig rm`
// deletes it with the sandbox, so the next run of the same command starts
// clean. See persist.go for what it holds.
//
// The functions here keep the word home in their names. They were written for
// the guest home an older release kept in the same way, and the host agent
// calls the exported ones.

// homesDirName is the directory under stateDir that holds the persist
// directories. Not "homes": that name holds the guest homes of older
// releases, which brig leaves alone. See oldHomesDirName.
const homesDirName = "persist"

// homesDir returns the absolute path of the directory brig creates persist
// directories in.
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
		return false, fmt.Errorf("%s is not under the persist "+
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
		return false, fmt.Errorf("could not delete %s: %w", filepath.Join(dir, name), err)
	}
	return true, nil
}

// persistDirOf returns the persist directory of vmName, and whether a session
// brig recorded owns it.
//
// A session owns it once the index records it as the session's directory. A
// session of a Brigfile target is also found through the project index, whose
// entry `brig ls` never prunes.
func persistDirOf(vmName string) (dir string, owned bool) {
	dir, err := defaultWorkspace(vmName)
	if err != nil {
		return "", false
	}
	for _, entry := range readSessionIndex() {
		if entry.Sandbox == vmName && filepath.Clean(entry.Home) == dir {
			return dir, true
		}
	}
	if IsProjectSandbox(vmName) {
		if _, ok := LookupProject(vmName); ok {
			return dir, true
		}
	}
	return dir, false
}

// EphemeralHomeOf returns the persist directory `brig rm` would delete with
// vmName, or "" when there is none on disk.
func EphemeralHomeOf(vmName string) string {
	dir, _ := persistDirOf(vmName)
	if dir == "" {
		return ""
	}
	if _, err := os.Lstat(dir); err != nil {
		return ""
	}
	return dir
}

// DropEphemeralHome deletes the persist directory of vmName, and returns the
// path it deleted, or "" when there was nothing to delete.
//
// Call it only after the runtime has removed the sandbox.
//
// The directory is found by the sandbox's name, not through the session
// index: it is brig's own, and an index entry an older release wrote names a
// guest home, which brig never deletes. See OldHomeOf.
//
// For a session of a Brigfile target it also drops the project entry, and
// does that first. A directory whose delete fails is then one no session
// owns, which the next run deletes. The other order could leave an entry
// naming a directory that is gone. An entry that cannot be dropped keeps its
// directory.
func DropEphemeralHome(vmName string) (string, error) {
	if IsProjectSandbox(vmName) {
		if _, ok := LookupProject(vmName); ok {
			if _, err := ForgetProject(vmName); err != nil {
				return "", err
			}
		}
	}
	dir, err := defaultWorkspace(vmName)
	if err != nil {
		return "", err
	}
	removed, err := removeHome(dir)
	if err != nil || !removed {
		return "", err
	}
	return dir, nil
}

// reapOrphanHome deletes a persist directory that no session owns before a
// run boots on it.
//
// Such a directory is left behind when its sandbox went away without
// `brig rm`, through the runtime's own CLI or a reinstall, and `brig ls`
// pruned the entry. Booting on it would hand a new sandbox the kept state of
// the old one. The runtime has to say the sandbox does not exist, stopped or
// running: a listing that leaves stopped sandboxes out makes `brig ls` prune
// the entry of a stopped one, and that sandbox still owns its directory. A
// runtime that cannot say deletes nothing. A directory the caller named is
// the caller's, and is never reaped.
func (c *Config) reapOrphanHome() {
	if _, owned := persistDirOf(c.VMName); owned || c.persistGiven {
		return
	}
	if _, err := os.Lstat(c.Workspace); err != nil {
		return
	}
	if exists, err := sandboxExists(c.Runtime, c.VMName); err != nil || exists {
		return
	}
	if removed, err := removeHome(c.Workspace); err != nil {
		c.warnf("%v", err)
	} else if removed {
		c.warnf("%s", notice.New("deleted "+c.Workspace+", the kept files of a sandbox that is gone").
			Note("its sandbox was removed outside brig, or an earlier run stopped before it booted"))
	}
}

// createsEphemeralHome returns whether this run is about to create a persist
// directory that no session owns. Call it before PrepareWorkspace.
func (c *Config) createsEphemeralHome() bool {
	if _, owned := persistDirOf(c.VMName); owned || c.persistGiven {
		return false
	}
	_, err := os.Lstat(c.Workspace)
	return errors.Is(err, os.ErrNotExist)
}

// dropUnbootedHome deletes the persist directory this run created, after a
// boot that failed.
//
// The session is recorded only once the runtime has booted the sandbox.
// Before that, `brig rm` finds nothing to remove, so no later command would
// delete the directory. It stays when the index records a session for it, and
// when the runtime holds a sandbox of this name or cannot say whether it
// does: that sandbox may have it mounted.
func (c *Config) dropUnbootedHome() {
	if _, owned := persistDirOf(c.VMName); owned {
		return
	}
	if exists, err := sandboxExists(c.Runtime, c.VMName); err != nil || exists {
		return
	}
	if removed, err := removeHome(c.Workspace); err != nil {
		c.warnf("%v", err)
	} else if removed {
		c.progressf("deleted %s, since no sandbox booted on it", c.Workspace)
	}
}

// ephemeralNotice tells the user that the guest home of this run is in the
// sandbox and goes when it stops. It prints only when brig is about to create
// the session's persist directory, so it shows once per session.
func (c *Config) ephemeralNotice() {
	// A caller that names the directory runs with nobody at a terminal, and
	// the advice below is a command line.
	if c.persistGiven {
		return
	}
	if _, err := os.Lstat(c.Workspace); err == nil {
		return
	}
	rows := notice.New("the guest home of " + c.subject() + " is in the sandbox, and goes when it stops")
	if kept := c.keptPaths(); len(kept) > 0 {
		rows.Note("kept across boots, until `%s`: %s", c.rmCommand(), strings.Join(kept, ", "))
	}
	switch {
	case c.ProjectOnGuest:
		rows.Note("%s is in the sandbox too", c.GuestProject)
	case c.Project != "":
		rows.Note("%s is shared with it, and stays on the host", c.Project)
	case c.target == nil:
		// A target's project is set by its Brigfile, so there is no line to
		// offer it.
		rows.Do("to keep your work, share a project", "brig run "+sessionKey(c.Profile.Name, c.Slug)+" <dir>")
	}
	c.warnf("%s", rows)
}

// keptPaths are the profile's hostmount paths, as the home names them.
func (c *Config) keptPaths() []string {
	var out []string
	for _, h := range c.Profile.HostMounts() {
		out = append(out, homeRel(h.Path))
	}
	return out
}

// rmCommand is the command that removes this run's sandbox. A target has no
// ref, and its profile's name is the repository's word: `brig rm <that name>`
// would remove your own session of that profile.
func (c *Config) rmCommand() string {
	if c.target != nil {
		return c.target.RmCommand
	}
	return "brig rm " + sessionKey(c.Profile.Name, c.Slug)
}
