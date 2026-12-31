package wrap

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/profile"
)

// The guest home is not a host directory. HOME is the profile's guestHome on
// the sandbox's own writable disk, and it goes with the instance: brig makes
// the instance again at every boot, so a file in the home does not outlive
// `brig stop`.
//
// What outlives a boot is what the profile names with a hostmount volume, and
// nothing else. Those paths live in the sandbox's persist directory on the
// host, <state>/persist/<sandbox>, at the same relative path they have in the
// home. The directory is shared into the guest at persistGuest, outside the
// home, and each path is bound from there onto its place under the tmpfs that
// covers it. See mountVolumes.
//
// A profile with no hostmount gets no share of it: the directory then holds
// only brig's marker, and the project is the one host directory the guest can
// write.

// persistGuest is where the persist directory is mounted in the guest.
//
// Outside every guestHome, and outside the trees a tmpfs at: may name, so a
// profile's own mounts cannot cover it. profile.PersistGuest is the same path,
// which validation refuses as an at:.
const persistGuest = profile.PersistGuest

// oldHomesDirName is the directory under stateDir where releases before this
// one created the default guest home of a sandbox. Nothing mounts those homes
// now, and brig never deletes one.
const oldHomesDirName = "homes"

// sharesPersist reports whether this run shares the persist directory into
// the guest: only when the profile keeps something in it.
func (c *Config) sharesPersist() bool {
	return len(c.Profile.HostMounts()) > 0
}

// persisted reports whether rel, a path under the guest home, is one the
// profile keeps across boots: a hostmount or a path below one.
//
// It decides how brig writes a file of its own there. A persisted path is on
// the host, so brig writes it in the persist directory through the root. Any
// other path exists only in the guest, and brig writes it with an exec.
func (c *Config) persisted(rel string) bool {
	rel = slashClean(rel)
	for _, h := range c.Profile.HostMounts() {
		if p := slashClean(h.Path); rel == p || profile.Under(rel, p) {
			return true
		}
	}
	return false
}

// persistSource is where the guest sees the persisted path rel before it is
// bound into place: under the share of the persist directory.
func persistSource(rel string) string { return path(persistGuest, rel) }

// homeRemoved is the refusal of a run that names a host directory for the
// guest home, with --home or BRIG_WORKSPACE.
func homeRemoved(spelling string) error {
	return fmt.Errorf("%s has been removed: brig no longer shares a host directory as the "+
		"guest home. The home is in the sandbox and lasts until it stops. To keep work, "+
		"name a project (brig run <ref> <dir>), which is shared at /work/<name>; a profile "+
		"keeps the paths its volumes: name as kind: hostmount. See docs/migration.md", spelling)
}

// OldHomeOf returns the guest home an older release kept on the host for the
// sandbox vmName, or "" when there is none on disk.
//
// It is the home the session index still records, in an entry one of those
// releases wrote, and otherwise the default home of those releases,
// <state>/homes/<sandbox>. brig mounts neither and deletes neither: the files
// in it are the user's, written through a sandbox, and only they know whether
// any of it is worth keeping.
func OldHomeOf(vmName string) string {
	persist, err := defaultWorkspace(vmName)
	if err != nil {
		return ""
	}
	var candidates []string
	for _, entry := range readSessionIndex() {
		if entry.Sandbox == vmName && !entry.Persist && entry.Home != "" && filepath.Clean(entry.Home) != persist {
			candidates = append(candidates, entry.Home)
		}
	}
	if state, err := stateDir(); err == nil {
		if abs, err := filepath.Abs(filepath.Join(state, oldHomesDirName, vmName)); err == nil {
			candidates = append(candidates, abs)
		}
	}
	for _, dir := range candidates {
		if fi, err := os.Lstat(dir); err == nil && fi.IsDir() {
			return dir
		}
	}
	return ""
}

// oldHomeNotice says, on the first run of a session an older release started,
// that its guest home is no longer mounted and where it is.
//
// Only before the persist directory exists, so it prints once per session.
// Without it the session would start on an image's empty home with no word
// about the files of the old one.
func (c *Config) oldHomeNotice() {
	if _, err := os.Lstat(c.Workspace); err == nil {
		return
	}
	old := OldHomeOf(c.VMName)
	if old == "" {
		return
	}
	c.warnf("%s", notice.New("brig no longer mounts a host directory as the guest home").
		Note("the home of %s is now in the sandbox, and lasts until it stops", c.subject()).
		Note("the home an older release kept for it stays on the host: %s", old).
		Note("brig does not read it or delete it; see docs/migration.md for what to copy out of it"))
}
