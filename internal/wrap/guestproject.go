package wrap

import (
	"fmt"
	"strings"
)

// guestProjectLine is the PROJECT row of a projectDir: none run. It says the
// sandbox's root filesystem rather than its disk: on some runtimes that root
// is a virtio-fs share the runtime keeps, though no directory of the user's.
// And it says when the directory goes, because a stop deletes a clone the
// agent made there, and this row is the one line every run prints.
func guestProjectLine(guest string) string {
	return guest + " (in the sandbox's root filesystem, no host directory; deleted when the sandbox stops)"
}

// guestProjectScript makes $1 a directory owned by $2, a uid:gid, and refuses
// a $1 that is a link or anything but a directory.
//
// It runs as root on every command, the running path included. Under a root
// guest the agent can replace /work between two commands. Following a link
// would start the agent, and have the envelope name, a directory brig did
// not make, so a link is refused rather than repaired, and chown -h never
// follows one. The reason goes to stdout: hull hands back stdout alone.
const guestProjectScript = `set -e
if [ -L "$1" ] || { [ -e "$1" ] && [ ! -d "$1" ]; }; then
  echo "$1 is a link or not a directory"
  exit 1
fi
mkdir -p -- "$1"
chown -h -- "$2" "$1"`

// ensureGuestProject creates /work for a projectDir: none run and hands it to
// the guest user.
//
// brig creates it rather than relying on the runtime: runtimes differ on
// whether a missing working directory is made. It is a directory in the
// sandbox's root filesystem, not a share, so it goes when the sandbox goes.
func (c *Config) ensureGuestProject() error {
	if !c.ProjectOnGuest {
		return nil
	}
	owner, err := c.guestOwner()
	if err != nil {
		return err
	}
	out, err := c.guestOutput("sh", "-c", guestProjectScript, "sh", guestProjectRoot, owner)
	if err == nil {
		return nil
	}
	if why := strings.TrimSpace(out); why != "" {
		err = fmt.Errorf("%s", why)
	}
	return fmt.Errorf("cannot start in %s: %w. Run `brig run` with --recreate to start a new "+
		"sandbox, which deletes what %s holds", guestProjectRoot, err, guestProjectRoot)
}
