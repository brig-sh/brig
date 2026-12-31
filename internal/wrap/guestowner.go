package wrap

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// guestRootOwner is root as chown takes it: the owner of a directory brig
// holds back from the agent while it writes a credential there. Numbers, as
// guestOwner's answer is, so the two compare.
const guestRootOwner = "0:0"

// guestOwnerScript prints the uid and the gid of the account $1, or of the user
// it runs as when there is no $1, as uid:gid. The two are assigned first
// because set -e does not see a command that fails inside the argument of
// another, and an image with no id must fail here rather than answer ":".
const guestOwnerScript = `set -e; u=$(id -u -- ${1:+"$1"}); g=$(id -g -- ${1:+"$1"}); echo "$u:$g"`

// guestOwnerAnswer is what guestOwnerScript prints. The newline is part of it:
// an answer cut short, such as 1000:10 of 1000:1000, is another group's number
// and not a malformed one.
var guestOwnerAnswer = regexp.MustCompile(`^([0-9]+):([0-9]+)\n$`)

// guestOwnerAttempts is how many times guestOwner asks before it gives up.
// guestOwnerBackoff times the attempt is the pause after an ask that got no
// answer. A var for tests.
const guestOwnerAttempts = 3

var guestOwnerBackoff = 500 * time.Millisecond

// guestOwner is the uid:gid the agent runs as, which is who brig hands /work,
// the tmpfs volumes, the credential files and the gcloud token file to.
//
// The guest is asked, because only the image knows. brig used to take the last
// element of the profile's guestHome. That names no account on a profile such
// as ubuntu, whose home is /root/work, so the run stopped at the chown. With
// an image whose USER is another account than the home suggests it names the
// wrong one, so the run went on and the agent could not write to its own
// project.
//
// A gui profile is the exception. brig starts no agent there: the image's own
// session does, and the one of claude-desktop starts as root and runs the app
// as claude. The image's user is then not the agent's, and the account the home
// belongs to is, so the guest is asked for that one.
//
// Numbers rather than names, so the image needs no /etc/passwd entry for the
// user it runs as.
//
// It is the image's user also for `brig sh --user`: that changes the user of
// one command, and what is handed over here is the agent's for as long as the
// sandbox is up.
//
// An answer that is not two numbers is never read as root. Root would be right
// for most images, and on the others it would bring back the run that exits 0
// with an agent that cannot write. The question changes nothing in the guest,
// so it is asked again when the exec failed or its output was lost, but not
// when the guest stopped answering: see guestMountsWorkspace.
//
// The answer is kept for the rest of one delivery. See deliverSecretFiles.
func (c *Config) guestOwner() (string, error) {
	if c.guestOwnerIDs != "" {
		return c.guestOwnerIDs, nil
	}
	for attempt := 1; ; attempt++ {
		owner, err := c.askGuestOwner()
		if err == nil {
			c.guestOwnerIDs = owner
			return owner, nil
		}
		if errors.Is(err, context.DeadlineExceeded) || attempt >= guestOwnerAttempts {
			return "", fmt.Errorf("could not read which user the agent runs as from `id` in the sandbox: %w", err)
		}
		time.Sleep(time.Duration(attempt) * guestOwnerBackoff)
	}
}

// askGuestOwner asks once. No User on the exec, which is what makes it the
// image's own, as the agent's exec is.
func (c *Config) askGuestOwner() (string, error) {
	cmd := []string{"sh", "-c", guestOwnerScript}
	if c.Profile.IsGUI() {
		account := c.Profile.GuestUser()
		if account == "" {
			// The script would answer for the image's user, and the login
			// would go to root with nothing said.
			return "", fmt.Errorf("the profile's guest home %q names no account", c.Profile.GuestHome)
		}
		cmd = append(cmd, "sh", account)
	}
	out, err := c.Runtime.Output(runtime.ExecSpec{Name: c.VMName, Cmd: cmd})
	if err != nil {
		return "", err
	}
	ids := guestOwnerAnswer.FindStringSubmatch(out)
	if ids == nil {
		// Quoted and cut: the guest wrote it, and it goes to a terminal.
		return "", fmt.Errorf("it answered %.40q, not a uid and a gid", out)
	}
	for _, id := range ids[1:] {
		if _, err := strconv.ParseUint(id, 10, 32); err != nil {
			return "", fmt.Errorf("it answered %.40q, not a uid and a gid", out)
		}
	}
	return strings.TrimSuffix(out, "\n"), nil
}
