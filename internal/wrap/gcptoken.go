package wrap

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	pathpkg "path"

	"github.com/brig-sh/brig/internal/injector"
)

// gcpTokenCreateScript creates the file $2 empty, 0600, in the directory $1,
// root's and 0755, as guestFileCreateScript does for a file anyone may read.
// It is owned by the account $3 when the guest has one of that name, and by
// root when it has not: $3 is the profile's guest user, which the guest home
// names, and a profile whose home is not an account's, such as ubuntu's
// /root/work, runs as root. Root's file is the owner's alone too, so a wrong
// guess fails closed: gcloud run by another account cannot read it.
//
// The token goes in after this, so the file is the owner's alone before it
// holds anything: umask 077 makes it so from the create on, and the stat
// checks it, since other users in the guest must not read the token. set -C
// creates it new, so nothing that reappeared after the rm is written through.
// The answer is the exit status, as for secretFileScript.
const gcpTokenCreateScript = `set -e; for d in "$(dirname "$1")" "$1"; do [ ! -L "$d" ] || { echo "$d is a link" >&2; exit 1; }; done; ` +
	`mkdir -p -m 0755 "$1"; chown root "$1"; chmod 0755 "$1"; rm -f -- "$2"; umask 077; set -C; : > "$2"; ` +
	`owner=root; if id -u "$3" >/dev/null 2>&1; then owner="$3"; fi; ` +
	`chown "$owner" "$2"; chmod 0600 "$2"; got=$(stat -c '%U|%a' "$2"); ` +
	`[ "$got" = "$owner|600" ] || { echo "$2 is $got and must be $owner|600 before the token goes into it" >&2; exit 1; }`

// deliverGCPToken writes the session token of the route gcloud uses to
// injector.GuestGCPTokenPath, the file GuestEnv points
// CLOUDSDK_AUTH_ACCESS_TOKEN_FILE at. gcloud reads its access token from a
// file and never from BRIG_GCP_TOKEN, so without it every agent and script
// had to write the file itself, and one written with the wrong mode could be
// read by every user in the guest.
//
// The file holds the token the guest already has in its environment. It
// works only through the broker, for this sandbox, and `brig stop` revokes
// it. It is outside the guest home, in a directory of root's, on the guest's
// own disk, and owned by the guest user with mode 0600, so gcloud run as that
// user reads it and no other user but root does. See gcpTokenCreateScript for
// a profile whose guest home names no account.
//
// Every exec mints a new token and writes it here. The tokens of earlier
// execs stay valid until the stop or their TTL, so an agent already running
// reads the newest one on its next gcloud call. Another exec may write at the
// same moment, so the file is written under a name of this exec's own and
// renamed into place, as deliverMCPConfig does: gcloud reads the old token or
// the new one whole, never a part.
//
// The token goes in on stdin, never in argv. It is cleared once written.
func (c *Config) deliverGCPToken() error {
	if c.gcpToken == "" {
		return nil
	}
	defer func() { c.gcpToken = "" }()
	owner := c.Profile.GuestUser()
	if owner == "" {
		owner = guestRootUser
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return err
	}
	tmp := injector.GuestGCPTokenPath + "." + hex.EncodeToString(suffix) + ".new"
	dir := pathpkg.Dir(injector.GuestGCPTokenPath)
	if err := c.guestRoot("sh", "-c", gcpTokenCreateScript, "sh", dir, tmp, owner); err != nil {
		_ = c.guestRoot("sh", "-c", guestFileDropScript, "sh", tmp)
		return fmt.Errorf("could not create %s in the sandbox: %w", injector.GuestGCPTokenPath, err)
	}
	if err := c.feedGuestFile(tmp, c.gcpToken); err != nil {
		_ = c.guestRoot("sh", "-c", guestFileDropScript, "sh", tmp)
		return err
	}
	if err := c.guestRoot("sh", "-c", guestFileReplaceScript, "sh", tmp, injector.GuestGCPTokenPath); err != nil {
		_ = c.guestRoot("sh", "-c", guestFileDropScript, "sh", tmp)
		return fmt.Errorf("could not write %s in the sandbox: %w", injector.GuestGCPTokenPath, err)
	}
	return nil
}
