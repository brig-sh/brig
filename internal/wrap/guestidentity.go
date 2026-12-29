package wrap

import (
	"fmt"
	"slices"
	"strings"
)

// The cloud identity checks of the guest home.
//
// A run with a route that vends AWS keys, or with a gcp route, names the
// identity its guest runs as. An AWS SDK reads ~/.aws before the route, and
// gcloud and the Google client libraries read ~/.config/gcloud, so an identity
// in either place is one the run did not name.
//
// The home is the image's own directory, new at every boot, so there are
// two ways one gets there before the agent runs:
//
//   - The profile puts it there: a volume, a files: binding, the onboarding
//     file, a host config seed, or a HOME that moves the home. Each is refused
//     from the profile alone, before anything boots. See awsHomeRefusal,
//     gcpHomeRefusal and gcpShadowRefusal.
//   - The image ships it. That is checked here, in the guest, once it is up.
//
// When the home was a host directory there was a third way, a file already in
// that directory, and brig read the directory before the boot. No host
// directory is the home now, and the profile checks above refuse every
// volume that would bind a kept path over ~/.aws or ~/.config/gcloud, so
// nothing on the host can reach either place.
//
// An identity that appears after the boot is one the guest wrote itself, with
// `aws configure` or `gcloud auth login`. It is the guest's own doing, not
// something the host handed it, and it goes with the home when the sandbox
// stops.

// guestIdentityScript looks under the home $1 for each of the paths that
// follow, and prints identityChecked and then the ones that are there.
//
// The answer is on stdout, and the first line says the look was made. hull
// hands back nothing but stdout and no output at all for a command that
// failed, and an exec can report nothing for a command that exits at once. An
// empty answer must not read as a home that holds no identity, so only an
// answer that begins with the line counts. A link counts as the file: the
// check does not follow it to see where it leads.
const guestIdentityScript = `home=$1
shift
echo ` + identityChecked + `
for rel in "$@"; do
  if [ -e "$home/$rel" ] || [ -L "$home/$rel" ]; then
    echo "$rel"
  fi
done
:`

// identityChecked is the first line of guestIdentityScript's answer.
const identityChecked = "brig-identity-checked"

// identityPaths are the paths under the guest home that hold the identity a
// check is about.
//
// For gcloud it is existence that is refused, and not a login read out of the
// file. gcloud creates its stores empty when it first runs, so an image whose
// build ran gcloud once is refused with no login in it. Telling the two apart
// means reading SQLite pages out of the guest, and an image has no need to
// ship the directory.
func identityPaths(check string) []string {
	switch check {
	case "aws":
		return awsIdentityFiles
	case "gcp":
		return append(slices.Clone(gcloudIdentityFiles), gcloudConfigDir, gcloudLegacyProperties)
	}
	return nil
}

// uncheckedAtBoot are the checks this run makes that the boot of the running
// sandbox did not: its boot record names the ones it passed. A sandbox an
// older release booted has no record of any, so every check of this run is
// returned for it.
func (c *Config) uncheckedAtBoot() []string {
	booted := BootRecords()[c.VMName].HomeChecks
	var out []string
	for _, check := range c.homeChecks() {
		if !slices.Contains(booted, check) {
			out = append(out, check)
		}
	}
	return out
}

// guestIdentityRefusal refuses a run whose guest home holds an identity file
// of one of checks. It asks the guest, as root so that no mode hides a file.
//
// A guest that does not answer, or whose answer is not the script's, is
// refused too: the check fails closed.
func (c *Config) guestIdentityRefusal(checks []string) error {
	home := c.Profile.GuestHome
	if len(checks) == 0 || home == "" {
		return nil
	}
	for _, check := range checks {
		out, err := c.guestOutput(append([]string{"sh", "-c", guestIdentityScript, "sh", home},
			identityPaths(check)...)...)
		lines := nonEmptyLines(out)
		if err != nil || len(lines) == 0 || strings.TrimSpace(lines[0]) != identityChecked {
			why := "the guest gave no answer"
			if err != nil {
				why = err.Error()
			}
			return fmt.Errorf("%s: could not check the guest home %s for an identity of its "+
				"own (%s), so brig does not run in it", c.identityCheckSubject(check), home, why)
		}
		found := lines[1:]
		if len(found) == 0 {
			continue
		}
		for i := range found {
			found[i] = path(home, strings.TrimSpace(found[i]))
		}
		return fmt.Errorf("%s, and the guest home holds %s, which %s; use an image without it, "+
			"or detach the policy", c.identityCheckSubject(check), strings.Join(found, " and "),
			identityReader(check))
	}
	return nil
}

// identityCheckSubject names the routes a check is for.
func (c *Config) identityCheckSubject(check string) string {
	if check == "aws" {
		return "policy " + c.vendList() + " declares a route that vends AWS keys"
	}
	return "gcp route " + c.gcpList()
}

// identityReader says who reads the identity a check found.
func identityReader(check string) string {
	if check == "aws" {
		return "the AWS SDKs read before the route"
	}
	return "gives gcloud a Google identity other than the route's"
}
