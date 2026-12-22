package runtime

import (
	"fmt"
	"path/filepath"
	"strconv"
	"strings"
)

// MinHullVersion is the oldest hull release this brig boots on, on macOS and
// on Linux.
//
// hull 0.3.0 is the first release that boots the bundle brig pins
// (bootAssetsVersion, in BootAssetsRepo). Its run starts the guest through
// /init, the one early init boot-assets 0.2.1 and later carry, where hull
// 0.2.0 starts it through /vz-init, which those bundles no longer have. And it
// trusts that repository's signature, where 0.2.0 trusts only
// ghcr.io/nofireai/hull-assets and refuses brig's reference as foreign.
// Nothing in a package ties the two: the brig cask depends on the hull cask
// with no version, so `brew upgrade --cask brig` left hull 0.2.0 behind, and
// the run failed at the bundle with exit 5 while doctor said ok (#791).
//
// Move it when brig starts to depend on something only a newer hull has: a
// flag or variable brig passes on every run, or a bundle whose init only a
// newer hull boots. A feature hull reports under capabilities in `version
// --json`, as run.hostname, is asked for and does not move it.
const MinHullVersion = "0.3.0"

// HullTooOldError is the refusal of a hull release older than MinHullVersion.
// It is ErrBadRuntime underneath, so a run and doctor exit 4: the runtime has
// to be fixed before anything can run, which is what 4 tells a script.
type HullTooOldError struct {
	Bin  string // the hull brig asked
	Have string // the version it reported
	// Cask is the Homebrew cask the hull came from, or "" when it did not.
	Cask string
}

func (e *HullTooOldError) Error() string {
	r := e.Remedy()
	return fmt.Sprintf("hull at %s is %s, and this brig needs hull %s or later. %s, then run brig again",
		e.Bin, e.Have, MinHullVersion, strings.ToUpper(r[:1])+r[1:])
}

func (e *HullTooOldError) Unwrap() error { return ErrBadRuntime }

// Remedy is what to do, as doctor's fix line words it. A hull from Homebrew
// is upgraded by its own cask: upgrading the brig cask is what left it
// behind.
func (e *HullTooOldError) Remedy() string {
	if e.Cask != "" {
		return "run `brew upgrade --cask " + e.Cask + "`"
	}
	return "install hull " + MinHullVersion + " or later"
}

// HullVersion returns what the hull rt drives printed for --version, trimmed,
// and the error asking it gave. ok is false when rt is not a hull.
//
// It is the answer PinsDigest and the telemetry gate read, asked once per
// process, so a caller adds no process to the run by asking it first.
func HullVersion(rt Runtime) (out string, ok bool, err error) {
	h, ok := rt.(*hull)
	if !ok {
		return "", false, nil
	}
	out = strings.TrimSpace(h.version())
	return out, true, h.versionErr
}

// CheckHull refuses rt with a *HullTooOldError when it is a hull release older
// than MinHullVersion. Everything else is nil: a runtime that is not hull, the
// minimum or later, a development build, and a hull whose version brig could
// not read.
//
// A version that cannot be read does not refuse a run. The first run of a
// newly installed hull can wait on the macOS security scan past the version
// question's deadline, and that is the first run after an upgrade, so a
// refusal there would stop the very hull that fixes this. hull's own failure,
// if it has one, is still said by hull. doctor reports such a hull, through
// HullVersion.
func CheckHull(rt Runtime) error {
	out, ok, err := HullVersion(rt)
	if !ok || err != nil {
		return nil
	}
	have, below := hullBelowMinimum(out)
	if !below {
		return nil
	}
	return &HullTooOldError{Bin: rt.Bin(), Have: have, Cask: caskOf(rt.Bin())}
}

// hullBelowMinimum reads a `hull --version` line and reports whether it names
// a hull release older than MinHullVersion, and which version it named.
//
// A development build is never below it: one that prints no version, as
// `hull dev (...)`, and one whose version is 0.0.0, which is the version of a
// tree with no release tag behind it, Go's untagged pseudo-version
// 0.0.0-<date>-<commit> and hull's channel build of an untagged tree among
// them. brig treats its own builds the same way: a build from source says
// nothing about which release it follows, so it is not held to one.
//
// A build after a release counts as that release. A main-channel build,
// <release>-main.<date>.<commit>, has that release's code and what main had
// on the date, so it compares as the release, as hullVersionAtLeast compares
// one. Go's pseudo-version after a tag, 0.3.1-0.<date>-<commit>, compares by
// semver precedence, which puts it after 0.3.0 and before 0.3.1. Build
// metadata, as +dirty, is not part of the version.
//
// The cost of counting a build as the release before it: a channel build or a
// build from source cut between 0.2.0 and 0.3.0, after hull moved to
// brig-sh/boot-assets, is refused although it boots. The fix is the newer
// build the refusal names. Counting it as newer would let a build from before
// the move through to the failure at the bundle that #791 is about.
func hullBelowMinimum(out string) (have string, below bool) {
	return hullBelow(out, MinHullVersion)
}

// hullBelow is hullBelowMinimum for any release, on the same terms.
func hullBelow(out, release string) (have string, below bool) {
	word := VersionToken(out)
	if word == "" {
		return "", false
	}
	v, ok := parseHullVersion(word)
	if !ok || v.core == [3]int{} {
		return word, false
	}
	want, _ := parseHullVersion(release)
	return word, v.less(want)
}

// hullChannels are the channels hull publishes builds on, as its
// .github/workflows/channel.yml names them. A build of one carries
// <release>-<channel>.<date>.<commit>.
var hullChannels = []string{"main", "experimental"}

// hullRelease is a version as precedence needs it: the three numbers, and
// whether a prerelease puts it before the release those numbers name.
type hullRelease struct {
	core [3]int
	pre  bool
}

// parseHullVersion reads a version word without its leading v, and reports
// false for one whose numbers do not read.
func parseHullVersion(word string) (hullRelease, bool) {
	word, _, _ = strings.Cut(word, "+")
	base, pre, _ := strings.Cut(word, "-")
	parts := strings.Split(base, ".")
	if len(parts) != 3 {
		return hullRelease{}, false
	}
	var v hullRelease
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return hullRelease{}, false
		}
		v.core[i] = n
	}
	first, _, _ := strings.Cut(pre, ".")
	v.pre = pre != ""
	for _, ch := range hullChannels {
		if first == ch {
			v.pre = false
		}
	}
	return v, true
}

func (v hullRelease) less(w hullRelease) bool {
	for i := range v.core {
		if v.core[i] != w.core[i] {
			return v.core[i] < w.core[i]
		}
	}
	return v.pre && !w.pre
}

// caskOf names the Homebrew cask that installed bin, or "" when none did.
// Homebrew links a cask's binary to the copy it keeps under
// <prefix>/Caskroom/<cask>/<version>/, so the link's target names the cask,
// whichever prefix Homebrew lives under and whether the cask is hull or a
// channel's, hull@main.
func caskOf(bin string) string {
	real, err := filepath.EvalSymlinks(bin)
	if err != nil {
		return ""
	}
	parts := strings.Split(filepath.ToSlash(real), "/")
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] == "Caskroom" && parts[i+1] != "" {
			return parts[i+1]
		}
	}
	return ""
}
