package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// backend is one place docs/policies.md says a policy is enforced. The cases
// and the verdict rules are the same on each: hull's gateway enforces the
// policy on hvi on macOS and on Linux alike. What differs is what boots, and
// so how a record names it.
type backend struct {
	// runtime is the binary brig drives there, when neither -runtime nor
	// BRIG_RUNTIME_BIN names one.
	runtime string
	// hypervisor goes into the profile and into BRIG_HYPERVISOR. It is empty
	// on Linux, where urunc picks the monitor and brig ignores both.
	hypervisor string
	// brigRuntime is the BRIG_RUNTIME brig runs with, over the shell's, or ""
	// to keep the shell's. An older runtime bundle's brig-env.sh exports
	// BRIG_RUNTIME=nerdctl, which brig refuses, so a backend that names hull
	// runs under a shell that sourced one.
	brigRuntime string
}

var backends = map[string]backend{
	"hvi": {runtime: "hull", hypervisor: "hvi"},
	// hull on Linux boots its guest through urunc, which picks the monitor,
	// so the profile names none. The gateway that enforces a policy is hull's
	// own, as on hvi.
	"hull-linux": {runtime: "hull", brigRuntime: "hull"},
}

// backendNames lists the backends this runner boots, for a refusal to name.
func backendNames() string {
	var names []string
	for name := range backends {
		names = append(names, name)
	}
	slices.Sort(names)
	if len(names) < 2 {
		return strings.Join(names, "")
	}
	return strings.Join(names[:len(names)-1], ", ") + " and " + names[len(names)-1]
}

// stackRow is one line of the record's table about what booted, beside the
// runtime and brig rows every backend has.
type stackRow struct{ name, value string }

// pins reads the Linux runtime bundle's pins.env through `brig-ctl version`,
// which prints it. The bundle is what install.sh installs and pins on Linux,
// so its version is what a record there is filed under, the way hull's is on
// macOS. A hull the bundle did not install has none, and the error says so.
func (s *suite) pins(ctx context.Context, env []string) (map[string]string, error) {
	cctx, cancel := context.WithTimeout(ctx, rmTimeout)
	defer cancel()
	out, stderr, code, err := s.exec(cctx, env, s.brigCtl, "version")
	if err != nil || code != 0 {
		return nil, fmt.Errorf("%s version: %s", s.brigCtl, failure(stderr, code, err))
	}
	pins := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		pins[k] = strings.Trim(v, `"`)
	}
	if pins["BUNDLE_VERSION"] == "" {
		return nil, fmt.Errorf("%s version names no BUNDLE_VERSION", s.brigCtl)
	}
	return pins, nil
}

// rootlessMismatch says why pins cannot tell which build of the bundle this
// is, or "" when they can. The record's name carries the variant, and only
// ROOTLESS=true gave it one: a missing key, or any other value, filed the run
// under the plain bundle's name. Both pins the bundle writes are true or
// false, so anything else is a pins.env this runner does not know how to read.
func (s *suite) rootlessMismatch(pins map[string]string) string {
	switch pins["ROOTLESS"] {
	case "true", "false":
	default:
		return fmt.Sprintf("the bundle %s names pins ROOTLESS=%q, neither true nor false, so which bundle it is cannot be told", s.brigCtl, pins["ROOTLESS"])
	}
	return ""
}

// hullCommitRE is the commit `hull --version` names first in its
// parentheses, as in "hull v0.1.1-0.20261116192905-4bf76a6335d5 (4bf76a6,
// 2026-11-16, go1.26.8, linux/amd64)". A hull built with no VCS data names
// none: "dev (go1.26.8, linux/amd64)".
var hullCommitRE = regexp.MustCompile(`\(([0-9a-f]{7,40}),`)

// hullBundleMismatch says why the hull that reports runtimeLine is not the one
// the bundle in pins ships, or "" when it is. The bundle builds hull from the
// commit HULL_REF names and pins no hull version. hull reports the version Go
// gives that commit, a tag or a pseudo-version, and a hull tag can read like
// the bundle's own. So the commit is what ties the two.
func (s *suite) hullBundleMismatch(runtimeLine string, pins map[string]string) string {
	ref := pins["HULL_REF"]
	if ref == "" {
		return fmt.Sprintf("the bundle %s names pins no HULL_REF, so it ships no hull, and the hull that boots cannot be tied to it", s.brigCtl)
	}
	m := hullCommitRE.FindStringSubmatch(runtimeLine)
	if m == nil {
		return fmt.Sprintf("the runtime that boots reports %q, which names no commit, and the bundle %s names pins hull %s: which hull boots cannot be told", runtimeLine, s.brigCtl, ref)
	}
	if !strings.HasPrefix(ref, m[1]) {
		return fmt.Sprintf("the runtime that boots reports hull commit %s and the bundle %s names pins hull %s: that bundle is not the one under test", m[1], s.brigCtl, ref)
	}
	return s.rootlessMismatch(pins)
}

// bundleLine is the record's runtime bundle row: the bundle's version, and
// which build of it this is.
func bundleLine(pins map[string]string) string {
	bundle := pins["BUNDLE_VERSION"]
	if v := pins["VARIANT"]; v != "" {
		bundle += ", " + v
	}
	if pins["ROOTLESS"] == "true" {
		bundle += ", rootless"
	}
	return bundle
}

// hullLinuxStack is what the record says booted for hull on Linux: the
// runtime bundle, and the parts of it a boot goes through, from its pins. The
// bundle builds hull from one commit, checks it against the urunc it carries,
// and pins the hvi urunc boots and the boot-assets release the kernel and
// initrd come from. There is no nftables row: hull's own gateway enforces a
// policy here, as it does on hvi, and the host's nftables plays no part.
//
// With no bundle the run is filed under no record. hull's tags and the
// bundle's read alike, and v0.1.0-rc22 is both, so a hull filed under its own
// version would land where a bundle's record goes and pass for it.
func (s *suite) hullLinuxStack(ctx context.Context, env []string, rep *report) []stackRow {
	pins, err := s.pins(ctx, env)
	if err != nil {
		why := "hull on Linux is measured as the runtime bundle ships it, and there is no bundle: " + err.Error()
		rep.problems = append(rep.problems, why)
		rep.unfiled = why
		return []stackRow{{"runtime bundle", "none: " + err.Error()}}
	}
	// The pins say nothing of which hull booted, and a record filed under a
	// bundle that did not boot would pass for the evidence docs/releasing.md
	// gates a release on.
	if why := s.hullBundleMismatch(rep.runtime, pins); why != "" {
		rep.problems = append(rep.problems, why)
		rep.unfiled = why
		return []stackRow{{"runtime bundle", "not used: " + why}}
	}
	rep.bundle = pins["BUNDLE_VERSION"]
	rep.pins = pins
	hull := pins["HULL_REF"]
	if repo := pins["HULL_REPO"]; repo != "" {
		hull = repo + "@" + hull
	}
	hvi := pins["HVI_VERSION"]
	if c := pins["HVI_COMMIT"]; hvi != "" && c != "" {
		hvi += ", commit " + c
	}
	assets := pins["ASSETS_VERSION"]
	if repo := pins["ASSETS_REPO"]; assets != "" && repo != "" {
		assets += ", from " + repo
	}
	// hull and hvi get a row even when the pins name none, so the record
	// says so: the bundle checked above ships hull, and a bundle with no hvi
	// boots on some other monitor.
	rows := []stackRow{
		{"runtime bundle", bundleLine(pins)},
		{"hull", hull},
		{"urunc", pins["URUNC_VERSION"]},
		{"hvi", hvi},
	}
	if assets != "" {
		rows = append(rows, stackRow{"boot-assets", assets})
	}
	for _, r := range []struct{ name, key string }{
		{"containerd", "CONTAINERD_VERSION"},
		{"rootlesskit", "ROOTLESSKIT_VERSION"},
		{"slirp4netns", "SLIRP4NETNS_VERSION"},
	} {
		if v := pins[r.key]; v != "" {
			rows = append(rows, stackRow{r.name, v})
		}
	}
	return rows
}

// bundleAssets names the kernel and initrd a boot on Linux took: hull there
// boots the files BRIG_BOOT_ASSETS names. The bundle
// sets BRIG_BOOT_ASSETS to its own copy, built from the bundle KERNEL_SOURCE
// names. Without the variable brig fetches the bundle with oras and writes
// provenance.json beside it, which names what was fetched. The directory
// itself is left out: it is under the user's home.
func (s *suite) bundleAssets(env []string, rep *report) string {
	dir := envValue(env, "BRIG_BOOT_ASSETS")
	if dir != "" {
		if src := rep.pins["KERNEL_SOURCE"]; src != "" {
			// The bundle sets the variable to its own copy, but a user can
			// point it elsewhere, so this says what the bundle's copy is and
			// not that the boot took it.
			return "a local directory, from BRIG_BOOT_ASSETS. The runtime bundle's own copy is built from " + src
		}
		return "a local directory, from BRIG_BOOT_ASSETS"
	}
	if d := envValue(env, "XDG_DATA_HOME"); d != "" && filepath.IsAbs(d) {
		dir = filepath.Join(d, "brig", "assets")
	} else if home := envValue(env, "HOME"); home != "" {
		dir = filepath.Join(home, ".local", "share", "brig", "assets")
	} else {
		return "not read: no BRIG_BOOT_ASSETS, XDG_DATA_HOME or HOME"
	}
	b, err := os.ReadFile(filepath.Join(dir, "provenance.json"))
	if err != nil {
		return "not read: no provenance.json beside the kernel and initrd brig fetched"
	}
	var rec struct {
		Ref            string `json:"ref"`
		VerifiedDigest string `json:"verifiedDigest"`
	}
	if err := json.Unmarshal(b, &rec); err != nil || rec.Ref == "" {
		return "not read: provenance.json names no bundle"
	}
	if rec.VerifiedDigest != "" && !strings.Contains(rec.Ref, rec.VerifiedDigest) {
		return rec.Ref + ", verified " + rec.VerifiedDigest
	}
	return rec.Ref
}

// envValue is the value of key in env, the last one winning as it does for
// exec.
func envValue(env []string, key string) string {
	v := ""
	for _, kv := range env {
		if k, val, ok := strings.Cut(kv, "="); ok && k == key {
			v = val
		}
	}
	return v
}
