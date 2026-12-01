package runtime

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// retiredHullBundleRepo is the repository hull v0.2.0, and every hull built
// before it moved to brig-sh/boot-assets, fetches its boot assets from. Such a
// hull refuses a reference anywhere else unless HULL_BOOT_ASSETS_ALLOW_FOREIGN
// is set, and its early init is not the one a boot-assets initrd carries.
//
// The minimum is named by the repository rather than by a version: builds
// from hull's main channel after v0.2.0 carry versions above it and still
// boot the old repository, so no version comparison draws the line.
const retiredHullBundleRepo = "ghcr.io/nofireai/hull-assets"

// hullBundleRef is the reference the hull at bin fetches when nobody names
// one, read off the reference line of `hull assets show`, or "" when this hull
// printed none brig could read. Every hull since v0.1.0-rc10 prints it.
//
// HULL_BOOT_ASSETS_REF is dropped for the question, because the answer wanted
// is hull's own default and not an override inherited from brig's
// environment.
func (h *hull) hullBundleRef() string {
	ctx, cancel := context.WithTimeout(context.Background(), versionTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.bin, "assets", "show")
	cmd.WaitDelay = agentCallWaitDelay
	cmd.Env = withoutEnv(mergeEnv(telemetryEnv(false)), "HULL_BOOT_ASSETS_REF")
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if ref, ok := strings.CutPrefix(sc.Text(), "reference: "); ok {
			return strings.TrimSpace(ref)
		}
	}
	return ""
}

// checkHullBundle refuses to hand hull a bundle in brig's repository when the
// hull boots another one.
//
// brig pins hull to the bundle it verified (#234), and the bundle and the
// runtime that boots it are two halves of one release. A hull from before the
// move to brig-sh/boot-assets refuses the reference as foreign and names an
// environment variable brig does not set, which reads as a fault in hull. Asked
// first, the refusal names what to upgrade.
//
// A hull that printed no reference line is not refused here: there is nothing
// to compare, and its own fetch says what it thinks of the reference.
func (h *hull) checkHullBundle(ref string) error {
	have := h.hullBundleRef()
	if have == "" || strings.EqualFold(refRepo(have), BootAssetsRepo) {
		return nil
	}
	return fmt.Errorf("refusing to fetch the boot assets: the hull at %s boots %s, and "+
		"this brig boots %s. The kernel and initrd come from one release and the runtime "+
		"that boots them from another, and these two do not match. Upgrade hull to a build "+
		"that boots %s: hull v0.2.0, and the builds before the move, boot %s",
		h.bin, have, ref, BootAssetsRepo, retiredHullBundleRepo)
}

// refRepo is the repository part of an image reference: everything before the
// tag or the digest.
func refRepo(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}
