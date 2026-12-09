package runtime

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strings"
)

// HullBundleError is the refusal to hand a bundle to a hull that boots another
// repository. It is a type so a caller can tell this refusal from a failed
// fetch.
//
// It is ErrBadRuntime underneath, as HullTooOldError is: the hull is what has
// to change, and a script reads that from 4. The run reaches this refusal
// inside the boot-asset checks, whose refusals are 5, and a hull refused here
// exited 5 as if a signature had failed (#791).
type HullBundleError struct {
	Bin  string // the hull brig asked
	Have string // the reference that hull boots
	Want string // the reference brig was about to hand it
}

func (e *HullBundleError) Error() string {
	return fmt.Sprintf("refusing to fetch the boot assets: hull at %s boots %s, but this "+
		"brig needs %s. Upgrade hull to %s or later, then run brig again. "+
		"To see the bundle a hull boots, run `hull assets show`", e.Bin, e.Have, e.Want, MinHullVersion)
}

func (e *HullBundleError) Unwrap() error { return ErrBadRuntime }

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
// The check compares repositories and not versions, and stays beside
// CheckHull for the builds that check lets through: a development build says
// no release, and can be built from a tree before the move.
//
// A hull that printed no reference line is not refused here: there is nothing
// to compare, and its own fetch says what it thinks of the reference.
func (h *hull) checkHullBundle(ref string) error {
	have := h.hullBundleRef()
	if have == "" || strings.EqualFold(refRepo(have), BootAssetsRepo) {
		return nil
	}
	return &HullBundleError{Bin: h.bin, Have: have, Want: ref}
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
