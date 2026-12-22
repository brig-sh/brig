package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"
)

// ImageRemover is a runtime that can remove images brig booted before.
//
// Optional on the same terms as NetworkPruner: a runtime whose store clears
// old images some other way does not implement it, and brig leaves its images
// alone.
type ImageRemover interface {
	// RemovesImages reports whether this runtime removes images at all, so
	// brig keeps no list for one that does not.
	RemovesImages() bool
	// RemoveImages starts removing the images recorded under exactly these
	// references, as BootRef spells them, and does not wait for it to finish.
	// It returns the references the store no longer lists. An image that any
	// sandbox refers to, running or stopped, stays. So does one that keep
	// names, whichever of its digests keep has: only the runtime knows that
	// an index digest and a manifest digest are one image.
	RemoveImages(refs, keep []string) (gone []string, err error)
}

// BootRef is the reference a runtime that pins digests is handed for image,
// and the one its store then lists the image under.
func BootRef(image, digest string) string { return withDigest(image, digest) }

// imageListTimeout bounds the listing, which a boot waits for.
const imageListTimeout = 5 * time.Second

// hullRemovesSafely is the first hull whose pulls and removals can overlap.
// Before it a pull could leave an image's metadata half-written, or put back
// part of an image that rmi had just removed. brig starts a removal while the
// person may be pulling, so it leaves an older hull's store alone.
const hullRemovesSafely = "0.3.1"

// RemovesImages is false for hull on Linux, which keeps its images in
// containerd, beside those of other tools.
func (h *hull) RemovesImages() bool { return !h.linux }

// RemoveImages implements ImageRemover for hull on macOS.
//
// `hull prune` does not do this. It drops an image once a newer pull has the
// same reference, and brig hands hull repo@sha256:..., which never repeats.
//
// The listing is asked first, and only an image it shows under exactly the
// recorded reference is removed. `hull rmi repo@digest` would also take an
// image the user has since pulled by tag, because the digest answers for that
// one too. hull has no way to remove by reference and digest together, so a
// pull by tag that lands between the listing and the removal is not seen, and
// that image is pulled again when it is next used.
//
// Without --force, so hull refuses an image any instance refers to. In the
// background, because removing one unpacked image takes seconds and the person
// is waiting for an agent.
func (h *hull) RemoveImages(refs, keep []string) ([]string, error) {
	if !h.RemovesImages() || len(refs) == 0 {
		return nil, nil
	}
	out := h.version()
	if h.versionErr != nil {
		return nil, fmt.Errorf("hull --version: %w", h.versionErr)
	}
	if have, below := hullBelow(out, hullRemovesSafely); below {
		return nil, fmt.Errorf("hull %s can damage an image that is pulled during a removal; "+
			"hull %s or later is needed", have, hullRemovesSafely)
	}
	ctx, cancel := context.WithTimeout(context.Background(), imageListTimeout)
	defer cancel()
	list := exec.CommandContext(ctx, h.bin, "images", "--json")
	list.Env = mergeEnv(telemetryEnv(false))
	blob, err := list.Output()
	if err != nil {
		return nil, fmt.Errorf("hull images: %w", err)
	}
	var images []struct {
		Ref         string `json:"ref"`
		Digest      string `json:"digest"`
		IndexDigest string `json:"indexDigest"`
	}
	if err := json.Unmarshal(blob, &images); err != nil {
		return nil, fmt.Errorf("hull images: %w", err)
	}
	kept := map[string]bool{}
	for _, ref := range keep {
		if _, digest, ok := strings.Cut(ref, "@"); ok {
			kept[digest] = true
		}
	}
	args := []string{"rmi"}
	listed := map[string]bool{}
	for _, img := range images {
		if img.Digest != "" && slices.Contains(refs, img.Ref) {
			listed[img.Ref] = true
			if !kept[img.Digest] && !kept[img.IndexDigest] {
				args = append(args, img.Digest)
			}
		}
	}
	var gone []string
	for _, ref := range refs {
		if !listed[ref] {
			gone = append(gone, ref)
		}
	}
	if len(args) == 1 {
		return gone, nil
	}
	rmi := exec.Command(h.bin, args...)
	rmi.Env = mergeEnv(telemetryEnv(false))
	// It outlives this brig, and a Ctrl-C meant for the agent must not stop it
	// partway.
	rmi.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := rmi.Start(); err != nil {
		return gone, fmt.Errorf("hull rmi: %w", err)
	}
	go func() { _ = rmi.Wait() }()
	return gone, nil
}
