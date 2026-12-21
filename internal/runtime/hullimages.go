package runtime

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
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
	// sandbox refers to, running or stopped, stays.
	RemoveImages(refs []string) (gone []string, err error)
}

// BootRef is the reference a runtime that pins digests is handed for image,
// and the one its store then lists the image under.
func BootRef(image, digest string) string { return withDigest(image, digest) }

// imageListTimeout bounds the listing, which a boot waits for.
const imageListTimeout = 5 * time.Second

// RemovesImages is false for hull on Linux, which keeps its images in
// containerd, beside those of other tools.
func (h *hull) RemovesImages() bool { return !h.linux }

// RemoveImages implements ImageRemover for hull on macOS.
//
// `hull prune` does not do this. It drops an image once a newer pull has the
// same reference, and brig hands hull repo@sha256:..., which never repeats.
//
// The listing is asked first and only an exact reference match is removed.
// `hull rmi repo@digest` would also take an image the user has since pulled
// by tag, because the digest answers for that one too.
//
// Without --force, so hull refuses an image any instance refers to. In the
// background, because removing one unpacked image takes seconds and the person
// is waiting for an agent.
func (h *hull) RemoveImages(refs []string) ([]string, error) {
	if !h.RemovesImages() || len(refs) == 0 {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), imageListTimeout)
	defer cancel()
	list := exec.CommandContext(ctx, h.bin, "images", "--json")
	list.Env = mergeEnv(telemetryEnv(false))
	out, err := list.Output()
	if err != nil {
		return nil, fmt.Errorf("hull images: %w", err)
	}
	var images []struct {
		Ref    string `json:"ref"`
		Digest string `json:"digest"`
	}
	if err := json.Unmarshal(out, &images); err != nil {
		return nil, fmt.Errorf("hull images: %w", err)
	}
	args := []string{"rmi"}
	listed := map[string]bool{}
	for _, img := range images {
		if img.Digest != "" && slices.Contains(refs, img.Ref) {
			listed[img.Ref] = true
			args = append(args, img.Digest)
		}
	}
	var gone []string
	for _, ref := range refs {
		if !listed[ref] {
			gone = append(gone, ref)
		}
	}
	if len(listed) == 0 {
		return gone, nil
	}
	rmi := exec.Command(h.bin, args...)
	rmi.Env = mergeEnv(telemetryEnv(false))
	rmi.Dir = "/"
	// It outlives this brig, and a Ctrl-C meant for the agent must not stop it
	// partway.
	rmi.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := rmi.Start(); err != nil {
		return gone, fmt.Errorf("hull rmi: %w", err)
	}
	go func() { _ = rmi.Wait() }()
	return gone, nil
}
