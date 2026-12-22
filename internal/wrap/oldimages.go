package wrap

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// The images brig booted, so an old version of one can be removed.
//
// A profile names a moving tag. brig boots the digest the tag resolves to, so
// each time the publisher moves the tag, the runtime's store gains an image
// under a reference of its own, and nothing in the store says that one
// replaced the other. brig is what knows the tag, so it keeps this list. One
// host had 22 versions of a single agent image after three months.
//
// Only an image in this list is ever removed. An image the user pulled, or one
// a release before this list booted, is not in it.

// bootedImagesName is the file, inside stateDir.
const bootedImagesName = "images.json"

// oldImageGrace is how long an old version stays after its last boot. A run
// resolves the tag before it boots, and the runtime does not count the image
// as in use until the sandbox starts, so a run that resolved just before the
// tag moved must not lose its image in between.
const oldImageGrace = time.Hour

// bootedImage is one version of an image, by the reference the runtime was
// handed.
type bootedImage struct {
	BootRef string    `json:"bootRef"`
	UsedAt  time.Time `json:"usedAt"`
}

// updateBootedImages edits the list under a lock, on the terms updateBoots
// gives: a file that does not parse is left as it is.
func updateBootedImages(change func(all map[string][]bootedImage) bool) error {
	path, err := indexPath(bootedImagesName)
	if err != nil {
		return err
	}
	unlock, err := runtime.LockBeside(path)
	if err != nil {
		return err
	}
	defer unlock()
	blob, err := readStateFile(bootedImagesName)
	if err != nil {
		return err
	}
	all := map[string][]bootedImage{}
	if blob != nil {
		if err := json.Unmarshal(blob, &all); err != nil {
			return fmt.Errorf("%s does not hold a list of images, so brig leaves it as it is: %w", path, err)
		}
		if all == nil {
			all = map[string][]bootedImage{}
		}
	}
	if !change(all) {
		return nil
	}
	return writeIndex(bootedImagesName, all)
}

// imageRemover is the runtime when it removes images, and nil otherwise.
func (c *Config) imageRemover() runtime.ImageRemover {
	if r, ok := c.Runtime.(runtime.ImageRemover); ok && r.RemovesImages() {
		return r
	}
	return nil
}

// noteBootImage records the image this run is about to boot, newest last.
// Called as soon as the image is resolved, so another run that looks for old
// images sees it in use for the rest of the boot.
//
// An image named by digest is recorded under its own name. It is then the
// newest of that name for good, which is what keeps an image the user pinned.
func (c *Config) noteBootImage(now time.Time) error {
	if c.imageRemover() == nil {
		return nil
	}
	ref := c.Image
	if c.BootDigest != "" {
		ref = runtime.BootRef(c.Image, c.BootDigest)
	}
	if !strings.Contains(ref, "@") {
		// The tag itself boots, and the runtime's own prune handles that.
		return nil
	}
	return updateBootedImages(func(all map[string][]bootedImage) bool {
		kept := slices.DeleteFunc(all[c.Image], func(b bootedImage) bool { return b.BootRef == ref })
		all[c.Image] = append(kept, bootedImage{BootRef: ref, UsedAt: now.UTC()})
		return true
	})
}

// version is ref without its tag. A pin written as repo:tag@digest boots under
// that spelling, and it is the same version as repo@digest.
func version(ref string) string {
	name, digest, _ := strings.Cut(ref, "@")
	return runtime.BootRef(name, digest)
}

// oldImages is every version of image that a newer one replaced and that no
// other name still uses, and the references of the versions that stay.
func oldImages(all map[string][]bootedImage, image string, now time.Time) (old, stay []string) {
	keep := map[string]bool{}
	for _, versions := range all {
		for i, b := range versions {
			if i == len(versions)-1 || now.Sub(b.UsedAt) < oldImageGrace {
				keep[version(b.BootRef)] = true
				stay = append(stay, b.BootRef)
			}
		}
	}
	for _, b := range all[image] {
		if !keep[version(b.BootRef)] {
			old = append(old, b.BootRef)
		}
	}
	return old, stay
}

// removeOldImages removes the versions of this run's image that it replaced.
// Called once the sandbox answers, so a new version that does not boot does
// not cost the user the one that did.
//
// A version the store still lists stays in the record, so a removal the
// runtime refused, because a stopped sandbox refers to the image, is tried
// again at a later boot.
func (c *Config) removeOldImages(now time.Time) error {
	remover := c.imageRemover()
	if remover == nil {
		return nil
	}
	var removeErr error
	err := updateBootedImages(func(all map[string][]bootedImage) bool {
		old, stay := oldImages(all, c.Image, now)
		if len(old) == 0 {
			return false
		}
		c.progressf("looking for old versions of %s to remove", c.Image)
		var gone []string
		gone, removeErr = remover.RemoveImages(old, stay)
		if len(gone) == 0 {
			return false
		}
		all[c.Image] = slices.DeleteFunc(all[c.Image], func(b bootedImage) bool {
			return slices.Contains(gone, b.BootRef)
		})
		return true
	})
	if err != nil {
		return err
	}
	return removeErr
}
