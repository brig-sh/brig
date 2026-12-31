package runtime

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// imagesHull is a hull that lists images and logs what it was told to remove.
func imagesHull(t *testing.T, images string) (h *hull, removed func() string) {
	t.Helper()
	return versionedImagesHull(t, images, "hull v0.3.1 (bc7d873, 2026-12-06, go1.27.4, darwin/arm64)")
}

func versionedImagesHull(t *testing.T, images, version string) (h *hull, removed func() string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "images.json"), []byte(images), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "hull")
	script := "#!/bin/sh\ncase \"$1\" in\n--version) echo '" + version + "' ;;\nimages) cat '" + dir + "/images.json' ;;\n" +
		"rmi) echo \"$*\" > '" + log + ".tmp'; mv '" + log + ".tmp' '" + log + "' ;;\nesac\n"
	if err := os.WriteFile(bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return &hull{bin: bin}, func() string {
		// The removal runs in the background.
		for range 200 {
			if blob, err := os.ReadFile(log); err == nil {
				return strings.TrimSpace(string(blob))
			}
			time.Sleep(10 * time.Millisecond)
		}
		return ""
	}
}

// The digest answers for an image the user pulled by tag as well, so the tag's
// entry must not be handed to rmi. Nor may --force, which would take the image
// of a stopped sandbox.
func TestRemoveImagesTakesOnlyTheExactReference(t *testing.T) {
	h, removed := imagesHull(t, `[
		{"ref": "ghcr.io/x/agent@sha256:aaa", "digest": "sha256:m-old"},
		{"ref": "ghcr.io/x/agent:root", "digest": "sha256:m-user", "indexDigest": "sha256:bbb"},
		{"ref": "ghcr.io/x/agent@sha256:ccc", "digest": "sha256:m-new"}]`)
	gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa", "ghcr.io/x/agent@sha256:bbb"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := removed(), "rmi sha256:m-old"; got != want {
		t.Errorf("hull was run as %q, want %q", got, want)
	}
	// aaa is still listed until the removal ends, so it is not gone yet.
	if want := []string{"ghcr.io/x/agent@sha256:bbb"}; !slices.Equal(gone, want) {
		t.Errorf("gone = %v, want %v", gone, want)
	}
}

func TestRemoveImagesReportsAListItCannotRead(t *testing.T) {
	h, _ := imagesHull(t, "not json")
	if gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}, nil); err == nil || len(gone) != 0 {
		t.Errorf("gone = %v, err = %v, want an error and nothing gone", gone, err)
	}
}

// hull on Linux keeps its images in containerd, beside other tools' images.
func TestRemoveImagesDoesNothingOnLinux(t *testing.T) {
	h := &hull{bin: "/does/not/exist", linux: true}
	if h.RemovesImages() {
		t.Error("hull on Linux says it removes images, so brig would keep a list for it")
	}
	if gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}, nil); err != nil || len(gone) != 0 {
		t.Errorf("gone = %v, err = %v, want nothing done", gone, err)
	}
}

// A tag boots by its index digest, and a user can pin the same image by its
// manifest digest. hull holds one record for both.
func TestRemoveImagesKeepsAnImageKnownByItsOtherDigest(t *testing.T) {
	const images = `[
		{"ref": "ghcr.io/x/agent@sha256:i-one", "digest": "sha256:m-one", "indexDigest": "sha256:i-one"},
		{"ref": "ghcr.io/x/agent@sha256:m-two", "digest": "sha256:m-two", "indexDigest": "sha256:i-two"},
		{"ref": "ghcr.io/x/agent@sha256:i-old", "digest": "sha256:m-old", "indexDigest": "sha256:i-old"}]`
	h, removed := imagesHull(t, images)
	refs := []string{"ghcr.io/x/agent@sha256:i-one", "ghcr.io/x/agent@sha256:m-two", "ghcr.io/x/agent@sha256:i-old"}
	keep := []string{"ghcr.io/x/agent@sha256:m-one", "ghcr.io/x/agent:root@sha256:i-two"}
	gone, err := h.RemoveImages(refs, keep)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := removed(), "rmi sha256:m-old"; got != want {
		t.Errorf("hull was run as %q, want %q", got, want)
	}
	if len(gone) != 0 {
		t.Errorf("gone = %v, want nothing: hull still lists all three", gone)
	}
}

// hull 0.3.0 can lose an image when a pull and a removal overlap.
func TestRemoveImagesNeedsAHullThatRemovesSafely(t *testing.T) {
	const images = `[{"ref": "ghcr.io/x/agent@sha256:aaa", "digest": "sha256:m-old"}]`
	for version, removes := range map[string]bool{
		"hull v0.3.0 (4f5b4cb, 2026-12-03, go1.26.11, darwin/arm64)":                      false,
		"hull v0.3.3 (43601d1, 2026-12-18, go1.27.5, darwin/arm64)":                       true,
		"hull v0.3.1-main.20261218222245.43601d1 (43601d1, 2026-12-18, go1.27.5, darwin)": true,
	} {
		h, removed := versionedImagesHull(t, images, version)
		_, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}, nil)
		if removes {
			if err != nil || removed() == "" {
				t.Errorf("%s: err = %v, want the old image removed", version, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), hullRemovesSafely) {
			t.Errorf("%s: err = %v, want the release that is needed", version, err)
		}
	}
}

// BRIG_RUNTIME_BIN can be relative to the directory brig runs in.
func TestRemoveImagesRunsARelativeHull(t *testing.T) {
	h, removed := imagesHull(t, `[{"ref": "ghcr.io/x/agent@sha256:aaa", "digest": "sha256:m-old"}]`)
	t.Chdir(filepath.Dir(h.bin))
	h.bin = "./hull"
	if _, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}, nil); err != nil {
		t.Fatal(err)
	}
	if got, want := removed(), "rmi sha256:m-old"; got != want {
		t.Errorf("hull was run as %q, want %q", got, want)
	}
}
