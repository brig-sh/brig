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
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	if err := os.WriteFile(filepath.Join(dir, "images.json"), []byte(images), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "hull")
	script := "#!/bin/sh\ncase \"$1\" in\nimages) cat '" + dir + "/images.json' ;;\n" +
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
	gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa", "ghcr.io/x/agent@sha256:bbb"})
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
	if gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}); err == nil || len(gone) != 0 {
		t.Errorf("gone = %v, err = %v, want an error and nothing gone", gone, err)
	}
}

// hull on Linux keeps its images in containerd, beside other tools' images.
func TestRemoveImagesDoesNothingOnLinux(t *testing.T) {
	h := &hull{bin: "/does/not/exist", linux: true}
	if h.RemovesImages() {
		t.Error("hull on Linux says it removes images, so brig would keep a list for it")
	}
	if gone, err := h.RemoveImages([]string{"ghcr.io/x/agent@sha256:aaa"}); err != nil || len(gone) != 0 {
		t.Errorf("gone = %v, err = %v, want nothing done", gone, err)
	}
}
