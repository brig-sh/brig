package runtime

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// bundleHull writes a hull stand-in whose `assets show` prints hull's own
// default reference the way every hull since v0.1.0-rc10 does, honouring
// HULL_BOOT_ASSETS_REF as hull does, and whose `assets pull` leaves a mark. Its
// `assets dir` is the directory assets beside bin, which it does not create.
func bundleHull(t *testing.T, defaultRef string) (bin, pulled string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	dir := t.TempDir()
	bin, pulled = filepath.Join(dir, "hull"), filepath.Join(dir, "pulled")
	script := `#!/bin/sh
case "$1 $2" in
"assets show")
	echo "directory: /nowhere"
	echo "reference: ${HULL_BOOT_ASSETS_REF:-` + defaultRef + `}"
	echo "provenance: none (the boot assets have not been fetched here)"
	;;
"assets dir")
	echo '` + filepath.Join(dir, "assets") + `'
	;;
"assets pull")
	echo "$HULL_BOOT_ASSETS_REF" > '` + pulled + `'
	;;
esac
exit 0
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, pulled
}

// A hull from before brig-sh/boot-assets refuses a reference there as foreign,
// and boots an initrd whose early init is not the one that bundle carries.
// brig asks which bundle the hull boots before it hands it one, and refuses
// in words that name the hull to upgrade to, with nothing fetched.
func TestAHullBeforeBootAssetsIsRefusedBeforeTheFetch(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "")
	// Inherited from the environment, this would make the old hull look like
	// one that boots brig's bundle. hull's own default is the question.
	t.Setenv("HULL_BOOT_ASSETS_REF", pinnedRef)
	bin, pulled := bundleHull(t, "ghcr.io/nofireai/hull-assets:darwin-arm64")
	h := &hull{bin: bin}

	err := h.fetchAssets(t.TempDir(), BootFetch{Ref: pinnedRef}, nil, nil)
	if err == nil {
		t.Fatal("a hull that boots ghcr.io/nofireai/hull-assets was handed a brig-sh/boot-assets bundle")
	}
	for _, want := range []string{"ghcr.io/nofireai/hull-assets:darwin-arm64", pinnedRef,
		"Upgrade hull to " + MinHullVersion + " or later", "`hull assets show`"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}
	if _, statErr := os.Stat(pulled); statErr == nil {
		t.Error("the bundle was fetched although the hull was refused")
	}

	// The resolve returns the refusal as it is, on a first fetch and over an
	// older bundle, so wrap can match its type.
	t.Setenv("BRIG_BOOT_ASSETS", "")
	dir := filepath.Join(filepath.Dir(bin), "assets")
	for _, replace := range []bool{false, true} {
		if replace {
			// The first resolve may have made it, to lock it.
			if err := os.MkdirAll(dir, 0o755); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{bootKernelName(), bootInitrdName} {
				if err := os.WriteFile(filepath.Join(dir, name), []byte("older"), 0o644); err != nil {
					t.Fatal(err)
				}
			}
		}
		_, rerr := h.ResolveBootAssets(BootFetch{Ref: pinnedRef, Replace: replace}, nil, nil)
		var refusal *HullBundleError
		if !errors.As(rerr, &refusal) || rerr.Error() != err.Error() {
			t.Errorf("replace %v: the resolve returned %v, want %v", replace, rerr, err)
		}
	}
}

// A hull that boots brig's repository takes the verified bundle as before.
func TestAHullOnBootAssetsIsHandedTheVerifiedBundle(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "")
	bin, pulled := bundleHull(t, "ghcr.io/brig-sh/boot-assets:0.2.7-darwin-arm64")
	h := &hull{bin: bin}

	if err := h.fetchAssets(t.TempDir(), BootFetch{Ref: pinnedRef}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(pulled); err != nil || strings.TrimSpace(string(got)) != pinnedRef {
		t.Errorf("hull fetched %q (%v), want the verified %s", got, err, pinnedRef)
	}
}

// BRIG_BOOT_ASSETS_REF is the user's to pair with their hull, so brig does not
// second-guess it: the old hull is handed the reference, and its own rules
// decide.
func TestAnOverrideIsHandedToAnyHull(t *testing.T) {
	const old = "ghcr.io/nofireai/hull-assets:0.1.14-darwin-arm64"
	t.Setenv("BRIG_BOOT_ASSETS_REF", old)
	bin, pulled := bundleHull(t, "ghcr.io/nofireai/hull-assets:darwin-arm64")
	h := &hull{bin: bin}

	if err := h.fetchAssets(t.TempDir(), BootFetch{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(pulled); err != nil || strings.TrimSpace(string(got)) != old {
		t.Errorf("hull fetched %q (%v), want the override %s", got, err, old)
	}
}

func TestRefRepo(t *testing.T) {
	for ref, want := range map[string]string{
		"ghcr.io/brig-sh/boot-assets:0.2.7-darwin-arm64":                      "ghcr.io/brig-sh/boot-assets",
		"ghcr.io/brig-sh/boot-assets@sha256:" + strings.Repeat("a", 64):       "ghcr.io/brig-sh/boot-assets",
		"ghcr.io/brig-sh/boot-assets:0.2.7@sha256:" + strings.Repeat("a", 64): "ghcr.io/brig-sh/boot-assets",
		"localhost:5000/boot-assets":                                          "localhost:5000/boot-assets",
		"localhost:5000/boot-assets:0.2.7-linux-amd64":                        "localhost:5000/boot-assets",
	} {
		if got := refRepo(ref); got != want {
			t.Errorf("refRepo(%q) = %q, want %q", ref, got, want)
		}
	}
}
