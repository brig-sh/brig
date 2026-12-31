package runtime

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// recordingHull writes a hull that records the Docker config it ran with, and
// the config's content, for any subcommand, and exits 0.
func recordingHull(t *testing.T) (h *hull, seen string) {
	t.Helper()
	dir := t.TempDir()
	seen = filepath.Join(dir, "seen")
	bin := filepath.Join(dir, "hull")
	script := "#!/bin/sh\n" +
		"[ \"$1\" = --version ] && { echo 'hull 0.3.3 (e2e)'; exit 0; }\n" +
		"{ echo \"DOCKER_CONFIG=$DOCKER_CONFIG\"; cat \"$DOCKER_CONFIG/config.json\"; echo; } > '" + seen + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	rt, err := newHull(bin)
	if err != nil {
		t.Fatal(err)
	}
	return rt.(*hull), seen
}

// checkAnonymous fails when the run recorded in seen read the host's Docker
// config, or left the empty one it got behind.
func checkAnonymous(t *testing.T, seen, host string) {
	t.Helper()
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	for _, leak := range []string{host, "brigtestnosuchhelper", "c2VjcmV0"} {
		if strings.Contains(out, leak) {
			t.Errorf("hull saw %q from the host's Docker config:\n%s", leak, out)
		}
	}
	line, _, _ := strings.Cut(out, "\n")
	dir := strings.TrimPrefix(line, "DOCKER_CONFIG=")
	if dir == "" {
		t.Fatalf("hull ran with DOCKER_CONFIG unset, so it read ~/.docker:\n%s", out)
	}
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("the Docker config made for hull is still there: %s (%v)", dir, err)
	}
}

// checkHostConfig fails when the run recorded in seen did not get host.
func checkHostConfig(t *testing.T, seen, host string) {
	t.Helper()
	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if line, _, _ := strings.Cut(string(b), "\n"); line != "DOCKER_CONFIG="+host {
		t.Errorf("hull did not get the host's Docker config %s:\n%s", host, b)
	}
}

// The bundle brig publishes is public. On macOS hull pulls it, and a
// credential helper the host's config names that never answers held the first
// boot with no deadline (#855).
func TestHullAssetsPullOfThePublishedBundleSkipsTheHostDockerConfig(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "")
	host := hostDockerConfig(t)
	h, seen := recordingHull(t)
	if err := h.fetchAssets(t.TempDir(), BootFetch{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	checkAnonymous(t, seen, host)
}

// A BRIG_BOOT_ASSETS_REF in another registry can be a private mirror, whose
// credentials are in the host's Docker config, so hull keeps it.
func TestHullAssetsPullOfAMirrorKeepsTheHostDockerConfig(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "registry.example.com/team/assets:v9-darwin-arm64")
	host := hostDockerConfig(t)
	h, seen := recordingHull(t)
	if err := h.fetchAssets(t.TempDir(), BootFetch{}, nil, nil); err != nil {
		t.Fatal(err)
	}
	checkHostConfig(t, seen, host)
}

// hull pulls a missing image inside `hull run`. A spec that asks for an
// anonymous pull gets an empty Docker config; one that does not keeps the
// host's, where a private package's credentials are.
func TestHullRunPullsWithTheDockerConfigTheSpecAsks(t *testing.T) {
	host := hostDockerConfig(t)

	h, seen := recordingHull(t)
	spec := RunSpec{Name: "s", Image: "ghcr.io/brig-sh/claude-code-stock:root", AnonymousPull: true}
	if err := h.boot(spec, []string{"run"}, nil); err != nil {
		t.Fatal(err)
	}
	checkAnonymous(t, seen, host)

	h, seen = recordingHull(t)
	spec.AnonymousPull = false
	if err := h.boot(spec, []string{"run"}, nil); err != nil {
		t.Fatal(err)
	}
	checkHostConfig(t, seen, host)
}
