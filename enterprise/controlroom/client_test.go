package controlroom

import (
	"encoding/json"
	"strings"
	"testing"
)

// A Sandbox with no boot reported encodes none of the four boot keys, so the
// node reporter, which fills none of them, sends the same bytes it sent before
// the keys existed. With a boot reported the keys that are set are all there.
func TestSandboxEncodesTheBootKeysOnlyWhenReported(t *testing.T) {
	bootKeys := []string{"boot_reported", "image_digest", "image_verification_outcome", "image_verification_mode"}

	// A node-reporter sandbox: no boot reported, no boot key in its bytes.
	bare, err := json.Marshal(Sandbox{Sandbox: "brig-a", State: "running", Runtime: "hull"})
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range bootKeys {
		if strings.Contains(string(bare), k) {
			t.Errorf("a sandbox with no boot reported carries %q: %s", k, bare)
		}
	}
	// The bytes are exactly what they were before this change, the existing keys
	// in their order, so the node reporter's report is unchanged.
	const want = `{"sandbox":"brig-a","ref":"","agent":"","label":"","state":"running","runtime":"hull"}`
	if string(bare) != want {
		t.Errorf("node-reporter sandbox = %s, want %s", bare, want)
	}

	// A host-agent sandbox with a boot reported carries each key that is set.
	full, err := json.Marshal(Sandbox{
		Sandbox: "brig-a", Ref: "claude-code@refactor", Agent: "claude-code", Label: "refactor",
		State: "running", Runtime: "hull", BootReported: true,
		ImageDigest: "sha256:" + strings.Repeat("a", 64), ImageVerificationOutcome: "verified", ImageVerificationMode: "warn",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, kv := range []string{
		`"boot_reported":true`,
		`"image_digest":"sha256:` + strings.Repeat("a", 64) + `"`,
		`"image_verification_outcome":"verified"`,
		`"image_verification_mode":"warn"`,
	} {
		if !strings.Contains(string(full), kv) {
			t.Errorf("a reported sandbox is missing %s: %s", kv, full)
		}
	}
}

// A reported sandbox whose verification fields are empty still sends
// boot_reported, and omits only the empty keys: BootReported is the signal, and
// a boot record with no digest or check is a fact worth carrying.
func TestSandboxReportedWithEmptyImageOmitsOnlyTheEmptyKeys(t *testing.T) {
	b, err := json.Marshal(Sandbox{Sandbox: "brig-a", State: "running", Runtime: "hull", BootReported: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"boot_reported":true`) {
		t.Errorf("a reported sandbox drops boot_reported: %s", b)
	}
	for _, k := range []string{"image_digest", "image_verification_outcome", "image_verification_mode"} {
		if strings.Contains(string(b), k) {
			t.Errorf("a reported sandbox with no image carries %q: %s", k, b)
		}
	}
}

// A ref outside the shape the Control Room takes drops the whole sandbox from
// a report there, so ValidRef has to refuse every one of them: an empty ref,
// one that starts with a mark, one with a space or a colon, one over 128
// bytes, and one with a rune outside ASCII.
func TestValidRefTakesOnlyTheShapeTheControlRoomKeeps(t *testing.T) {
	for _, ref := range []string{"claude-code", "claude-code@refactor", "Claude@x_1.2", "a", strings.Repeat("a", 128)} {
		if !ValidRef(ref) {
			t.Errorf("ValidRef(%q) = false, want true", ref)
		}
	}
	for _, ref := range []string{"", ".leading-dot", "@label", "_x", "Brig Space", "project:demo", "claudé", strings.Repeat("a", 129)} {
		if ValidRef(ref) {
			t.Errorf("ValidRef(%q) = true, want false", ref)
		}
	}
}
