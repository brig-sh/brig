package wrap

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

const (
	agentTag = "ghcr.io/brig-sh/claude-code-stock:root"
	agentRef = "ghcr.io/brig-sh/claude-code-stock@sha256:"
)

// removerRuntime is a runtime that boots and can remove images. asked is every
// reference it was told to remove, and held the ones it refuses.
type removerRuntime struct {
	livenessRuntime
	asked []string
	held  []string
	// kept is every reference the last call said must stay.
	kept []string
	err  error
	// keepsAll is a runtime that removes no images, as hull on Linux.
	keepsAll bool
}

func (r *removerRuntime) RemovesImages() bool { return !r.keepsAll }

func (r *removerRuntime) RemoveImages(refs, keep []string) ([]string, error) {
	r.asked = append(r.asked, refs...)
	r.kept = keep
	if r.err != nil {
		return nil, r.err
	}
	return slices.DeleteFunc(slices.Clone(refs), func(ref string) bool { return slices.Contains(r.held, ref) }), nil
}

func removerConfig(t *testing.T, rt *removerRuntime, image, digest string) *Config {
	t.Helper()
	c := livenessConfig(t, &rt.livenessRuntime)
	c.Runtime = rt
	c.Image = image
	c.BootDigest = digest
	return c
}

// noteAt records a boot of image at digest, ago before now.
func noteAt(t *testing.T, c *Config, image, digest string, ago time.Duration) {
	t.Helper()
	old := *c
	old.Image, old.BootDigest = image, digest
	if err := old.noteBootImage(time.Now().Add(-ago)); err != nil {
		t.Fatal(err)
	}
}

func bootRefs(image string) []string {
	var refs []string
	for _, b := range readIndex[[]bootedImage](bootedImagesName)[image] {
		refs = append(refs, b.BootRef)
	}
	return refs
}

func TestABootRemovesTheVersionItReplaced(t *testing.T) {
	rt := &removerRuntime{}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	noteAt(t, c, agentTag, "sha256:old", 48*time.Hour)
	// The image has to be there until the new one is up.
	rt.onRun = func() {
		if len(rt.asked) != 0 {
			t.Errorf("removed %v before the boot", rt.asked)
		}
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if want := []string{agentRef + "old"}; !slices.Equal(rt.asked, want) {
		t.Errorf("removed %v, want %v", rt.asked, want)
	}
	// The runtime compares these with the digests it knows an image by.
	if want := []string{agentRef + "new"}; !slices.Equal(rt.kept, want) {
		t.Errorf("told the runtime to keep %v, want %v", rt.kept, want)
	}
	if got, want := bootRefs(agentTag), []string{agentRef + "new"}; !slices.Equal(got, want) {
		t.Errorf("recorded %v, want %v", got, want)
	}
}

// What must stay. Each case boots a new version of the agent image after an
// old one, and names why one more image is not brig's to remove.
func TestABootLeavesEveryOtherImage(t *testing.T) {
	for _, tc := range []struct {
		name string
		note func(t *testing.T, c *Config)
	}{
		{"the version that is booting", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:new", 48*time.Hour)
		}},
		{"a version booted within the hour", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:old", 10*time.Minute)
		}},
		{"another agent's image", func(t *testing.T, c *Config) {
			noteAt(t, c, "ghcr.io/brig-sh/codex-stock:root", "sha256:old", 48*time.Hour)
		}},
		{"another tag of the same repository", func(t *testing.T, c *Config) {
			noteAt(t, c, "ghcr.io/brig-sh/claude-code-stock:pinned", "sha256:old", 48*time.Hour)
		}},
		{"an old version the user pinned by digest", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:old", 72*time.Hour)
			noteAt(t, c, agentRef+"old", "", 48*time.Hour)
		}},
		{"an old version pinned by tag and digest, with no check", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:old", 72*time.Hour)
			noteAt(t, c, agentTag+"@sha256:old", "", 48*time.Hour)
		}},
		{"an old version pinned by tag and digest, and checked", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:old", 72*time.Hour)
			noteAt(t, c, agentTag+"@sha256:old", "sha256:old", 48*time.Hour)
		}},
		{"an old version another tag still names", func(t *testing.T, c *Config) {
			noteAt(t, c, agentTag, "sha256:old", 72*time.Hour)
			noteAt(t, c, "ghcr.io/brig-sh/claude-code-stock:stable", "sha256:old", 48*time.Hour)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &removerRuntime{}
			c := removerConfig(t, rt, agentTag, "sha256:new")
			tc.note(t, c)
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatal(err)
			}
			if len(rt.asked) != 0 {
				t.Errorf("removed %v, want nothing", rt.asked)
			}
		})
	}
}

// A stopped sandbox refers to its image, and the runtime refuses to remove it.
// The run goes on, and a later boot asks again.
func TestAnImageTheRuntimeKeepsIsTriedAgain(t *testing.T) {
	rt := &removerRuntime{held: []string{agentRef + "old"}}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	noteAt(t, c, agentTag, "sha256:old", 48*time.Hour)
	for range 2 {
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatal(err)
		}
	}
	if want := []string{agentRef + "old", agentRef + "old"}; !slices.Equal(rt.asked, want) {
		t.Errorf("asked for %v, want %v", rt.asked, want)
	}
}

func TestAFailedRemovalDoesNotFailTheRun(t *testing.T) {
	rt := &removerRuntime{err: errors.New("the store is busy")}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	noteAt(t, c, agentTag, "sha256:old", 48*time.Hour)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("housekeeping failed the run: %v", err)
	}
	if len(rt.asked) != 1 {
		t.Fatalf("asked for %v, so this case is not the failure it is about", rt.asked)
	}
}

// With no record of this boot, the version it replaced reads as the newest.
// Nothing is removed on a list brig cannot trust, and the file stays.
func TestAnImageListThatDoesNotReadRemovesNothing(t *testing.T) {
	rt := &removerRuntime{}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	path := filepath.Join(os.Getenv("BRIG_STATE_DIR"), bootedImagesName)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(rt.asked) != 0 {
		t.Errorf("removed %v on a list that does not read", rt.asked)
	}
	if blob, _ := os.ReadFile(path); string(blob) != "{not json" {
		t.Errorf("the file was rewritten: %q", blob)
	}
}

// A boot that never comes up must not cost the version that did.
func TestABootThatDoesNotComeUpRemovesNothing(t *testing.T) {
	rt := &removerRuntime{}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	noteAt(t, c, agentTag, "sha256:old", 48*time.Hour)
	c.Runtime = &silentGuest{rt}
	c.ReadyTimeout = 10 * time.Millisecond
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "did not become ready") {
		t.Fatalf("err = %v, want a guest that never answers", err)
	}
	if len(rt.asked) != 0 {
		t.Errorf("removed %v after a failed boot", rt.asked)
	}
}

// Fetching the kernel can take minutes. Another run must see this image in use
// for all of that time, or it can remove the version this one resolved.
func TestABootIsRecordedBeforeTheKernelIsFetched(t *testing.T) {
	rr := &resolvingRemover{}
	c := resolvingConfig(t, verify.Warn, &rr.resolvingRuntime)
	c.Runtime = rr
	rr.err = errors.New("stop at the fetch")
	rr.onResolve = func() { rr.atFetch = bootRefs(c.Image) }
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("the run went past the fetch, so this case is not the one it is about")
	}
	if want := []string{runtime.BootRef(c.Image, testDigest)}; !slices.Equal(rr.atFetch, want) {
		t.Errorf("recorded %v when the kernel was fetched, want %v", rr.atFetch, want)
	}
}

// resolvingRemover removes images and resolves boot assets, as hull does.
type resolvingRemover struct {
	resolvingRuntime
	onResolve func()
	atFetch   []string
}

func (r *resolvingRemover) ResolveBootAssets(fetch runtime.BootFetch, notice, progress io.Writer) (runtime.BootAssets, error) {
	r.onResolve()
	return r.resolvingRuntime.ResolveBootAssets(fetch, notice, progress)
}

func (*resolvingRemover) RemovesImages() bool { return true }

func (*resolvingRemover) RemoveImages(_, _ []string) ([]string, error) { return nil, nil }

func TestARuntimeThatRemovesNoImagesGetsNoList(t *testing.T) {
	rt := &removerRuntime{keepsAll: true}
	c := removerConfig(t, rt, agentTag, "sha256:new")
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got := bootRefs(agentTag); len(got) != 0 || len(rt.asked) != 0 {
		t.Errorf("recorded %v and asked for %v, want neither", got, rt.asked)
	}
}

// A tag that boots as a tag is the runtime's to clean up, and is not recorded.
func TestABootByTagIsNotRecorded(t *testing.T) {
	rt := &removerRuntime{}
	c := removerConfig(t, rt, agentTag, "")
	c.Verify = verify.Off
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got := bootRefs(agentTag); len(got) != 0 {
		t.Errorf("recorded %v, want nothing", got)
	}
}

// silentGuest boots and never answers.
type silentGuest struct{ *removerRuntime }

func (silentGuest) Probe(runtime.ExecSpec) bool { return false }

func (silentGuest) Logs(runtime.LogsSpec) error { return nil }
