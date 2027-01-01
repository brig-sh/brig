package wrap

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// recordWorld is one process that starts sandboxes from an installed Linux
// runtime bundle: a bootWorld, and one stand-in cosign that logs its calls.
type recordWorld struct {
	*bootWorld
	cosign, log string
}

// newRecordWorld has a cosign that runs the shell lines blob for verify-blob.
func newRecordWorld(t *testing.T, blob string) *recordWorld {
	t.Helper()
	dir := t.TempDir()
	w := &recordWorld{newBootWorld(t), filepath.Join(dir, "cosign"), filepath.Join(dir, "calls")}
	script := "#!/bin/sh\necho \"$*\" >> " + w.log + "\n" + blob + "\n"
	if err := os.WriteFile(w.cosign, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return w
}

const (
	blobVerifies = "echo 'Verified OK' >&2"
	blobRejects  = "echo 'Error: none of the expected identities matched' >&2; exit 1"
	blobCannot   = "echo 'Error: setting up clients and keys: getting rekor public keys: x' >&2; exit 1"
)

// installedBundle is a runtime bundle's tree as its installer leaves it, with
// the record and the files in its share/guest.
func installedBundle(t *testing.T) runtime.BootAssets {
	t.Helper()
	prefix := t.TempDir()
	guest := filepath.Join(prefix, "share", "guest")
	for _, dir := range []string{filepath.Dir(guest), filepath.Join(prefix, "etc")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(prefix, "etc", "brig-env.sh"), []byte("export X=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Dir(runtimeBundleDir(t, publishedKernel).Kernel), guest); err != nil {
		t.Fatal(err)
	}
	return runtime.BootAssets{Kernel: filepath.Join(guest, "bzImage"),
		Initrd: filepath.Join(guest, "container-initrd"), Named: true}
}

func (w *recordWorld) prepareOn(t *testing.T, on bundleRuntime, mode verify.Mode, assets runtime.BootAssets) (*Config, *resolvingRuntime) {
	t.Helper()
	c, rr, _ := bundleRecordRun(t, on, mode, assets, "ok")
	c.VerifyPolicy.Cosign = w.cosign
	return c, rr
}

var linuxHull = bundleRuntime{kind: "hull", linuxHull: true}

func (w *recordWorld) start(t *testing.T, mode verify.Mode, assets runtime.BootAssets) (*Config, *resolvingRuntime, error) {
	t.Helper()
	c, rr := w.prepareOn(t, linuxHull, mode, assets)
	return c, rr, c.EnsureRunning(creds.Set{})
}

func (w *recordWorld) wantBlobs(t *testing.T, what string, want int) {
	t.Helper()
	raw, err := os.ReadFile(w.log)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	if got := strings.Count(string(raw), "verify-blob"); got != want {
		t.Errorf("%s: %d signature checks so far, want %d", what, got, want)
	}
}

func appendTo(t *testing.T, path, text string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(text); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// The second start from the bundle does not ask cosign again, and still says
// the boot assets verified, because their files were compared.
func TestAVerifiedRecordStandsForTheNextStart(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	assets := installedBundle(t)
	for _, what := range []string{"first", "second"} {
		c, rr, _ := w.start(t, verify.Warn, assets)
		reachedRun(t, what, rr)
		if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "boot assets verified") {
			t.Errorf("%s: the summary does not name the boot assets:\n%s", what, said)
		}
	}
	w.wantBlobs(t, "two starts", 1)
}

// Negative: a signature that was rejected, or could not be checked, is asked
// about again by the next start.
func TestOnlyAVerifiedRecordIsRemembered(t *testing.T) {
	for name, blob := range map[string]string{"rejected": blobRejects, "could not check": blobCannot} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t, blob)
			assets := installedBundle(t)
			_, _, _ = w.start(t, verify.Warn, assets)
			_, _, _ = w.start(t, verify.Warn, assets)
			w.wantBlobs(t, "two starts", 2)
		})
	}
}

// Negative: a change in any file of the record is a new question, whose answer
// decides the start.
func TestAChangedRecordFileIsCheckedAgain(t *testing.T) {
	for _, name := range []string{"checksums.txt", "checksums.txt.sig", "checksums.txt.pem"} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t, "if [ -e \"$0.bad\" ]; then "+blobRejects+"; fi\n"+blobVerifies)
			assets := installedBundle(t)
			_, rr, _ := w.start(t, verify.Warn, assets)
			reachedRun(t, "first", rr)
			appendTo(t, filepath.Join(filepath.Dir(assets.Kernel), name), "\n")
			if err := os.WriteFile(w.cosign+".bad", nil, 0o600); err != nil {
				t.Fatal(err)
			}
			_, rr, err := w.start(t, verify.Warn, assets)
			refused(t, "changed "+name, err, rr)
			w.wantBlobs(t, "changed "+name, 2)
		})
	}
}

// Negative: a start that differs in anything else the answer depends on makes
// its own check. The second bundle holds the same files as the first.
func TestARecordCheckOfAnotherKeyIsNotUsed(t *testing.T) {
	for name, change := range map[string]func(*testing.T, *recordWorld, *Config) runtime.BootAssets{
		"directory": func(t *testing.T, _ *recordWorld, c *Config) runtime.BootAssets {
			other := installedBundle(t)
			t.Setenv("BRIG_BOOT_ASSETS", filepath.Dir(other.Kernel))
			return other
		},
		"mode": func(_ *testing.T, _ *recordWorld, c *Config) runtime.BootAssets {
			c.Verify = verify.Require
			return runtime.BootAssets{}
		},
		"identity": func(_ *testing.T, _ *recordWorld, c *Config) runtime.BootAssets {
			c.RuntimePolicy = verify.RuntimeBundlePolicy()
			c.RuntimePolicy.Identity = "^https://github.com/me/fork/"
			return runtime.BootAssets{}
		},
		"issuer": func(_ *testing.T, _ *recordWorld, c *Config) runtime.BootAssets {
			c.RuntimePolicy = verify.RuntimeBundlePolicy()
			c.RuntimePolicy.Issuer = "https://issuer.example"
			return runtime.BootAssets{}
		},
		"cosign": func(t *testing.T, w *recordWorld, c *Config) runtime.BootAssets {
			c.VerifyPolicy.Cosign = filepath.Join(t.TempDir(), "cosign")
			if err := os.Link(w.cosign, c.VerifyPolicy.Cosign); err != nil {
				t.Fatal(err)
			}
			return runtime.BootAssets{}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRecordWorld(t, blobVerifies)
			assets := installedBundle(t)
			_, _, _ = w.start(t, verify.Warn, assets)
			_, _, _ = w.start(t, verify.Warn, assets)
			w.wantBlobs(t, "the same key", 1)
			c, rr := w.prepareOn(t, linuxHull, verify.Warn, assets)
			if other := change(t, w, c); other.Kernel != "" {
				rr.assets = other
			}
			_ = c.EnsureRunning(creds.Set{})
			reachedRun(t, name, rr)
			w.wantBlobs(t, "another "+name, 2)
		})
	}
}

// The kernel is hashed on a start that would use a remembered check too.
func TestAChangedKernelRefusesUnderARememberedRecord(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	assets := installedBundle(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	for _, path := range []string{assets.Kernel, assets.Initrd} {
		whole, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		appendTo(t, path, "x")
		_, rr, err := w.start(t, verify.Warn, assets)
		refused(t, filepath.Base(path), err, rr)
		if err := os.WriteFile(path, whole, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The window is the one of the registry bundle, counted from the check.
func TestARecordCheckEndsAfterFiveMinutes(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	assets := installedBundle(t)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.pass(5*time.Minute - time.Second)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantBlobs(t, "inside five minutes", 1)
	w.pass(time.Second)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantBlobs(t, "after five minutes", 2)
}

// Negative: a directory that is not the bundle's own is one somebody named in
// BRIG_BOOT_ASSETS, and is checked on every start, whatever record it holds.
// So is a bundle's directory on a runtime that does not boot the bundle.
func TestANamedDirectoryWithARecordIsNeverRemembered(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	named := runtimeBundleDir(t, publishedKernel)
	_, rr, _ := w.start(t, verify.Warn, named)
	reachedRun(t, "named", rr)
	_, _, _ = w.start(t, verify.Warn, named)
	w.wantBlobs(t, "two starts from a named directory", 2)

	bundle := installedBundle(t)
	for range 2 {
		c, rr := w.prepareOn(t, bundleRuntime{kind: "hull"}, verify.Warn, bundle)
		_ = c.EnsureRunning(creds.Set{})
		reachedRun(t, "hull on macOS", rr)
	}
	w.wantBlobs(t, "two starts on hull on macOS", 4)
}

// Negative: off asks nothing, with or without something remembered.
func TestOffAsksNothingAboutARecord(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	assets := installedBundle(t)
	_, rr, _ := w.start(t, verify.Off, assets)
	reachedRun(t, "off", rr)
	w.wantBlobs(t, "off", 0)
}

// Negative: cosign opens the files itself. When they are not the ones that
// were hashed any more, what it verified is not remembered for those.
func TestARecordThatChangedUnderCosignIsNotRemembered(t *testing.T) {
	assets := installedBundle(t)
	sig := filepath.Join(filepath.Dir(assets.Kernel), "checksums.txt.sig")
	w := newRecordWorld(t, "echo >> "+sig+"\n"+blobVerifies)
	before, err := os.ReadFile(sig)
	if err != nil {
		t.Fatal(err)
	}
	_, rr, _ := w.start(t, verify.Warn, assets)
	reachedRun(t, "first", rr)
	if err := os.WriteFile(sig, before, 0o644); err != nil {
		t.Fatal(err)
	}
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantBlobs(t, "the files put back", 2)
}

// Negative: a file that could not be hashed is not part of any key, so nothing
// is remembered, and cosign still decides.
func TestARecordFileThatCannotBeReadIsNotRemembered(t *testing.T) {
	w := newRecordWorld(t, blobVerifies)
	assets := installedBundle(t)
	pem := filepath.Join(filepath.Dir(assets.Kernel), "checksums.txt.pem")
	if err := os.Chmod(pem, 0); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(pem); err == nil {
		t.Skip("a file of mode 0000 reads for this user")
	}
	_, rr, _ := w.start(t, verify.Warn, assets)
	reachedRun(t, "first", rr)
	_, _, _ = w.start(t, verify.Warn, assets)
	w.wantBlobs(t, "two starts", 2)
}

// 16 starts that find nothing remembered at the same moment ask cosign once,
// and each gets its answer, a rejection too. Only one that verified stays for
// the next start.
func TestStartsAtOnceShareOneRecordCheck(t *testing.T) {
	for _, tc := range []struct {
		name, blob string
		fails      bool
		after      int
	}{{"verified", blobVerifies, false, 1}, {"rejected", blobRejects, true, 2}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newRecordWorld(t, "sleep 0.5\n"+tc.blob)
			assets := installedBundle(t)
			runs := make([]*Config, 17)
			for i := range runs {
				runs[i], _ = w.prepareOn(t, linuxHull, verify.Warn, assets)
				if err := runs[i].verifyBootAssets(); err != nil {
					t.Fatal(err)
				}
			}
			var wg sync.WaitGroup
			for i, c := range runs[1:] {
				wg.Go(func() {
					if err := c.checkBootDigests(assets); (err != nil) != tc.fails {
						t.Errorf("start %d: err = %v, want one %v", i, err, tc.fails)
					}
				})
			}
			wg.Wait()
			w.wantBlobs(t, "16 starts", 1)
			_ = runs[0].checkBootDigests(assets)
			w.wantBlobs(t, "the next start", tc.after)
		})
	}
}
