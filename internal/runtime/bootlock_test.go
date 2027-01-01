package runtime

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/verify"
)

// slowOras is an oras that writes the kernel and initrd in place, as the real
// one does, and is slow about it: half of a file is on disk before the rest
// follows. It adds a line to pulls for every run.
func slowOras(t *testing.T) (pulls string) {
	t.Helper()
	dir := t.TempDir()
	pulls = filepath.Join(dir, "pulls")
	bin := filepath.Join(dir, "oras")
	script := "#!/bin/sh\necho pull >> '" + pulls + "'\n" +
		"for f in " + bootKernelName() + " " + bootInitrdName + "; do\n" +
		"  printf 'new ' > \"$4/$f\"; sleep 0.1; printf 'bytes' >> \"$4/$f\"\n" +
		"done\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return bin, nil }
	return pulls
}

const slowOrasWrites = "new bytes"

// resolveAtOnce resolves the boot assets from n starts at the same moment, a
// little apart so that some of them look while another is fetching, and has
// each read the kernel and the initrd as the digest check does.
func resolveAtOnce(t *testing.T, n int, fetch BootFetch) {
	t.Helper()
	h := &hull{bin: "/nonexistent/hull", linux: true}
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			time.Sleep(time.Duration(i) * 10 * time.Millisecond)
			got, err := h.ResolveBootAssets(fetch, nil, nil)
			if err != nil {
				t.Errorf("start %d: %v", i, err)
				return
			}
			defer HoldBootAssets(filepath.Dir(got.Kernel), nil)()
			for _, path := range []string{got.Kernel, got.Initrd} {
				if b, err := os.ReadFile(path); err != nil || string(b) != slowOrasWrites {
					t.Errorf("start %d read %q from %s (%v), not the whole file", i, b, filepath.Base(path), err)
				}
			}
		})
	}
	wg.Wait()
}

func pullCount(t *testing.T, pulls string) int {
	t.Helper()
	b, err := os.ReadFile(pulls)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Count(string(b), "pull")
}

// Starts at the same moment with no kernel on disk. One downloads it, and no
// other start takes the half-written file for a kernel, which used to refuse
// the boot over a digest that was not the bundle's.
func TestStartsAtOnceDownloadTheBootAssetsOnce(t *testing.T) {
	emptyAssetHome(t)
	pulls := slowOras(t)

	resolveAtOnce(t, 16, BootFetch{Ref: BootAssetsRef()})

	if got := pullCount(t, pulls); got != 1 {
		t.Errorf("16 starts downloaded the boot assets %d times, want once", got)
	}
}

// The same over an older bundle. Every start that found it asks for a replace,
// and the first one does it for all.
func TestStartsAtOnceReplaceAnOlderBundleOnce(t *testing.T) {
	emptyAssetHome(t)
	pulls := slowOras(t)
	dir, err := defaultBootAssetsDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{bootKernelName(), bootInitrdName} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("older"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest := "sha256:" + strings.Repeat("5", 64)

	resolveAtOnce(t, 16, BootFetch{Ref: verify.RefWithDigest(BootAssetsRef(), digest), Replace: true})

	if got := pullCount(t, pulls); got != 1 {
		t.Errorf("16 starts replaced the older bundle %d times, want once", got)
	}
}

// A start that waits for another one says what it waits for.
func TestAWaitForAnotherStartIsSaid(t *testing.T) {
	dir := t.TempDir()
	release := lockBootAssets(dir, syscall.LOCK_EX, nil)
	said := &lockedBuffer{}
	done := make(chan struct{})
	go func() {
		defer close(done)
		HoldBootAssets(dir, said)()
	}()

	for deadline := time.Now().Add(10 * time.Second); !strings.Contains(said.String(), "waiting for another start"); {
		if time.Now().After(deadline) {
			t.Fatal("a start waited for another one and said nothing")
		}
		time.Sleep(time.Millisecond)
	}
	select {
	case <-done:
		t.Error("the start did not wait for the one that holds the directory")
	default:
	}
	release()
	<-done
	if !strings.Contains(said.String(), dir) {
		t.Errorf("the wait does not name the directory: %s", said)
	}
}

// lockedBuffer is a bytes.Buffer two goroutines may use.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
