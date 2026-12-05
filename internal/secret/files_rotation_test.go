//go:build unix

package secret

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// kubeletDir is a secret directory written the way the kubelet's atomic
// writer updates a mounted Secret: each version is a directory of its own,
// ..data is renamed to the new one, and the old one is removed at once.
type kubeletDir struct {
	t     *testing.T
	dir   string
	names []string
	n     int
}

func newKubeletDir(t *testing.T, names ...string) *kubeletDir {
	k := &kubeletDir{t: t, dir: t.TempDir(), names: names}
	k.rotate()
	for _, name := range names {
		if err := os.Symlink(filepath.Join("..data", name), filepath.Join(k.dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	return k
}

func (k *kubeletDir) rotate() {
	k.n++
	version := fmt.Sprintf("..%06d", k.n)
	if err := os.Mkdir(filepath.Join(k.dir, version), 0o755); err != nil {
		k.t.Error(err)
		return
	}
	for _, name := range k.names {
		path := filepath.Join(k.dir, version, name)
		if err := os.WriteFile(path, []byte(name+"-value"), 0o440); err != nil {
			k.t.Error(err)
			return
		}
	}
	old, _ := os.Readlink(filepath.Join(k.dir, "..data"))
	tmp := filepath.Join(k.dir, "..data_tmp")
	if err := os.Symlink(version, tmp); err != nil {
		k.t.Error(err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(k.dir, "..data")); err != nil {
		k.t.Error(err)
		return
	}
	if old != "" {
		_ = os.RemoveAll(filepath.Join(k.dir, old))
	}
}

// rotating rotates k until the test ends.
func (k *kubeletDir) rotating() {
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			k.rotate()
		}
	}()
	k.t.Cleanup(func() { stop.Store(true); <-done })
}

// A secret that exists before, during and after every rotation is read each
// time. Without resolving the name again, a read that resolved ..data to the
// version just removed failed with ErrNotFound, and the broker answered the
// request with 502.
func TestFilesReadsASecretThroughEveryRotation(t *testing.T) {
	k := newKubeletDir(t, "gh-token")
	f := openFiles(t, k.dir)
	k.rotating()
	reads, failed := 0, 0
	var first error
	for end := time.Now().Add(time.Second); time.Now().Before(end); reads++ {
		got, err := f.Read("gh-token")
		if err == nil && string(got) != "gh-token-value" {
			err = fmt.Errorf("read %q", got)
		}
		if err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	if failed > 0 {
		t.Fatalf("%d of %d reads failed while the secret existed; the first: %v", failed, reads, first)
	}
}

// A broker that starts while the Secret rotates opens its store.
func TestOpenFilesOpensThroughARotation(t *testing.T) {
	k := newKubeletDir(t, "gh-token", "npm-token")
	k.rotating()
	opens, failed := 0, 0
	var first error
	for end := time.Now().Add(time.Second); time.Now().Before(end); opens++ {
		if _, err := OpenFiles(k.dir); err != nil {
			failed++
			if first == nil {
				first = err
			}
		}
	}
	if failed > 0 {
		t.Fatalf("%d of %d opens of the store failed while every secret existed; the first: %v", failed, opens, first)
	}
}

// List names every secret that exists while the Secret rotates.
func TestFilesListsEverySecretThroughARotation(t *testing.T) {
	k := newKubeletDir(t, "gh-token", "npm-token")
	f := openFiles(t, k.dir)
	k.rotating()
	lists, failed := 0, 0
	var first string
	for end := time.Now().Add(time.Second); time.Now().Before(end); lists++ {
		names, err := f.List()
		got := fmt.Sprint(err)
		if err == nil {
			var listed []string
			for _, s := range names {
				listed = append(listed, s.Name)
			}
			got = strings.Join(listed, " ")
		}
		if got != "gh-token npm-token" {
			failed++
			if first == "" {
				first = got
			}
		}
	}
	if failed > 0 {
		t.Fatalf("%d of %d lists missed a secret that existed; the first gave %q", failed, lists, first)
	}
}

// A FIFO at a secret's name is refused at once: Read opens before it checks,
// and the open must not wait for a writer.
func TestFilesRefusesAFIFOWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	writeSecretFile(t, dir, "gh-token", []byte("ghp_fake"), 0o440)
	f := openFiles(t, dir)
	if err := os.Remove(filepath.Join(dir, "gh-token")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "gh-token"), 0o440); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { _, err := f.Read("gh-token"); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "not a regular file") {
			t.Fatalf("Read of a FIFO = %v, want a refusal", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Read blocked on a FIFO at the secret's name")
	}
}
