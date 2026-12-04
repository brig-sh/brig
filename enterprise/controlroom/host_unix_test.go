//go:build unix

package controlroom

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO under a log's name has no writer, and a blocking open of it would
// hold the Reporter for good. It is refused without being opened.
func TestAFIFOUnderALogsNameIsRefused(t *testing.T) {
	f, r, h := setupHost(t, true)
	if err := syscall.Mkfifo(h.audit(), 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		tick(r, 1)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the Reporter blocked on a FIFO")
	}
	noneFrom(t, f, r, "audit.log")
	d, err := os.OpenRoot(filepath.Dir(h.audit()))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if fh, _, err := openLog(d, "audit.log"); err == nil {
		fh.Close()
		t.Fatal("opened a FIFO")
	}
}
