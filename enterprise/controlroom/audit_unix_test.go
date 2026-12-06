//go:build unix

package controlroom

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of the audit log has no writer, and a blocking open of it
// would stop every source of the reporter. It is refused unopened, and the
// reporter says so.
func TestAFIFOInPlaceOfTheAuditLogIsRefusedAndSaidSo(t *testing.T) {
	f, r, path := setupAudit(t, KindBrokerRoute)
	logs := logTo(r)
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("mkfifo: %v", err)
	}
	done := make(chan struct{})
	go func() {
		tick(r, 2)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the reporter blocked on a FIFO")
	}
	if n := len(f.all()); n != 0 {
		t.Fatalf("sent %d events from a FIFO", n)
	}
	if got := logs.String(); !strings.Contains(got, "audit.log") || !strings.Contains(got, "refused") {
		t.Fatalf("nothing logged about the FIFO: %q", got)
	}
}

// Under ProtectHome=yes, or with a broker directory of mode 0700 that the
// warden may not enter, the audit log cannot be read. The reporter says so
// once for each source, not on every report and not never.
func TestAnUnreadableBrokerDirectoryIsSaidOnce(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 0")
	}
	_, r, path := setupAudit(t, KindBrokerRoute)
	r.Sources = r.Sources[:1]
	logs := logTo(r)
	routeLine(auditLog(t, path), "brig-ubuntu", "GET", "/user", 200)
	dir := filepath.Dir(path)
	if err := os.Chmod(dir, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	tick(r, 3)
	if n := strings.Count(logs.String(), "permission denied"); n != 1 {
		t.Fatalf("logged %d permission errors, want 1: %q", n, logs.String())
	}
}
