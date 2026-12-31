//go:build darwin || linux

package report

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// At the deadline the stack tool is asked to stop, so it can detach, and the
// VMM it may have left stopped is sent SIGCONT.
func TestStackToolDetachesAndResumesTheVMM(t *testing.T) {
	resumed := 0
	old := resumeVMM
	resumeVMM = func(pid int) { resumed = pid }
	t.Cleanup(func() { resumeVMM = old })
	dir := t.TempDir()
	tool, ready := filepath.Join(dir, "tracer"), filepath.Join(dir, "ready")
	if err := os.WriteFile(tool, []byte("#!/bin/sh\ntrap 'kill $!; echo detached; exit 0' TERM\n(: >\"$1\"; exec sleep 30) &\nwait\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	// The context ends once the script says its trap is set, however long
	// the shell took to get there. The background child writes the file, so
	// it is ready to be killed too.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ended := make(chan time.Time, 1)
	go func() {
		for ctx.Err() == nil {
			if _, err := os.Stat(ready); err == nil {
				ended <- time.Now()
				cancel()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	out, _ := stackTool(ctx, 4242, tool, ready)
	select {
	case at := <-ended:
		if time.Since(at) > stackGrace {
			t.Errorf("the tool took %s to stop; SIGTERM was not what stopped it", time.Since(at))
		}
	default:
		t.Fatalf("tool output %q: it ended before it set its trap", out)
	}
	if !strings.Contains(string(out), "detached") {
		t.Errorf("tool output %q: it was not sent SIGTERM", out)
	}
	if resumed != 4242 {
		t.Errorf("resumed pid %d, want the VMM 4242", resumed)
	}
}

// A tool that finishes on its own has detached already; the VMM is left as
// it is.
func TestStackToolLeavesAFinishedVMMAlone(t *testing.T) {
	resumed := false
	old := resumeVMM
	resumeVMM = func(int) { resumed = true }
	t.Cleanup(func() { resumeVMM = old })
	if _, err := stackTool(context.Background(), 4242, "true"); err != nil {
		t.Fatal(err)
	}
	if resumed {
		t.Error("the VMM was sent SIGCONT after a tool that finished")
	}
}
