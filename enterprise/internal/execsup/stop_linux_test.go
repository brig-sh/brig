// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// recordSleeper starts a process and records it in a directory as its
// supervisor. It returns the directory and a function that ends the process
// and reports the signal that ended it. On Linux that is the first fatal
// signal sent, whatever follows it, so a SIGTERM from Stop is told from the
// SIGKILL sent after it.
func recordSleeper(t *testing.T) (string, *exec.Cmd, func() syscall.Signal) {
	t.Helper()
	cmd := exec.Command("sleep", "30")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	end := func() syscall.Signal {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		ws, _ := cmd.ProcessState.Sys().(syscall.WaitStatus)
		return ws.Signal()
	}
	t.Cleanup(func() { end() })
	dir := filepath.Join(t.TempDir(), "job")
	root, err := openDir(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := claim(root, cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	return dir, cmd, end
}

// Stop opens the process before it checks the record, and signals only when
// the check after the open still passes: a record that goes stale once the
// process is open stops the signal.
func TestStopChecksAfterItOpens(t *testing.T) {
	t.Cleanup(func() { stopOpened = nil })
	for _, stale := range []bool{false, true} {
		dir, cmd, end := recordSleeper(t)
		stopOpened = func(*os.Process) {
			if stale {
				blob := strconv.Itoa(cmd.Process.Pid) + " 1\n"
				if err := os.WriteFile(filepath.Join(dir, pidName), []byte(blob), 0o600); err != nil {
					t.Error(err)
				}
			}
		}
		if err := Stop(dir); err != nil {
			t.Fatal(err)
		}
		want := syscall.SIGTERM
		if stale {
			want = syscall.SIGKILL
		}
		if got := end(); got != want {
			t.Errorf("record stale after the open %v: ended by %v, want %v", stale, got, want)
		}
	}
}

// On Linux, Stop holds a pidfd for the process from the open to the signal,
// so a later process that takes its pid cannot be signalled.
func TestStopHoldsAPidfd(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Skipf("this kernel has no pidfd: %v", err)
	}
	unix.Close(fd)
	t.Cleanup(func() { stopOpened = nil })
	dir, cmd, end := recordSleeper(t)
	// exec.Cmd holds a pidfd of its own for the process, so Stop's is one more.
	before := pidfds(t, cmd.Process.Pid)
	if before == 0 {
		// Go asks more of the kernel than pidfd_open before it uses pidfds.
		// Without them Stop signals the bare pid, as its comment says.
		t.Skip("Go does not use pidfds on this kernel")
	}
	held := -1
	stopOpened = func(*os.Process) { held = pidfds(t, cmd.Process.Pid) }
	if err := Stop(dir); err != nil {
		t.Fatal(err)
	}
	if held != before+1 {
		t.Errorf("between the open and the signal, %d pidfds name the process, want %d", held, before+1)
	}
	if got := end(); got != syscall.SIGTERM {
		t.Errorf("ended by %v, want SIGTERM", got)
	}
}

// pidfds counts this process's open pidfds that name pid.
func pidfds(t *testing.T, pid int) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, e := range entries {
		if link, _ := os.Readlink("/proc/self/fd/" + e.Name()); link != "anon_inode:[pidfd]" {
			continue
		}
		info, err := os.ReadFile("/proc/self/fdinfo/" + e.Name())
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		for line := range strings.Lines(string(info)) {
			if strings.TrimSpace(line) == "Pid:\t"+strconv.Itoa(pid) {
				n++
			}
		}
	}
	return n
}
