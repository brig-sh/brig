// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func dumpable() int {
	n, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return -1
	}
	return n
}

// The limit of a core file does not stop a core_pattern that is a program.
func TestTheSupervisorCannotBeDumped(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	s.su.Exit = 0
	s.start(shJob(startID(1), "true"))
	s.ended()
	b, err := os.ReadFile(s.su.Probe)
	if err != nil || !strings.Contains(string(b), "\ndumpable: 0\n") {
		t.Errorf("the supervisor can be dumped, or did not say: %v", err)
	}
}

// A /proc that hides a supervisor must not make it look gone, and one that hides
// what has its pid now must not make it look alive. The process here stands for
// both: it cannot be dumped, so a /proc mounted with hidepid does not show it,
// while a signal to its pid still arrives. Only the lock tells the two apart.
func TestAHiddenSupervisorIsNotLost(t *testing.T) {
	t.Parallel()
	s := newSession(t)
	hidden := s.start(shJob(startID(1), "echo ready; exec sleep 100"))
	s.watch(0).until("ready")
	eventually(t, "the hidden supervisor runs", func() bool {
		got := mustInspect(t, s.dir)
		if got.Status == Lost {
			t.Fatalf("a hidden supervisor that is alive: %+v", got)
		}
		return got.Status == Running
	})
	for _, status := range []Status{Starting, Running} {
		st := ownState(t, status)
		st.PID = hidden.PID
		dir, lock := lockedDir(t, st)
		lock.Close()
		if got := mustInspect(t, dir); got.Status != Lost {
			t.Errorf("%s, with the pid of a hidden process: %+v, want lost", status, got)
		}
		// So the directory takes the next start.
		next := shJob(startID(2), "true")
		next.BootID, next.Generation = st.BootID, st.Generation+1
		if _, err := Start(dir, next, []string{"true"}); errors.Is(err, ErrRunning) {
			t.Errorf("%s: a hidden, reused pid keeps the next start out", status)
		}
	}
}
