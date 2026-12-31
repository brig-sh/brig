// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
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
