// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"os"
	"slices"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// execLine is a journal line of the exec named name in state, whose command
// ended at notAfter.
func execLine(name, state string, at, notAfter time.Time) managedEntry {
	return managedEntry{Time: at, ID: cid(name), State: state, Kind: hoststmt.ManagedExec, Sandbox: managedSandbox, NotAfter: notAfter}
}

// An exec's directory goes with its last line. While its supervisor runs both
// stay, however old the command, and they stay a day past its end.
func TestManagedPruneKeepsAnExecThatRuns(t *testing.T) {
	h := newFakeHull(t)
	j := newManagedJournal(t.TempDir(), managedConnector)
	now := time.Now()
	long := now.Add(-100 * time.Hour)
	for _, e := range []managedEntry{
		execLine("runs", managedAccepted, long, long),
		execLine("over", managedAccepted, long, long),
		execLine("over", managedDone, long, long),
		execLine("answered", managedAccepted, long, long),
		execLine("answered", managedDone, now, long),
		// An id that names no directory of its own must take none with it.
		{ID: "..", Kind: hoststmt.ManagedExec, State: managedAccepted, NotAfter: long},
		{ID: "", Kind: hoststmt.ManagedExec, State: managedAccepted, NotAfter: long},
	} {
		if err := j.append(e); err != nil {
			t.Fatal(err)
		}
	}
	runs := j.execDir(cid("runs"))
	if err := execsup.Start(runs, execsup.Job{Argv: []string{"sleep", "60"}}, h.argv(t, runs, managedSandbox)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = execsup.Stop(runs) })
	for _, name := range []string{"over", "answered"} {
		if err := os.MkdirAll(j.execDir(cid(name)), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	check := func(when string, want map[string]bool) {
		t.Helper()
		for name, keep := range want {
			_, found, err := j.find(cid(name))
			_, serr := os.Stat(j.execDir(cid(name)))
			if err != nil || found != keep || (serr == nil) != keep {
				t.Errorf("%s, %s: line %v, directory %v, want both %v (%v)", when, name, found, serr == nil, keep, err)
			}
		}
	}
	if err := j.prune(now); err != nil {
		t.Fatal(err)
	}
	check("while it runs", map[string]bool{"runs": true, "over": false, "answered": true})

	if !waitFor(t, func() bool { return len(h.execs(t)) == 1 }) {
		t.Fatal("the command did not start")
	}
	if err := execsup.Stop(runs); err != nil {
		t.Fatal(err)
	}
	if !waitFor(t, func() bool { st, _ := execsup.Inspect(runs); return st.Status == execsup.Finished }) {
		t.Fatal("the command did not end")
	}
	if err := j.prune(time.Now().Add(managedKeep - time.Hour)); err != nil {
		t.Fatal(err)
	}
	check("within a day of its end", map[string]bool{"runs": true})
	if err := j.prune(time.Now().Add(managedKeep + time.Hour)); err != nil {
		t.Fatal(err)
	}
	check("past a day from its end", map[string]bool{"runs": false, "answered": false})
}

// openExecs finds the accepted execs of one sandbox that are not done.
func TestManagedOpenExecs(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	other := execLine("other", managedAccepted, testNow, testNow)
	other.Sandbox = "brig-ubuntu-build-2"
	stop := execLine("stop", managedAccepted, testNow, testNow)
	stop.Kind = hoststmt.ManagedStop
	for _, e := range []managedEntry{execLine("open", managedAccepted, testNow, testNow),
		execLine("done", managedAccepted, testNow, testNow), execLine("done", managedDone, testNow, testNow), other, stop} {
		if err := j.append(e); err != nil {
			t.Fatal(err)
		}
	}
	got, err := j.openExecs(managedSandbox)
	if err != nil || !slices.Equal(got, []string{cid("open")}) {
		t.Errorf("open execs = %q, %v, want the one open", got, err)
	}
}
