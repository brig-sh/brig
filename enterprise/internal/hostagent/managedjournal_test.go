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

// An exec's directory goes with its lines. While its supervisor runs both
// stay, however old the command. They stay a day past its answer, and with no
// answer 30 days past the time it was accepted, whenever it ended.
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
	for _, c := range []struct {
		when string
		at   time.Time
		want map[string]bool
	}{
		{"within a day of the answer", now.Add(managedKeep - time.Hour), map[string]bool{"runs": true, "answered": true}},
		{"past a day from the answer", now.Add(managedKeep + time.Hour), map[string]bool{"runs": true, "answered": false}},
		{"within 30 days of the accept", long.Add(managedOpenKeep - time.Hour), map[string]bool{"runs": true}},
		{"past 30 days from the accept", long.Add(managedOpenKeep + time.Hour), map[string]bool{"runs": false}},
	} {
		if err := j.prune(c.at); err != nil {
			t.Fatal(err)
		}
		check(c.when, c.want)
	}
}

// A command's lifetime has no cap. An unanswered exec whose not_after is more
// than 30 days after it was accepted keeps its line and its directory until 30
// days past that not_after: dropped before it, a redelivery would run the
// command a second time.
func TestManagedPruneKeepsAnUnansweredExecPastItsNotAfter(t *testing.T) {
	j := newManagedJournal(t.TempDir(), managedConnector)
	notAfter := testNow.Add(60 * 24 * time.Hour)
	if err := j.append(execLine("open", managedAccepted, testNow, notAfter)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(j.execDir(cid("open")), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		when string
		at   time.Time
		keep bool
	}{
		{"30 days after the accept, still valid", testNow.Add(managedOpenKeep + time.Hour), true},
		{"within 30 days of its not_after", notAfter.Add(managedOpenKeep - time.Hour), true},
		{"past 30 days from its not_after", notAfter.Add(managedOpenKeep + time.Hour), false},
	} {
		if err := j.prune(c.at); err != nil {
			t.Fatal(err)
		}
		_, found, err := j.find(cid("open"))
		_, serr := os.Stat(j.execDir(cid("open")))
		if err != nil || found != c.keep || (serr == nil) != c.keep {
			t.Errorf("%s: line %v, directory %v, want both %v (%v)", c.when, found, serr == nil, c.keep, err)
		}
	}
}

// openExecs finds the accepted execs of one sandbox that are not done, or
// those of every sandbox.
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
	want := []string{cid("open"), cid("other")}
	slices.Sort(want)
	if got, err := j.openExecs(""); err != nil || !slices.Equal(got, want) {
		t.Errorf("open execs of every sandbox = %q, %v, want %q", got, err, want)
	}
}
