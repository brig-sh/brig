package wrap

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// flakyMarker is a guest whose first marker reads fail with err, and whose
// later reads go to the guest underneath. failures < 0 fails every read.
type flakyMarker struct {
	*livenessRuntime
	failures int
	err      error
	reads    int
}

func (f *flakyMarker) Output(spec runtime.ExecSpec) (string, error) {
	// Only the marker read is counted and failed. What a run delivers into
	// the guest afterwards is not a question about its share.
	if !slices.Contains(spec.Cmd, markerReadScript) {
		return f.livenessRuntime.Output(spec)
	}
	f.reads++
	if f.failures < 0 || f.reads <= f.failures {
		return "", f.err
	}
	return f.livenessRuntime.Output(spec)
}

func flakyConfig(t *testing.T, failures int) (*Config, *flakyMarker) {
	t.Helper()
	saved := mountReadBackoff
	mountReadBackoff = 0
	t.Cleanup(func() { mountReadBackoff = saved })
	rt := &livenessRuntime{running: true}
	// A profile that keeps a path, so the guest has a share to answer for.
	c := livenessKeptConfig(t, rt)
	// What hull's exec client prints when the agent connection drops, and it
	// exits 1 for it, as it does for a cat that failed.
	f := &flakyMarker{livenessRuntime: rt, failures: failures,
		err: errors.New("exit status 1: connection to guest agent lost: EOF")}
	c.Runtime = f
	return c, f
}

// The v0.7.0 stress run. Twenty parallel `brig sh` on one sandbox, one marker
// read lost its agent connection, and brig restarted the sandbox under the
// other sessions. A read that failed has said nothing about the share.
func TestEnsureRunningKeepsASandboxWhoseMarkerReadFailed(t *testing.T) {
	c, f := flakyConfig(t, -1)

	err := c.EnsureRunning(creds.Set{})
	if err == nil {
		t.Fatal("a marker read that failed every time let the run go on")
	}
	if !strings.Contains(err.Error(), c.VMName) {
		t.Errorf("the refusal does not name the sandbox: %v", err)
	}
	if f.boots != 0 || f.stops != 0 || f.removes != 0 {
		t.Errorf("a sandbox whose marker read failed was restarted (%d boots, %d stops, %d removes)",
			f.boots, f.stops, f.removes)
	}
	if said := c.Err.(*bytes.Buffer).String(); strings.Contains(said, "went stale") {
		t.Errorf("a failed marker read was reported as a stale share:\n%s", said)
	}
	if f.reads != mountReadAttempts {
		t.Errorf("read the marker %d times, want %d", f.reads, mountReadAttempts)
	}
}

// A failed read is tried again, and a guest that then reads its marker is
// reused as it is.
func TestEnsureRunningRetriesAMarkerReadThatFailed(t *testing.T) {
	c, f := flakyConfig(t, mountReadAttempts-1)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a guest that answered on a later read was refused: %v", err)
	}
	if f.boots != 0 || f.stops != 0 || f.removes != 0 {
		t.Errorf("a sandbox mounting this workspace was restarted (%d boots, %d stops, %d removes)",
			f.boots, f.stops, f.removes)
	}
}

// The other direction, after failed reads. A guest that reads back another
// workspace's marker is stale and is restarted, as before.
func TestEnsureRunningRestartsAfterARetryReadsAnotherMarker(t *testing.T) {
	c, f := flakyConfig(t, 1)
	// The workspace on the host was replaced: its marker is not the one the
	// guest reads back.
	f.livenessRuntime.workspace = t.TempDir()
	writeWorkspaceFile(t, f.livenessRuntime.workspace, markerFile, "another workspace\n")

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("the restart failed: %v", err)
	}
	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "went stale") {
		t.Errorf("a guest mounting another workspace was not reported as stale:\n%s", said)
	}
	if f.boots != 1 {
		t.Errorf("booted %d times, want 1", f.boots)
	}
}

// The persist directory was deleted and created again at the same path. The
// guest stays bound to the directory that went, so its share is empty and it
// has no marker to read back. That is an answer, and the share is stale, as in
// v0.7.0. Folding it into a failed read refused this run and every one after.
func TestEnsureRunningRestartsAGuestWhoseHomeWentEmpty(t *testing.T) {
	c, f := flakyConfig(t, 0)
	f.livenessRuntime.workspace = t.TempDir()

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a guest with an empty home was refused rather than restarted: %v", err)
	}
	if said := c.Err.(*bytes.Buffer).String(); !strings.Contains(said, "went stale") {
		t.Errorf("a guest with no marker was not reported as stale:\n%s", said)
	}
	if f.boots != 1 {
		t.Errorf("booted %d times, want 1", f.boots)
	}
	if f.reads != 1 {
		t.Errorf("read the marker %d times; a guest that answered is not asked again", f.reads)
	}
}

// A read that ran into the agent call's deadline is a guest that is not
// answering. hull already waited the whole deadline on it, so it is not asked
// again: the refusal comes after one read.
func TestEnsureRunningDoesNotRetryAMarkerReadThatTimedOut(t *testing.T) {
	c, f := flakyConfig(t, -1)
	f.err = fmt.Errorf("the guest did not answer: %w (%v)", context.DeadlineExceeded, errors.New("signal: killed"))

	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a marker read that timed out let the run go on")
	}
	if f.boots != 0 || f.stops != 0 || f.removes != 0 {
		t.Errorf("a sandbox whose marker read timed out was restarted (%d boots, %d stops, %d removes)",
			f.boots, f.stops, f.removes)
	}
	// One read stands in for the probe, and it says nothing about a guest
	// that may still be booting. The read after the probe is the one this
	// rule is about, and no third read follows it.
	if f.reads != 2 {
		t.Errorf("read the marker %d times, want 2: one ahead of the probe, and one after it that is not retried", f.reads)
	}
}

// The agent socket accepts before the guest's agent listens, so an exec into
// a sandbox that is still booting runs into the deadline. That read must not
// use up the attempts: the probe waits for the guest, and the read after it
// is the answer.
func TestEnsureRunningReadsAgainAfterATimeoutAheadOfTheProbe(t *testing.T) {
	c, g := countingConfig(t, 1, true)
	g.err = fmt.Errorf("the guest did not answer: %w (%v)", context.DeadlineExceeded, errors.New("signal: killed"))

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a guest that was still booting at the first read was refused: %v", err)
	}
	if g.reads != 2 || g.probes != 1 {
		t.Errorf("made %d reads and %d probes, want 2 and 1", g.reads, g.probes)
	}
	if g.boots != 0 || g.stops != 0 || g.removes != 0 {
		t.Errorf("a sandbox mounting this workspace was restarted (%d boots, %d stops, %d removes)",
			g.boots, g.stops, g.removes)
	}
}

// The run names a project the running sandbox does not mount, so it restarts
// whatever the guest says about its home. A marker read that fails does not
// get to refuse a restart that is owed anyway.
func TestEnsureRunningRestartsForAProjectWhateverTheMarkerRead(t *testing.T) {
	c, f := flakyConfig(t, -1)
	c.Project = t.TempDir()
	if c.projectShareStale() == "" {
		t.Fatal("the project did not read as stale, so this case tests nothing")
	}

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a run owed a restart for its project was refused: %v", err)
	}
	if f.boots != 1 {
		t.Errorf("booted %d times, want 1", f.boots)
	}
}

// countingGuest counts the probes and the marker reads a run makes. The reads
// go to flakyMarker, so a case can fail the first of them.
type countingGuest struct {
	*flakyMarker
	probes int
	// up is what a probe answers.
	up bool
}

func (g *countingGuest) Probe(runtime.ExecSpec) bool { g.probes++; return g.up }

func countingConfig(t *testing.T, failures int, up bool) (*Config, *countingGuest) {
	t.Helper()
	c, f := flakyConfig(t, failures)
	g := &countingGuest{flakyMarker: f, up: up}
	c.Runtime = g
	return c, g
}

// A guest that reads its marker back has answered, so the read is also the
// readiness check. Every exec into a running sandbox passes here, and a probe
// ahead of the read was a second exec for the same answer.
func TestEnsureRunningAsksAHealthyGuestOnce(t *testing.T) {
	c, g := countingConfig(t, 0, true)

	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a guest mounting this workspace was refused: %v", err)
	}
	if g.reads != 1 || g.probes != 0 {
		t.Errorf("asked the guest with %d reads and %d probes, want 1 and 0", g.reads, g.probes)
	}
	if g.boots != 0 || g.stops != 0 || g.removes != 0 {
		t.Errorf("a sandbox mounting this workspace was restarted (%d boots, %d stops, %d removes)",
			g.boots, g.stops, g.removes)
	}
}

// A read that failed has not shown the guest is up. The probe still decides
// that, and a guest that does not answer it is restarted, as before.
func TestEnsureRunningProbesAGuestWhoseFirstReadFailed(t *testing.T) {
	c, rt := deadGuestConfig(t, true)

	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a guest that never answered became ready")
	}
	if rt.reads != 1 {
		t.Errorf("read the marker %d times, want 1", rt.reads)
	}
	if rt.probes == 0 {
		t.Error("a failed read was taken as an answer: the guest was never probed")
	}
	if rt.stops != 1 || rt.boots != 1 {
		t.Errorf("a guest that answers nothing was not restarted (%d stops, %d boots)", rt.stops, rt.boots)
	}
}

// The read that stands in for the probe is the first of the attempts. A
// guest that is up and never answers the read gets no more of them than
// before.
func TestEnsureRunningCountsTheFirstReadAsAnAttempt(t *testing.T) {
	c, g := countingConfig(t, -1, true)

	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a marker read that failed every time let the run go on")
	}
	if g.reads != mountReadAttempts || g.probes != 1 {
		t.Errorf("made %d reads and %d probes, want %d and 1", g.reads, g.probes, mountReadAttempts)
	}
	if g.boots != 0 || g.stops != 0 || g.removes != 0 {
		t.Errorf("a sandbox whose marker read failed was restarted (%d boots, %d stops, %d removes)",
			g.boots, g.stops, g.removes)
	}
}
