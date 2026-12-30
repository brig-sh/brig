// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The reporting agent keeps a lock, a chain, state, a log and, after a refusal,
// a stop marker under the host directory, one set per deployment. hostlease
// owns that directory and names the files, so brig login, brig logout, the run
// start and the agent all speak of the same paths. The id is the one the lease
// files use.

// ReportFiles names the reporting agent's files for one deployment.
type ReportFiles struct {
	// Lock is an flock a single live agent holds. Chain is a directory the batch
	// chain's head lives in. State, Log, Stopped, Announced and Receipts are
	// files. Receipts is the journal of batch receipts the deployment signed.
	Lock      string
	Chain     string
	State     string
	Log       string
	Stopped   string
	Announced string
	Receipts  string
	// Relaxations is the journal of the relaxation lines the agent sends:
	// one per sandbox each time it applied or reverted a relaxation.
	// RelaxPending holds the id of a relaxation brig policy relax filed on
	// this host that the deployment has not decided yet.
	Relaxations  string
	RelaxPending string
}

// ReportFilesFor returns the agent's file paths for a deployment under stateDir.
func ReportFilesFor(stateDir, deployment string) ReportFiles {
	base := filepath.Join(stateDir, HostDirName, "report-"+reportID(deployment))
	return ReportFiles{
		Lock:      base + ".lock",
		Chain:     base + ".chain",
		State:     base + ".state",
		Log:       base + ".log",
		Stopped:   base + ".stopped",
		Announced: base + ".announced",
		Receipts:  base + ".receipts.jsonl",

		Relaxations:  base + ".relaxations.jsonl",
		RelaxPending: base + ".relax-pending",
	}
}

// reportID is the id the lease and floor files use (see LeaseStore.path).
func reportID(deployment string) string { return hoststmt.ShortHash(deployment) }

// TryLock takes a non-blocking exclusive flock on the agent's lock file for a
// deployment. ok is false, with no error, when another process holds it; then
// no agent of this deployment need start. unlock releases the lock. The lock
// file is created 0600 in a 0700 directory and left in place; the flock, not
// the file, is the lock.
func TryLock(stateDir, deployment string) (unlock func(), ok bool, err error) {
	dir := filepath.Join(stateDir, HostDirName)
	if err := ensureDir(dir); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(ReportFilesFor(stateDir, deployment).Lock, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, false, err
	}
	switch err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); {
	case err == nil:
		return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, true, nil
	case errors.Is(err, syscall.EWOULDBLOCK):
		f.Close()
		return nil, false, nil
	default:
		f.Close()
		return nil, false, err
	}
}

// LockHeld reports whether an agent of this deployment holds the lock now. It is
// the probe the run start makes before deciding to start one: it takes the lock
// without waiting and, if it gets it, releases it at once and reports that none
// was held. A failure to open the file reads as not held, so a probe never
// fails a run.
func LockHeld(stateDir, deployment string) bool {
	unlock, ok, err := TryLock(stateDir, deployment)
	if err != nil {
		return false
	}
	if ok {
		unlock()
		return false
	}
	return true
}

// WaitForUnlock waits up to timeout for the agent's lock of a deployment to be
// free, polling without holding it. It is how brig logout waits for a running
// agent to stop after the stop marker is written. It reports whether the lock
// was free before the timeout.
func WaitForUnlock(stateDir, deployment string, timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		if !LockHeld(stateDir, deployment) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// AgentStopWait is how long brig logout waits for a running reporting agent
// to let go of its lock after the stop marker is written.
const AgentStopWait = 5 * time.Second

// StopAgent writes the stop marker for a deployment with reason, so no run
// starts a reporting agent for it, and waits up to AgentStopWait for a
// running one to let go of its lock. stopping is true when one still holds it
// then; it exits shortly, on the marker or on the record gone.
func StopAgent(stateDir, deployment, reason string) (stopping bool, err error) {
	if err := WriteStopMarker(stateDir, deployment, reason, time.Now()); err != nil {
		return false, err
	}
	return !WaitForUnlock(stateDir, deployment, AgentStopWait), nil
}

// Forgotten is what Forget did, step by step, for its caller to report.
type Forgotten struct {
	// MarkerErr is why the stop marker could not be written. The agent
	// still stops on its own once the record is gone.
	MarkerErr error
	// Stopping says an agent still held its lock after AgentStopWait.
	Stopping bool
	// LeasesErr is why the stored leases could not be deleted.
	LeasesErr error
	// RecordErr is why the record could not be deleted. A record that is
	// not there is not an error.
	RecordErr error
}

// Forget ends the reporting agent of a deployment and deletes what this host
// keeps for it, in this order: it writes the stop marker and waits for the
// agent, so no agent reports with a record that is going and no run starts
// one; it deletes the stored leases with forgetLeases; then it deletes the
// record with deleteRecord. Each step runs even when one before it failed, so
// a damaged lease file does not keep a record. An empty stateDir skips the
// stop marker. Forget leaves the marker in place for its caller.
func Forget(stateDir, deployment, reason string, forgetLeases func(string) error, deleteRecord func() error) Forgotten {
	var f Forgotten
	if stateDir != "" {
		f.Stopping, f.MarkerErr = StopAgent(stateDir, deployment, reason)
	}
	f.LeasesErr = forgetLeases(deployment)
	if err := deleteRecord(); err != nil && !errors.Is(err, ErrNotFound) {
		f.RecordErr = err
	}
	return f
}

// The reasons of a stop marker brig writes to end an agent it means to
// replace: brig host introspection enable or disable, a fresh enrollment by
// brig login, and one by brig host enroll.
const (
	StopIntrospectionChanged = "introspection changed"
	StopEnrolledAgain        = "enrolled again"
	StopManagedEnrolledAgain = "managed host enrolled again"
)

// RestartOnly reports whether a stop marker's reason is one written only to
// restart the agent. The agent that sees one exits without reverting its
// relaxations, as they are still granted and the next agent's first step
// reconciles them. StopIntrospectionChanged is one: brig host introspection
// starts the next agent itself. StopManagedEnrolledAgain is one too: systemd
// starts brig host serve again, but only when it does not exit 78, as it does
// for any other marker. A fresh enrollment by brig login starts no agent, so
// an agent it stopped that kept its relaxations would leave no agent to end
// them early until the next run, and it reverts them as on logout.
func RestartOnly(reason string) bool {
	return reason == StopIntrospectionChanged || reason == StopManagedEnrolledAgain
}

// stopMarker is what the stop file holds: why the agent stopped and when.
type stopMarker struct {
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

// WriteStopMarker writes the stop marker for a deployment, so no run starts an
// agent for it until brig login removes the marker. The agent writes it after a
// refusal; brig logout writes it to end the agent. It is 0600 in a 0700
// directory, written whole.
func WriteStopMarker(stateDir, deployment, reason string, now time.Time) error {
	dir := filepath.Join(stateDir, HostDirName)
	if err := ensureDir(dir); err != nil {
		return err
	}
	blob, err := json.Marshal(stopMarker{Reason: reason, At: now.UTC()})
	if err != nil {
		return err
	}
	return writeFileAtomic(dir, ReportFilesFor(stateDir, deployment).Stopped, blob)
}

// ReadStopMarker returns the reason the agent is stopped for a deployment, and
// whether a marker stands. A missing or unreadable marker reads as none, so a
// corrupt file never pins the agent off; a run that cannot read it starts one,
// which re-checks and may write the marker again.
func ReadStopMarker(stateDir, deployment string) (reason string, stopped bool) {
	var m stopMarker
	if !readJSON(ReportFilesFor(stateDir, deployment).Stopped, &m) {
		return "", false
	}
	return m.Reason, true
}

// RemoveStopMarker removes the stop marker for a deployment. brig login calls
// it, so a fresh enrollment lets the agent start again. A marker that is not
// there is fine.
func RemoveStopMarker(stateDir, deployment string) error {
	return removeIfPresent(ReportFilesFor(stateDir, deployment).Stopped)
}

// Announced reports whether the one-line notice that this host reports to a
// deployment has already been shown since the last enrollment. The notice is
// shown once, when the first agent starts after a brig login.
func Announced(stateDir, deployment string) bool {
	_, err := os.Stat(ReportFilesFor(stateDir, deployment).Announced)
	return err == nil
}

// MarkAnnounced records that the notice was shown, so it is not shown again
// until brig login clears it.
func MarkAnnounced(stateDir, deployment string, now time.Time) error {
	dir := filepath.Join(stateDir, HostDirName)
	if err := ensureDir(dir); err != nil {
		return err
	}
	return writeFileAtomic(dir, ReportFilesFor(stateDir, deployment).Announced, []byte(now.UTC().Format(time.RFC3339)+"\n"))
}

// RemoveAnnounced clears the notice record, so the next agent after a fresh
// enrollment shows it again. brig login calls it.
func RemoveAnnounced(stateDir, deployment string) error {
	return removeIfPresent(ReportFilesFor(stateDir, deployment).Announced)
}

func removeIfPresent(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
