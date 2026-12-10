// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"testing"
	"time"
)

// Two agents that start at once leave one holding the lock: the second finds it
// held and does nothing.
func TestTwoAgentsLeaveOne(t *testing.T) {
	dir := t.TempDir()
	dep := "https://my.nofire.ai"
	unlock, ok, err := TryLock(dir, dep)
	if err != nil || !ok {
		t.Fatalf("first lock: ok=%v err=%v", ok, err)
	}
	if _, ok2, err := TryLock(dir, dep); err != nil || ok2 {
		t.Fatalf("second lock: ok=%v err=%v, want it held", ok2, err)
	}
	if !LockHeld(dir, dep) {
		t.Fatal("LockHeld = false while an agent holds it")
	}
	unlock()
	if LockHeld(dir, dep) {
		t.Fatal("LockHeld = true after the agent released")
	}
	// Once free, a new agent takes it.
	unlock2, ok, err := TryLock(dir, dep)
	if err != nil || !ok {
		t.Fatalf("relock after release: ok=%v err=%v", ok, err)
	}
	unlock2()
}

// WaitForUnlock returns once the lock is free, which is how logout waits for a
// running agent to stop.
func TestWaitForUnlock(t *testing.T) {
	dir := t.TempDir()
	dep := "https://my.nofire.ai"
	unlock, ok, _ := TryLock(dir, dep)
	if !ok {
		t.Fatal("could not take the lock")
	}
	go func() {
		time.Sleep(60 * time.Millisecond)
		unlock()
	}()
	if !WaitForUnlock(dir, dep, 2*time.Second) {
		t.Fatal("WaitForUnlock gave up while the lock was about to free")
	}
	// A lock that never frees times out. The unlock func is kept until the
	// test ends: dropped, it and the file it closes over can be collected, and
	// the file's finalizer closes it, which releases the lock mid-test.
	held, ok, _ := TryLock(dir, dep)
	if !ok {
		t.Fatal("could not take the lock again")
	}
	defer held()
	if WaitForUnlock(dir, dep, 100*time.Millisecond) {
		t.Fatal("WaitForUnlock said free while the lock was held")
	}
}

// The stop marker is written, read and removed, and a run reads the reason.
func TestStopMarker(t *testing.T) {
	dir := t.TempDir()
	dep := "https://my.nofire.ai"
	if _, stopped := ReadStopMarker(dir, dep); stopped {
		t.Fatal("a marker stands before one is written")
	}
	if err := WriteStopMarker(dir, dep, "reporting_not_granted", time.Unix(1000, 0)); err != nil {
		t.Fatal(err)
	}
	reason, stopped := ReadStopMarker(dir, dep)
	if !stopped || reason != "reporting_not_granted" {
		t.Fatalf("marker = %q stopped=%v", reason, stopped)
	}
	if err := RemoveStopMarker(dir, dep); err != nil {
		t.Fatal(err)
	}
	if _, stopped := ReadStopMarker(dir, dep); stopped {
		t.Fatal("a marker stands after it was removed")
	}
	// Removing an absent marker is fine.
	if err := RemoveStopMarker(dir, dep); err != nil {
		t.Fatalf("removing an absent marker: %v", err)
	}
}
