// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// within runs fn and fails the test when it has not returned in time: a FIFO
// opened for reading or writing waits for the other end, which never comes.
func within(t *testing.T, what string, fn func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- fn() }()
	select {
	case err := <-done:
		return err
	case <-time.After(5 * time.Second):
		t.Fatalf("%s did not return: it is held open on the FIFO", what)
		return nil
	}
}

// A FIFO planted at a state file's path is refused, not opened: a read or an
// append of one waited for a writer or a reader for good, and held the agent.
func TestAPlantedFIFOIsRefusedNotWaitedOn(t *testing.T) {
	dir := t.TempDir()
	name := "chain-" + hoststmt.ShortHash("conn-1") + ".json"
	if err := syscall.Mkfifo(filepath.Join(dir, name), 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	if err := within(t, "NewChain", func() error {
		_, err := hoststmt.NewChain(dir, "conn-1", "MACHINE-1", newSignerKey(t).signer)
		return err
	}); err == nil {
		t.Error("a chain opened over a FIFO")
	}
	if err := within(t, "ReadFile", func() error {
		_, err := hoststmt.ReadFile(dir, name, 1<<20)
		return err
	}); !errors.Is(err, hoststmt.ErrNotRegular) {
		t.Errorf("ReadFile of a FIFO: %v, want ErrNotRegular", err)
	}
	if err := within(t, "AppendFile", func() error {
		return hoststmt.AppendFile(dir, name, []byte("x\n"))
	}); !errors.Is(err, hoststmt.ErrNotRegular) {
		t.Errorf("AppendFile to a FIFO: %v, want ErrNotRegular", err)
	}
}

// An append through a symlink is refused and the file it points at is left
// untouched.
func TestAnAppendThroughASymlinkIsRefused(t *testing.T) {
	dir, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("kept\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "journal.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := hoststmt.AppendFile(dir, "journal.jsonl", []byte("planted\n")); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("AppendFile through a symlink: %v, want ErrPlantedSymlink", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "kept\n" {
		t.Errorf("the file outside holds %q", b)
	}
}
