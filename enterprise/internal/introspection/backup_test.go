// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The backup leaves its own directory out, though it sits in the state
// directory it takes: tar would otherwise read the archive it is writing, and
// copy every earlier backup into the new one.
func TestTheBackupLeavesItsOwnDirectoryOut(t *testing.T) {
	if _, err := exec.LookPath("tar"); err != nil {
		t.Skip("no tar")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	state := filepath.Join(home, ".brig")
	backups := filepath.Join(state, "host", "backups")
	for _, d := range []string{backups, filepath.Join(home, ".local", "share", "brig", "data", "bin")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{filepath.Join(backups, "brig-before-introspection-old.tar.gz"),
		filepath.Join(home, ".local", "share", "brig", "data", "bin", "brig"), filepath.Join(state, "host", "record.json")} {
		if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	now := func() time.Time { return time.Date(2026, 12, 6, 22, 0, 0, 0, time.UTC) }
	out, err := TarBackup(backups, state, now)(context.Background())
	if err != nil {
		t.Fatalf("backup: %v", err)
	}
	list, err := exec.Command("tar", "-tzf", out).Output()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(list), "host/backups") {
		t.Fatalf("the backup holds its own directory:\n%s", list)
	}
	if !strings.Contains(string(list), ".local/share/brig/data/bin/brig") || !strings.Contains(string(list), ".brig/host/record.json") {
		t.Fatalf("the backup lacks the tree it is for:\n%s", list)
	}
}
