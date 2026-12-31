// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// ownState is a state whose supervisor is this process.
func ownState(t *testing.T, status Status) State {
	t.Helper()
	return State{Session: testID, BootID: strings.Repeat("ab", 16), Generation: 2, StartID: testID,
		PID: os.Getpid(), Status: status}
}

// stateDir is a directory that holds s, whose supervisor is alive: its lock is
// held until the test ends.
func stateDir(t *testing.T, s State) string {
	t.Helper()
	dir, lock := lockedDir(t, s)
	t.Cleanup(func() { lock.Close() })
	return dir
}

// lockedDir is a directory that holds s and the lock of its supervisor, and
// that lock, held.
func lockedDir(t *testing.T, s State) (string, *os.File) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "s")
	if err := writeState(dir, s); err != nil {
		t.Fatal(err)
	}
	return dir, lockIn(t, dir, s.StartID)
}

// lockIn makes and holds the lock of the start id in dir.
func lockIn(t *testing.T, dir, startID string) *os.File {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := newLock(root, startID)
	if err != nil {
		t.Fatal(err)
	}
	return lock
}

// A supervisor counts as alive while its lock is held, and only then. One that
// is gone is lost, whatever ran and whatever has its pid now, and an end that was
// recorded stays.
func TestInspectTellsARecordedSupervisorFromAReusedPid(t *testing.T) {
	gone := exec.Command("true")
	if err := gone.Run(); err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		change func(*State)
		// free lets go of the lock, or removes its file.
		free func(dir string, lock *os.File) error
		want Status
	}{
		"alive, starting":        {func(s *State) { s.Status = Starting }, nil, Starting},
		"alive, running":         {func(s *State) {}, nil, Running},
		"alive, pid not seen":    {func(s *State) { s.PID = gone.Process.Pid }, nil, Running},
		"a reused pid":           {func(s *State) {}, unlocked, Lost},
		"reused, starting":       {func(s *State) { s.Status = Starting }, unlocked, Lost},
		"no such pid":            {func(s *State) { s.PID = gone.Process.Pid }, unlocked, Lost},
		"no pid":                 {func(s *State) { s.PID = 0 }, unlocked, Lost},
		"no lock file":           {func(s *State) {}, noLockFile, Lost},
		"the lock of another id": {func(s *State) { s.StartID = startID(9) }, otherLock, Lost},
		"ended, reused pid":      {func(s *State) { s.Status, s.ExitKind = Exited, ByExit }, unlocked, Exited},
		"given up on, alive":     {func(s *State) { s.Status = Lost }, nil, Lost},
	} {
		s := ownState(t, Running)
		tc.change(&s)
		dir, lock := lockedDir(t, s)
		if tc.free != nil {
			if err := tc.free(dir, lock); err != nil {
				t.Fatal(err)
			}
		}
		got, err := Inspect(dir)
		s.Began = s.Status != Starting
		s.Status = tc.want
		if err != nil || got != s {
			t.Errorf("%s: Inspect = %+v, %v, want %+v", name, got, err, s)
		}
		lock.Close()
	}
}

func unlocked(_ string, lock *os.File) error { return lock.Close() }

func noLockFile(_ string, lock *os.File) error {
	return errors.Join(os.Remove(lock.Name()), lock.Close())
}

// otherLock leaves the lock held under the name of another start.
func otherLock(dir string, lock *os.File) error {
	return os.Rename(lock.Name(), filepath.Join(dir, lockName(startID(8))))
}

// Many that look at once do not take each other for the supervisor.
func TestALookDoesNotHoldTheLock(t *testing.T) {
	dir, lock := lockedDir(t, ownState(t, Running))
	lock.Close()
	done := make(chan struct{})
	for range 8 {
		go func() {
			defer func() { done <- struct{}{} }()
			for range 500 {
				if st, err := Inspect(dir); err != nil || st.Status != Lost {
					t.Errorf("Inspect = %+v, %v, want lost", st, err)
					return
				}
			}
		}()
	}
	for range 8 {
		<-done
	}
}

func TestStateIsPrivate(t *testing.T) {
	dir := stateDir(t, ownState(t, Running))
	modes := map[string]fs.FileMode{dir: fs.ModeDir | 0o700, filepath.Join(dir, stateName): 0o600,
		filepath.Join(dir, lockName(testID)): 0o600}
	for path, want := range modes {
		if fi, err := os.Lstat(path); err != nil || fi.Mode() != want {
			t.Errorf("%s: %v, %v, want %v", path, fi.Mode(), err, want)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != len(modes)-1 {
		t.Errorf("a write left %d files", len(entries))
	}
}

// A directory that others can write in, one behind a symlink, and a state file
// that is a symlink or not a state are refused, and nothing is written through
// a link.
func TestInspectRefuses(t *testing.T) {
	base := t.TempDir()
	good := stateDir(t, ownState(t, Running))
	link := filepath.Join(base, "link")
	if err := os.Symlink(good, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(link); err == nil {
		t.Error("a directory behind a symlink was read")
	}
	for _, mode := range []fs.FileMode{0o750, 0o701, 0o500} {
		wide := stateDir(t, ownState(t, Running))
		if err := os.Chmod(wide, mode); err != nil {
			t.Fatal(err)
		}
		if _, err := Inspect(wide); err == nil {
			t.Errorf("a directory of mode %v was read", mode)
		}
		_ = os.Chmod(wide, 0o700)
	}
	planted := filepath.Join(base, "planted")
	outside := filepath.Join(good, stateName)
	before, _ := os.ReadFile(outside)
	if err := os.Mkdir(planted, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(planted); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("an empty directory: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(planted, stateName)); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(planted); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("a planted state file: %v", err)
	}
	if err := writeState(planted, ownState(t, Exited)); !errors.Is(err, hoststmt.ErrPlantedSymlink) {
		t.Errorf("a write over a planted state file: %v", err)
	}
	if after, _ := os.ReadFile(outside); string(after) != string(before) {
		t.Error("the file behind the planted symlink was changed")
	}
	for _, blob := range []string{"", "{", `{"state":"done"}`, `{}`} {
		if err := os.WriteFile(outside, []byte(blob), 0o600); err != nil {
			t.Fatal(err)
		}
		if st, err := Inspect(good); err == nil {
			t.Errorf("the state %q was read as %+v", blob, st)
		}
	}
}

// A read that meets a write gives the state before or after it, not an error.
func TestInspectDuringWrites(t *testing.T) {
	s := ownState(t, Running)
	dir := stateDir(t, s)
	stop, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			case <-time.After(time.Millisecond):
			}
			s := s
			s.Generation = i
			if err := writeState(dir, s); err != nil {
				t.Error(err)
				return
			}
		}
	}()
	for range 3000 {
		if st, err := Inspect(dir); err != nil || st.Status != Running {
			t.Errorf("Inspect = %+v, %v", st, err)
			break
		}
	}
	close(stop)
	<-done
}
