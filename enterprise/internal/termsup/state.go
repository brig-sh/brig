// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"syscall"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/proc"
)

// The files of a session directory.
const (
	stateName  = "state.json"
	socketName = "sock"
)

// maxState bounds a read of state.json, which holds a few short fields.
const maxState = 4 << 10

// Status is where a program stands.
type Status string

const (
	// Starting is written before the program starts. The program may already
	// run for a moment before Running is.
	Starting Status = "starting"
	Running  Status = "running"
	// Exited has an ExitKind and an ExitCode.
	Exited Status = "exited"
	// Lost is a program whose end nobody saw: the supervisor went away without
	// recording one, or gave up on a program that SIGKILL did not end. It says
	// nothing of the program, which may still run.
	Lost Status = "lost"
)

// ExitKind is how a program ended.
type ExitKind string

const (
	// NotStarted is a program that could not be started, with the code -1.
	NotStarted ExitKind = ""
	// ByExit has the exit status for its code.
	ByExit ExitKind = "exited"
	// BySignal has the number of the signal for its code.
	BySignal ExitKind = "signalled"
)

// State is state.json. It holds nothing of the terminal and nothing of the
// command line, which can hold what a person typed.
type State struct {
	Session    string `json:"session"`
	BootID     string `json:"boot_id"`
	Generation int    `json:"generation"`
	StartID    string `json:"start_id"`
	// PID is the supervisor's, and PIDStart the start time that tells it from
	// a later process with the same pid.
	PID      int      `json:"supervisor_pid"`
	PIDStart string   `json:"supervisor_start"`
	Status   Status   `json:"state"`
	ExitKind ExitKind `json:"exit_kind,omitempty"`
	ExitCode int      `json:"exit_code"`
}

func (s State) active() bool { return s.Status == Starting || s.Status == Running }

// startTime is a variable for the tests.
var startTime = proc.StartTime

// supervisorAlive reports whether the recorded supervisor still runs. One that
// this system hides counts as running: taken for gone, a later Start would put
// a second supervisor beside it.
func (s State) supervisorAlive() bool {
	if s.PID <= 1 || s.PIDStart == "" {
		return false
	}
	now, err := startTime(s.PID)
	if err != nil {
		return hidden(s.PID)
	}
	return now == s.PIDStart
}

// openDir opens dir as a root, creating it 0700 when create is set. A dir that
// is a symlink, is open to another user or is owned by one is refused: who can
// write in it can put another socket there, and read what is typed.
func openDir(dir string, create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	named, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if named.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("termsup: %s is a symlink", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	// The directory opened must be the one looked at, not one swapped in.
	fi, err := root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	if !os.SameFile(named, fi) || !fi.IsDir() || fi.Mode().Perm() != 0o700 || !owned(fi) {
		root.Close()
		return nil, fmt.Errorf("termsup: %s is not a 0700 directory of this user", dir)
	}
	return root, nil
}

func owned(fi fs.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == os.Getuid()
}

// lockDir takes an exclusive flock on the directory itself, so no lock file is
// left behind, and returns the release.
func lockDir(root *os.Root) (func(), error) {
	f, err := root.Open(".")
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

func writeState(dir string, s State) error {
	blob, err := json.Marshal(s)
	if err != nil {
		return err
	}
	return hoststmt.WriteFile(dir, stateName, append(blob, '\n'))
}

func readState(dir string) (State, error) {
	blob, err := hoststmt.ReadFile(dir, stateName, maxState)
	// A write that lands inside the read replaces the file looked at, which the
	// helper refuses in the same words as a file that is not regular. A program
	// has three writes in all, so a few more tries tell the two apart.
	for range 3 {
		if !errors.Is(err, hoststmt.ErrNotRegular) {
			break
		}
		blob, err = hoststmt.ReadFile(dir, stateName, maxState)
	}
	if err != nil {
		return State{}, err
	}
	var s State
	if json.Unmarshal(blob, &s) != nil || indexOf(wireStatus, s.Status) == 0 {
		return State{}, errors.New("termsup: the state file is not valid")
	}
	return s, nil
}

// Inspect reads where the program in dir stands. One recorded as starting or
// running whose supervisor is gone is Lost, never Exited: a pid that is alive
// with another start time is a later process that reuses it. The error matches
// fs.ErrNotExist when dir has held no program.
func Inspect(dir string) (State, error) {
	root, err := openDir(dir, false)
	if err != nil {
		return State{}, err
	}
	defer root.Close()
	return inspect(dir)
}

func inspect(dir string) (State, error) {
	var s State
	for range 2 {
		var err error
		if s, err = readState(dir); err != nil {
			return State{}, err
		}
		if !s.active() || s.supervisorAlive() {
			return s, nil
		}
		// The supervisor may have recorded the end and gone between the two
		// reads, so read once more.
	}
	s.Status = Lost
	return s, nil
}
