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
)

// The files of a session directory. Beside them is the lock of the last start,
// named by lockName.
const (
	stateName  = "state.json"
	socketName = "sock"
	lockPrefix = "lock-"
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
	// PID is the supervisor's. It is a process to signal while the lock of
	// StartID is held, and says nothing by itself: a later process can have it.
	PID      int      `json:"supervisor_pid"`
	Status   Status   `json:"state"`
	ExitKind ExitKind `json:"exit_kind,omitempty"`
	ExitCode int      `json:"exit_code"`
	// Began is whether the state on disk says that the program was started. Only
	// Inspect sets it. It is what tells the program that a dead supervisor lost
	// from one that it never came to start: both are Lost. It says so only where
	// it is true. A supervisor that died after it started the program and before
	// it recorded Running leaves it false too.
	Began bool `json:"-"`
}

func (s State) active() bool { return s.Status == Starting || s.Status == Running }

// lockName is the file the supervisor of the start id holds a lock on. Each
// start has a file of its own: a supervisor that waits for its clients to read
// the end still holds its lock when the next start takes the directory over.
func lockName(startID string) string { return lockPrefix + startID }

// newLock makes the lock file of the start id and takes its lock. The lock
// belongs to the open file and not to a process, so a supervisor that is handed
// the file holds the lock from its first moment. One that took the lock by
// itself would read as gone until it had.
//
// A file already there is that of a launch that failed before it was recorded.
func newLock(root *os.Root, startID string) (*os.File, error) {
	if err := root.Remove(lockName(startID)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	f, err := root.OpenFile(lockName(startID), os.O_CREATE|os.O_EXCL|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := flock(f, syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

// supervisorAlive reports whether the recorded supervisor still runs: whether
// the lock of its start is held. The kernel lets go of the lock with the last
// copy of the open file, which only the supervisor has, so neither a reboot nor
// a crash leaves it held. The pid is not asked: under hidepid, /proc shows
// neither a supervisor nor the later process of this user that has its pid, so
// a dead supervisor would read as running for as long as that process lives.
func (s State) supervisorAlive(root *os.Root) (bool, error) {
	f, err := root.OpenFile(lockName(s.StartID), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	defer f.Close()
	// Shared, so that two that look at once do not take each other for the
	// supervisor.
	err = flock(f, syscall.LOCK_SH|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true, nil
	}
	return false, err
}

func flock(f *os.File, how int) error {
	for {
		if err := syscall.Flock(int(f.Fd()), how); err != syscall.EINTR {
			return err
		}
	}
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
	if err := flock(f, syscall.LOCK_EX); err != nil {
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
// running whose supervisor is gone is Lost, never Exited. The error matches
// fs.ErrNotExist when dir has held no program.
func Inspect(dir string) (State, error) {
	root, err := openDir(dir, false)
	if err != nil {
		return State{}, err
	}
	defer root.Close()
	return inspect(root, dir)
}

func inspect(root *os.Root, dir string) (State, error) {
	var s State
	for range 2 {
		var err error
		if s, err = readState(dir); err != nil {
			return s, err
		}
		if s.Began = s.Status != Starting && (s.Status != Exited || s.ExitKind != NotStarted); !s.active() {
			return s, nil
		}
		if alive, err := s.supervisorAlive(root); err != nil {
			return State{}, err
		} else if alive {
			return s, nil
		}
		// The supervisor may have recorded the end and gone between the two
		// reads, or a new start have taken its place, so read once more.
	}
	s.Status = Lost
	return s, nil
}

// Stop asks the program in dir to end, as an End does, and does not wait for
// it. It does nothing when none runs. The error matches fs.ErrNotExist when dir
// has held no program.
//
// It signals the supervisor rather than send it an End, so it also ends one that
// does not serve its socket yet: before the supervisor catches the signal it has
// started no program, and the signal ends it.
func Stop(dir string) error {
	root, err := openDir(dir, false)
	if err != nil {
		return err
	}
	defer root.Close()
	// Not in the middle of a launch, whose supervisor is not recorded yet.
	unlock, err := lockDir(root)
	if err != nil {
		return err
	}
	defer unlock()
	st, err := readState(dir)
	if err != nil || !st.active() || st.PID <= 1 {
		return err
	}
	// Opened before the lock is looked at, as execsup.Stop does: while the
	// supervisor holds its lock the pid is its own, so what was opened is the
	// supervisor, and on Linux the signal goes to that and to no later process.
	p, err := os.FindProcess(st.PID)
	if err != nil {
		return err
	}
	defer p.Release()
	if alive, err := st.supervisorAlive(root); err != nil || !alive {
		return err
	}
	if err := p.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}
