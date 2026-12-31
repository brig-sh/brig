// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package execsup

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/proc"
)

// The files of a job directory.
const (
	pidName  = "pid"
	exitName = "exit.json"
	outName  = "out.log"
)

// failNotStarted is the one failure exit.json records. The runtime's own
// error text is left out: it can quote the command and its environment. Only
// the text of a PreStart, which is given neither, follows it.
const failNotStarted = "the command could not be started"

// ErrUsed is a directory that already holds a command: one directory is one
// command, run once.
var ErrUsed = errors.New("execsup: the directory already holds a command")

// Outcome is exit.json. ExitCode is 124 after the timeout, 143 after SIGTERM,
// and -1 with Failure set when the command could not be started, a SIGTERM
// that came before it was included.
type Outcome struct {
	ExitCode  int       `json:"exit_code"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at"`
	TimedOut  bool      `json:"timed_out"`
	Killed    bool      `json:"killed"`
	Truncated bool      `json:"truncated"`
	Failure   string    `json:"failure,omitempty"`
}

// Status is where a command stands.
type Status string

const (
	// Finished has an exit.json.
	Finished Status = "finished"
	// Running has no exit.json, and the supervisor recorded in pid is alive.
	Running Status = "running"
	// Lost has neither: the supervisor ended without recording an outcome. A
	// Stop after Start has recorded the pid and before the supervisor catches
	// SIGTERM also ends so (see Run), with State.Began false: the command
	// never ran.
	Lost Status = "lost"
)

// State is what Inspect read. Outcome is set when Finished, PID when Running.
// Began is false while the supervisor has not opened the spool, which it does
// before it starts the command.
type State struct {
	Began   bool
	Status  Status
	Outcome Outcome
	PID     int
}

// openDir opens dir as a root, creating it 0700 when create is set. A dir
// that is a symlink, is open to another user, or is owned by one is refused:
// its files hold the command's output.
func openDir(dir string, create bool) (*os.Root, error) {
	if create {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		return nil, fmt.Errorf("execsup: %s is a symlink", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	// The directory opened, not the name, which could have been swapped.
	fi, err = root.Stat(".")
	if err != nil {
		root.Close()
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode().Perm()&^0o700 != 0 || !ok || int(st.Uid) != os.Getuid() {
		root.Close()
		return nil, fmt.Errorf("execsup: %s is not a 0700 directory of this user", dir)
	}
	return root, nil
}

// unused refuses a directory that has held a command.
func unused(root *os.Root) error {
	for _, name := range []string{pidName, exitName, outName} {
		if _, err := root.Lstat(name); err == nil {
			return ErrUsed
		} else if !errors.Is(err, fs.ErrNotExist) {
			return err
		}
	}
	return nil
}

// claim records pid and its start time, and fails if a pid is there already.
// A pid alone can be reused by an unrelated process.
func claim(root *os.Root, pid int) error {
	start, err := proc.StartTime(pid)
	if err != nil {
		return err
	}
	return writeFile(root, pidName, []byte(strconv.Itoa(pid)+" "+start+"\n"), true)
}

// claimed refuses to run unless pid names this process and no outcome is
// recorded, so a stray supervisor never writes into another's directory.
func claimed(root *os.Root) error {
	pid, ok := livePID(root)
	if !ok || pid != os.Getpid() {
		return errors.New("execsup: the directory was not claimed for this supervisor")
	}
	if _, err := root.Lstat(exitName); !errors.Is(err, fs.ErrNotExist) {
		return ErrUsed
	}
	return nil
}

// livePID returns the pid recorded in dir when that process is alive and
// still has the recorded start time.
func livePID(root *os.Root) (int, bool) {
	blob, err := root.ReadFile(pidName)
	if err != nil {
		return 0, false
	}
	f, start, _ := strings.Cut(strings.TrimSpace(string(blob)), " ")
	pid, err := strconv.Atoi(f)
	if err != nil || pid <= 1 || start == "" {
		return 0, false
	}
	now, err := proc.StartTime(pid)
	return pid, err == nil && now == start
}

func writeExit(root *os.Root, o Outcome) error {
	blob, err := json.Marshal(o)
	if err != nil {
		return err
	}
	return writeFile(root, exitName, append(blob, '\n'), false)
}

// writeFile writes name through a synced temporary file, so a reader never
// sees it half written. exclusive links it into place, failing with ErrUsed
// when name exists; otherwise it is renamed over.
func writeFile(root *os.Root, name string, data []byte, exclusive bool) error {
	// Random, not the pid: two Starts of one agent would share that name, and
	// one could publish the other's pid.
	tmp := "." + name + "." + rand.Text()
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = root.Remove(tmp) }()
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if !exclusive {
		return root.Rename(tmp, name)
	}
	if err := root.Link(tmp, name); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return ErrUsed
		}
		return err
	}
	return nil
}

func readExit(root *os.Root) (Outcome, bool, error) {
	blob, err := root.ReadFile(exitName)
	if errors.Is(err, fs.ErrNotExist) {
		return Outcome{}, false, nil
	}
	var o Outcome
	if err == nil {
		err = json.Unmarshal(blob, &o)
	}
	return o, err == nil, err
}

// Inspect reads where the command in dir stands. A pid that is alive but
// started at another time is a later process that reuses it: Lost.
func Inspect(dir string) (State, error) {
	root, err := openDir(dir, false)
	if err != nil {
		return State{}, err
	}
	defer root.Close()
	began := func() bool { _, err := root.Lstat(outName); return err == nil }
	for range 2 {
		o, ok, err := readExit(root)
		if err != nil || ok {
			return State{Status: Finished, Outcome: o, Began: began()}, err
		}
		if pid, ok := livePID(root); ok {
			return State{Status: Running, PID: pid, Began: began()}, nil
		}
		// It may have finished between the two reads, so read once more.
	}
	return State{Status: Lost, Began: began()}, nil
}

// ReadOutput reads at most limit bytes of out.log from offset, and returns
// them with the offset to read from next.
func ReadOutput(dir string, offset int64, limit int) ([]byte, int64, error) {
	if offset < 0 || limit < 0 {
		return nil, offset, errors.New("execsup: a negative offset or length")
	}
	root, err := openDir(dir, false)
	if err != nil {
		return nil, offset, err
	}
	defer root.Close()
	f, err := root.OpenFile(outName, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, offset, nil
	}
	if err != nil {
		return nil, offset, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, offset, err
	}
	// Sized by what is there, so a poll with nothing new allocates nothing.
	buf := make([]byte, min(int64(limit), max(fi.Size()-offset, 0)))
	n, err := f.ReadAt(buf, offset)
	if err == io.EOF {
		err = nil
	}
	return buf[:n], offset + int64(n), err
}

// stopOpened, when set, runs in Stop between the open and the check, so a
// test can change what the check sees once the process is open.
var stopOpened func(*os.Process)

// Stop sends SIGTERM to the supervisor in dir if it is running, and otherwise
// does nothing. A pid alone can name a later process that reuses it, so Stop
// opens the process first, then makes the same check as Inspect, then
// signals what it opened. On Linux the open holds a pidfd and the signal goes
// through it: a process that takes the pid after the open is never signalled,
// whatever the check saw. Elsewhere, and on a kernel without pidfd, the open
// holds only the pid, and a process that takes it between the check and the
// signal would be signalled: the window is a few instructions.
func Stop(dir string) error {
	st, err := Inspect(dir)
	if err != nil || st.Status != Running {
		return err
	}
	p, err := os.FindProcess(st.PID)
	if err != nil {
		return err
	}
	defer p.Release()
	if stopOpened != nil {
		stopOpened(p)
	}
	// Checked again now that it is open: the process opened had the pid
	// before the check, and the one checked started before the first read,
	// so when the check passes the two are one process.
	if st, err = Inspect(dir); err != nil || st.Status != Running || st.PID != p.Pid {
		return err
	}
	if err := p.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return err
	}
	return nil
}
