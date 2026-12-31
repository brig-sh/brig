// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"unicode/utf8"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/internal/brigsock"
)

// maxJob bounds what the supervisor reads from its standard input.
const maxJob = 8 << 20

// listenerFD and lockFD are where the supervisor finds the socket Start bound
// for it and the lock Start took for it: the first two of os/exec's ExtraFiles.
const (
	listenerFD = 3
	lockFD     = 4
)

// ErrRunning is a Start with a new start id in a directory whose program runs.
var ErrRunning = errors.New("termsup: the directory already runs a program under another start id")

// ErrGeneration is a Start with a new start id whose generation is not above the
// one the directory records for the same boot.
var ErrGeneration = errors.New("termsup: the generation is not above the last one of this boot")

var bootPattern = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Job is the one program a supervisor runs, and what it runs it for.
type Job struct {
	// Session is a UUID in lower case.
	Session string
	// BootID is the boot of the sandbox, 32 lower case hex digits.
	BootID string
	// Generation tells one program of the session from the next. The output
	// offsets of each count from 0, so each new one of a boot has a higher
	// generation, and Start refuses one that has not.
	Generation int
	// StartID is a UUID in lower case. One start id starts one program, however
	// often Start is called with it.
	StartID    string
	Cols, Rows uint16
	Argv       []string
	// Env is the environment values for the program. An execsup.Value never
	// prints, and json.Marshal refuses it.
	Env []execsup.Var
}

// validate returns fixed text, as the job holds the values.
func (j Job) validate() error {
	switch {
	case !uuidPattern.MatchString(j.Session):
		return errors.New("termsup: the session is not a UUID in lower case")
	case !bootPattern.MatchString(j.BootID):
		return errors.New("termsup: the boot id is not 32 lower case hex digits")
	case j.Generation < 0:
		return errors.New("termsup: the generation is negative")
	case !uuidPattern.MatchString(j.StartID):
		return errors.New("termsup: the start id is not a UUID in lower case")
	case j.Cols == 0 || j.Rows == 0:
		return errors.New("termsup: the terminal has no size")
	case len(j.Argv) == 0 || j.Argv[0] == "":
		return errors.New("termsup: the job has no command")
	}
	// JSON carries the job, and replaces what is not UTF-8 without an error:
	// the program would run on other input.
	valid := true
	for _, a := range j.Argv {
		valid = valid && utf8.ValidString(a) && !strings.ContainsRune(a, 0)
	}
	for _, v := range j.Env {
		valid = valid && v.Name != "" && !strings.ContainsAny(v.Name, "=\x00") && utf8.ValidString(v.Name) &&
			!strings.ContainsRune(v.Value.Reveal(), 0) && utf8.ValidString(v.Value.Reveal())
	}
	if !valid {
		return errors.New("termsup: an argument or an environment variable is not valid")
	}
	return nil
}

// wireJob is the job as it crosses the pipe.
type wireJob struct {
	Session    string    `json:"session"`
	BootID     string    `json:"boot_id"`
	Generation int       `json:"generation"`
	StartID    string    `json:"start_id"`
	Cols       uint16    `json:"cols"`
	Rows       uint16    `json:"rows"`
	Argv       []string  `json:"argv"`
	Env        []wireVar `json:"env,omitempty"`
}

type wireVar struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// encodeJob is the one place a value is marshalled: for the supervisor's pipe.
func encodeJob(j Job) ([]byte, error) {
	wj := wireJob{j.Session, j.BootID, j.Generation, j.StartID, j.Cols, j.Rows, j.Argv, nil}
	for _, v := range j.Env {
		wj.Env = append(wj.Env, wireVar{v.Name, v.Value.Reveal()})
	}
	blob, err := json.Marshal(wj)
	if err != nil {
		return nil, errors.New("termsup: cannot encode the job")
	}
	if len(blob) > maxJob {
		return nil, errors.New("termsup: the job is too large")
	}
	return blob, nil
}

// readJob decodes the job. Its errors are fixed text: a decoder's message can
// quote the input, and the input holds the values.
func readJob(r io.Reader) (Job, error) {
	blob, err := io.ReadAll(io.LimitReader(r, maxJob+1))
	var wj wireJob
	if err != nil || len(blob) > maxJob || json.Unmarshal(blob, &wj) != nil {
		return Job{}, errors.New("termsup: cannot read the job")
	}
	j := Job{wj.Session, wj.BootID, wj.Generation, wj.StartID, wj.Cols, wj.Rows, wj.Argv, nil}
	for _, v := range wj.Env {
		j.Env = append(j.Env, execsup.Var{Name: v.Name, Value: execsup.NewValue(v.Value)})
	}
	return j, j.validate()
}

// Start launches argv, a command line that calls Run on dir, as the supervisor
// of job, and returns what the directory then records. The supervisor is in a
// session of its own, so a signal to the agent's process group does not reach
// it, and Start does not wait for it. It holds a lock for as long as it lives,
// from before Start returns. The socket is there when Start returns,
// so a client can connect at once.
//
// Starts on one directory take turns. One with the start id the directory
// already records starts nothing and returns what became of that program, also
// when it has ended or is lost. One with another start id is refused with
// ErrRunning while the recorded program runs, and takes the directory over
// once that has ended or is lost. It then needs a higher generation than the
// recorded one, or another boot, and gets ErrGeneration without. So a late repeat
// of an earlier start of the same boot runs nothing. Boot ids have no order: the
// caller must refuse a start for a boot that is not the current one.
func Start(dir string, job Job, argv []string) (State, error) {
	if len(argv) == 0 {
		return State{}, errors.New("termsup: no supervisor command line")
	}
	// The supervisor runs in /, where a relative dir is another directory.
	if !filepath.IsAbs(dir) {
		return State{}, errors.New("termsup: the directory is not an absolute path")
	}
	if err := job.validate(); err != nil {
		return State{}, err
	}
	blob, err := encodeJob(job)
	if err != nil {
		return State{}, err
	}
	st, pipe, err := launch(dir, job, argv)
	if err != nil || pipe == nil {
		return st, err
	}
	// The lock is released by now, so a supervisor that is slow to read its job
	// does not hold up another Start.
	_, err = pipe.Write(blob)
	if cerr := pipe.Close(); err != nil || cerr != nil {
		return State{}, errors.New("termsup: cannot hand the job to the supervisor")
	}
	return st, nil
}

// launch does the part of Start that is under the directory's lock. The pipe
// is nil when the directory already records the start id.
func launch(dir string, job Job, argv []string) (_ State, _ *os.File, err error) {
	root, err := openDir(dir, true)
	if err != nil {
		return State{}, nil, err
	}
	defer root.Close()
	unlock, err := lockDir(root)
	if err != nil {
		return State{}, nil, err
	}
	defer unlock()
	last, err := inspect(root, dir)
	switch st := last; {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		// A state that cannot be read may be that of a program that runs.
		return State{}, nil, err
	case st.StartID == job.StartID:
		return st, nil, nil
	case st.active():
		return State{}, nil, ErrRunning
	case st.BootID == job.BootID && job.Generation <= st.Generation:
		return State{}, nil, ErrGeneration
	}

	ln, err := listen(root, dir)
	if err != nil {
		return State{}, nil, err
	}
	defer ln.Close()
	defer func() {
		if err != nil {
			_ = root.Remove(socketName)
		}
	}()
	lock, err := newLock(root, job.StartID)
	if err != nil {
		return State{}, nil, err
	}
	// Once the supervisor is launched it holds the lock through its own copy.
	defer lock.Close()
	defer func() {
		if err != nil {
			_ = root.Remove(lockName(job.StartID))
		}
	}()
	pr, pw, err := os.Pipe()
	if err != nil {
		return State{}, nil, err
	}
	defer pr.Close()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = "/"
	cmd.Env = execsup.LaunchEnv(os.Environ(), job.Env)
	cmd.Stdin = pr
	cmd.ExtraFiles = []*os.File{ln, lock}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		pw.Close()
		return State{}, nil, fmt.Errorf("termsup: cannot start the supervisor: %w", err)
	}
	// Reaped, or its zombie stays for as long as this process runs.
	go func() { _ = cmd.Wait() }()
	// Recorded before the job is sent, so before the program can start.
	st := State{Session: job.Session, BootID: job.BootID, Generation: job.Generation, StartID: job.StartID,
		PID: cmd.Process.Pid, Status: Starting}
	if err := writeState(dir, st); err != nil {
		_ = cmd.Process.Kill()
		pw.Close()
		return State{}, nil, err
	}
	// The state does not name it any more.
	if last.StartID != "" {
		_ = root.Remove(lockName(last.StartID))
	}
	return st, pw, nil
}

// listen binds the socket of dir, 0600, and returns it as a file to hand to the
// supervisor. A socket already there is that of a program that has ended, and
// is replaced. Anything else at its name was put there, and is refused.
func listen(root *os.Root, dir string) (*os.File, error) {
	path := filepath.Join(dir, socketName)
	if len(path) > brigsock.MaxPath {
		return nil, fmt.Errorf("termsup: the socket path has %d bytes, and this system takes %d", len(path), brigsock.MaxPath)
	}
	if fi, err := root.Lstat(socketName); err == nil {
		if fi.Mode().Type() != fs.ModeSocket {
			return nil, errNotSocket
		}
		if err := root.Remove(socketName); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	// Closed here, it stays for the supervisor.
	ln.SetUnlinkOnClose(false)
	defer ln.Close()
	// Until this line the mode is the umask's. Nobody else can reach the socket
	// meanwhile, as the directory is 0700.
	if err := root.Chmod(socketName, 0o600); err != nil {
		_ = root.Remove(socketName)
		return nil, err
	}
	return ln.File()
}

var errNotSocket = errors.New("termsup: something that is not a socket is at the socket's path")
