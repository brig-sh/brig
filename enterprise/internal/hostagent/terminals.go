// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
)

// maxTerminalStarts bounds the starts a sandbox record keeps to answer a repeat
// from. The repeat of one dropped since is refused for its generation, so it
// still starts nothing.
const maxTerminalStarts = 100

// terminalRecord is the interactive session of a boot, in its sandboxRecord. It
// is on disk before a program is started, and changes only under the lock of the
// sandbox.
type terminalRecord struct {
	Session string `json:"session"`
	// Generation is the last one used up.
	Generation int64 `json:"generation"`
	// Starts are the starts accepted, the last one last.
	Starts []terminalStart `json:"starts"`
}

// terminalStart is one accepted start and its args. It holds no command line and
// no value of the environment.
type terminalStart struct {
	Start      string `json:"start"`
	Generation int64  `json:"generation"`
	Cols       int64  `json:"cols"`
	Rows       int64  `json:"rows"`
	Workspace  string `json:"workspace"`
	Auth       string `json:"auth"`
	// Failed is a start whose program never ran.
	Failed bool `json:"failed,omitempty"`
}

// last is the last accepted start, or nil when there is none.
func (t *terminalRecord) last() *terminalStart {
	if t == nil || len(t.Starts) == 0 {
		return nil
	}
	return &t.Starts[len(t.Starts)-1]
}

// find is the accepted start of the id, or nil.
func (t *terminalRecord) find(start string) *terminalStart {
	if t == nil {
		return nil
	}
	if i := slices.IndexFunc(t.Starts, func(s terminalStart) bool { return s.Start == start }); i >= 0 {
		return &t.Starts[i]
	}
	return nil
}

// terminals are the termsup directories of the interactive programs of this
// host, one for each boot. The command loop and the stopper share it. It takes
// none of the command loop's locks, as a stop at the stop time must not wait for
// them.
type terminals struct {
	// dir is absolute, as a supervisor runs in /. It is not below the
	// directory of a connector: the path of a socket has room for about a
	// hundred bytes, and a boot id tells the directories apart by itself.
	dir  string
	logf func(string, ...any)

	mu sync.Mutex
	// launching are the starts in progress, by boot id: from before their
	// record is on disk until their supervisor is, or they have failed.
	launching map[string]*terminalLaunch
	// refused is set once the deployment refused this host.
	refused bool
}

// terminalLaunch is a start in progress. ended is set by an end that came during
// it, which may have found no supervisor to signal yet.
type terminalLaunch struct {
	start string
	ended bool
}

func newTerminals(stateDir string, logf func(string, ...any)) *terminals {
	dir := filepath.Join(stateDir, hostlease.HostDirName, "terminal")
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return &terminals{dir: dir, logf: logf, launching: map[string]*terminalLaunch{}}
}

// path is the termsup directory of a boot. The boot id is the host's own, from
// its record.
func (t *terminals) path(boot string) string { return filepath.Join(t.dir, boot) }

// begin notes a start of boot as in progress. The caller holds the lock of the
// sandbox and has seen that none is, so there is one at a time. It lets go of
// the lock for the launch, so that a kill does not wait for the runtime to
// answer the start: ended says whether an end came since, which the caller asks
// both before and after it launches the supervisor. done ends the note, after a
// failure is on disk.
func (t *terminals) begin(boot, start string) (ended func() bool, done func()) {
	l := &terminalLaunch{start: start}
	t.mu.Lock()
	t.launching[boot] = l
	t.mu.Unlock()
	return func() bool {
			t.mu.Lock()
			defer t.mu.Unlock()
			return l.ended || t.refused
		}, func() {
			t.mu.Lock()
			if t.launching[boot] == l {
				delete(t.launching, boot)
			}
			t.mu.Unlock()
		}
}

// launches reports whether the start of boot is in progress.
func (t *terminals) launches(boot, start string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.launching[boot]
	return l != nil && l.start == start
}

// end tells the program of boot to end, and does not wait for it: the caller
// stops the sandbox next, and must be as fast as for one without a terminal. An
// end that comes while a start is in progress ends that one too.
func (t *terminals) end(boot string) {
	t.mu.Lock()
	if l := t.launching[boot]; l != nil {
		l.ended = true
	}
	t.mu.Unlock()
	if err := termsup.Stop(t.path(boot)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.logf("could not end the interactive program of boot %s: %s", boot, cleanReason(err))
	}
}

// endAll ends every program, and each that is started from now on: the
// deployment refused this host, and no agent is left to take a terminal_end.
func (t *terminals) endAll() {
	t.mu.Lock()
	t.refused = true
	t.mu.Unlock()
	boots, err := t.boots()
	if err != nil {
		t.logf("could not read the interactive programs to end: %s", cleanReason(err))
	}
	for _, boot := range boots {
		t.end(boot)
	}
}

// boots are the boot ids that have a directory.
func (t *terminals) boots() ([]string, error) {
	entries, err := os.ReadDir(t.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	var boots []string
	for _, e := range entries {
		boots = append(boots, e.Name())
	}
	return boots, err
}

// stateOf is what termsup says of a start of boot. there is false when its
// directory holds no state of that start: it is not launched yet, never was, or
// a later one took its place.
func (t *terminals) stateOf(boot string, s terminalStart) (st termsup.State, there bool, err error) {
	st, err = termsup.Inspect(t.path(boot))
	if errors.Is(err, fs.ErrNotExist) {
		return termsup.State{}, false, nil
	}
	return st, err == nil && st.StartID == s.Start, err
}

// prune deletes the directory of each boot that no record of this host names any
// more, once its supervisor is gone. It holds the state of a program, which is
// only of use while its sandbox can be asked about.
func (t *terminals) prune(stateDir string) error {
	// Before the records: a start writes its record first.
	boots, err := t.boots()
	if err != nil || len(boots) == 0 {
		return err
	}
	named, err := recordedBoots(stateDir)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(t.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	var errs []error
	for _, boot := range boots {
		if named[boot] {
			continue
		}
		st, err := termsup.Inspect(t.path(boot))
		if err != nil && !errors.Is(err, fs.ErrNotExist) || st.Status == termsup.Starting || st.Status == termsup.Running {
			continue
		}
		errs = append(errs, root.RemoveAll(boot))
	}
	return errors.Join(errs...)
}

// recordedBoots are the boot ids in the sandbox records of every connector of
// this host. A record that cannot be read is an error, as it can name any.
func recordedBoots(stateDir string) (map[string]bool, error) {
	conns, err := os.ReadDir(filepath.Join(stateDir, hostlease.HostDirName))
	if err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, conn := range conns {
		id, ok := strings.CutPrefix(conn.Name(), "managed-")
		if !ok || !conn.IsDir() {
			continue
		}
		records := newSandboxRecords(stateDir, id)
		files, err := os.ReadDir(records.dir)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			sandbox, ok := strings.CutSuffix(f.Name(), ".json")
			if !ok {
				continue
			}
			rec, ok, err := records.read(sandbox)
			if err != nil {
				return nil, fmt.Errorf("the record of %s: %w", sandbox, err)
			}
			if ok && rec.interactive() {
				named[rec.BootID] = true
			}
		}
	}
	return named, nil
}
