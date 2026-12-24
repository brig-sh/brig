// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The states of a managed command in its journal.
const (
	// managedAccepted is written, and synced, before the agent acts. A line
	// in this state with no done line after it is a command the agent died
	// while acting on.
	managedAccepted = "accepted"
	// managedDone holds the whole result the agent posted.
	managedDone = "done"
)

// managedKeep is how long a journal line is kept past the command's
// not_after. The Control Room sends the same statement again until it has an
// answer, after not_after too, and the line is what answers it unchanged.
const managedKeep = 24 * time.Hour

// unansweredKeep is how long the accepted line of a create with no done line
// is kept past its not_after. The agent died during it or had no lease for it,
// and what it booted may still be there. The line is what sends a late
// redelivery to reconcileCreate: with it gone, the create is a new one that
// has expired, and its sandbox and record would stay.
//
// The lines of a create done only after its not_after are kept as long. The
// answer may have been lost, and by managedKeep the next prune could drop them
// at once: a create confirmed late would then be answered expired when it is
// delivered again, while its sandbox runs.
//
// The done line of a confirmed remove is kept at least as long too: it is what
// keeps such a create, delivered again and still valid, from booting the
// sandbox after the Control Room was told that it is gone. See removedSince and
// keepFor.
const unansweredKeep = 30 * 24 * time.Hour

// managedOpenKeep is how long the lines of an exec with no done line are
// kept past the time it was accepted, or past its not_after when that is
// later. The agent may be down for days after the exec ended, or after a
// reboot took its supervisor, and the line is what stops the redelivery from
// being taken as a new command.
const managedOpenKeep = 30 * 24 * time.Hour

// managedEntry is one line of a managed host's command journal. It never
// holds a command's env: the values are secrets, and nothing of them is
// written anywhere.
type managedEntry struct {
	Time     time.Time      `json:"time"`
	ID       string         `json:"id"`
	State    string         `json:"state"`
	Kind     string         `json:"kind"`
	Sandbox  string         `json:"sandbox"`
	Nonce    string         `json:"nonce"`
	NotAfter time.Time      `json:"not_after"`
	Result   *managedResult `json:"result,omitempty"`
}

// confirmedRemove reports whether e is the done line of a remove that was
// confirmed.
func (e managedEntry) confirmedRemove() bool {
	return e.Kind == hoststmt.ManagedRemove && e.State == managedDone && e.Result != nil && e.Result.Confirmed
}

// managedJournal is the replay guard of a managed host's commands. The
// Control Room keeps no nonce for them and CheckManaged keeps none either:
// the journal is what stops a command from running twice. It lives at
// <state>/host/managed-<connector>/commands.jsonl, 0600 in a 0700 directory,
// and is read and written under the same rules as every host file, so a
// link planted at its path is refused. Beside it, exec/<command id>/ holds
// what the supervisor of each exec records.
type managedJournal struct {
	dir string
	// scan reads the journal's lines: hostlease.ScanLines, but for a test of a
	// read that fails.
	scan func(path string, from int64, fn func(line []byte) bool) (int64, error)

	// mu orders appends against the scan and the prune; the agent handles
	// commands from more than one goroutine.
	mu sync.Mutex
}

func newManagedJournal(stateDir, connector string) *managedJournal {
	return &managedJournal{dir: filepath.Join(stateDir, hostlease.HostDirName, "managed-"+connector), scan: hostlease.ScanLines}
}

// pathSafeID reports whether a connector id can name a directory: letters,
// digits, dashes, underscores and dots, not starting with a dot. The id
// comes from the enrollment, and a managed command's connector must be a
// UUID, so this only refuses a record that could not take one anyway.
func pathSafeID(s string) bool {
	if s == "" || s[0] == '.' || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// append writes each of es as one line and syncs them to disk before it
// returns: an accepted line that was not on disk when the agent acted would
// let a restart act again. The lines go in one write, so lines that belong
// together, as the accepted and the done line of a create that never ran, are
// not split by a crash between two appends.
//
// A journal cut short in its last line, as by a full disk or a power loss,
// gets a newline first. Written onto the fragment, a line would not parse and
// would be lost, and a lost done line lets the command run again.
func (j *managedJournal) append(es ...managedEntry) error {
	var line []byte
	for i, e := range es {
		b, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if i > 0 {
			line = append(line, '\n')
		}
		line = append(line, b...)
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := hoststmt.EnsureDir(j.dir); err != nil {
		return err
	}
	f, err := hoststmt.OpenAppend(j.dir, CommandsJournalName)
	if err != nil {
		return err
	}
	cut, err := j.endsMidLine()
	if err != nil {
		f.Close()
		return err
	}
	if cut {
		line = append([]byte{'\n'}, line...)
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// endsMidLine reports whether the journal is not empty and its last byte is
// not a newline. The caller holds mu and has made sure the journal exists.
func (j *managedJournal) endsMidLine() (bool, error) {
	f, err := hoststmt.OpenRead(j.dir, CommandsJournalName)
	if err != nil {
		return false, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return false, err
	}
	var last [1]byte
	if _, err := f.ReadAt(last[:], fi.Size()-1); err != nil {
		return false, err
	}
	return last[0] != '\n', nil
}

// find returns the last line for id. ok is false when the journal holds none.
// A journal that cannot be read, or only in part, is an error, not an absence:
// taken as absent, a command the agent already acted on would be acted on again.
func (j *managedJournal) find(id string) (e managedEntry, ok bool, err error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	_, err = j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		if json.Unmarshal(b, &line) == nil && line.ID == id {
			e, ok = line, true
		}
		return true
	})
	return e, ok, err
}

// removedSince reports whether the journal holds a remove of sandbox that was
// confirmed at or after since. A journal that cannot be read is an error, as
// for find: taken as holding none, a sandbox that was removed would be booted
// again.
func (j *managedJournal) removedSince(sandbox string, since time.Time) (bool, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	found := false
	_, err := j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		found = json.Unmarshal(b, &line) == nil && line.Sandbox == sandbox && line.confirmedRemove() && !line.Time.Before(since)
		return !found
	})
	return found, err
}

// execDirName is the directory beside the journal that holds the directory of
// each exec, named by its command id.
const execDirName = "exec"

// execDir is the directory the supervisor of the exec id keeps its state in.
func (j *managedJournal) execDir(id string) string { return filepath.Join(j.dir, execDirName, id) }

// openExecs returns the ids of the execs of sandbox, or of every sandbox when
// it is "", that were accepted and are not done. It reads the journal and not
// the agent's memory, so it finds one an earlier agent started, before the
// deployment delivers it again.
func (j *managedJournal) openExecs(sandbox string) ([]string, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	open := map[string]bool{}
	_, err := j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		if json.Unmarshal(b, &line) != nil || !isExecLine(line) || (sandbox != "" && line.Sandbox != sandbox) {
			return true
		}
		if line.State == managedAccepted {
			open[line.ID] = true
		} else {
			delete(open, line.ID)
		}
		return true
	})
	return slices.Sorted(maps.Keys(open)), err
}

// prune drops each line past its keep time, by rewriting the journal
// atomically, and with the lines of an exec its directory. A create accepted
// and never done, or done only after its not_after, and a confirmed remove are
// kept unansweredKeep past their not_after, and the remove for longer while a
// create of its sandbox has no answer: see keepFor. The agent calls it when the
// command loop starts and then hourly. A journal it could not read to its end
// is left as it is: rewritten, it would lose the lines after the failure.
func (j *managedJournal) prune(now time.Time) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	// The done line comes after the accepted one, so the journal is read once
	// for what is done, and when, and for the creates that are not, before a
	// line is judged.
	done := map[string]time.Time{}
	open := map[string]managedEntry{}
	if _, err := j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		switch {
		case json.Unmarshal(b, &line) != nil:
		case line.State == managedDone:
			done[line.ID] = line.Time
			delete(open, line.ID)
		case line.Kind == hoststmt.ManagedCreate:
			open[line.ID] = line
		}
		return true
	}); err != nil {
		return err
	}
	// The latest not_after of the unanswered creates of each sandbox.
	openUntil := map[string]time.Time{}
	for _, line := range open {
		if line.NotAfter.After(openUntil[line.Sandbox]) {
			openUntil[line.Sandbox] = line.NotAfter
		}
	}
	// The execs past their keep time. Judged once each, by the last line, so
	// all lines of an exec are kept or dropped together with its directory.
	gone := map[string]bool{}
	last, err := j.lastExecLines()
	if err != nil {
		return err
	}
	for id, line := range last {
		gone[id] = j.execPastKeep(line, now)
	}
	var kept bytes.Buffer
	dropped := 0
	_, err = j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		// A line that does not parse names no command, so no guard is lost
		// with it.
		drop := json.Unmarshal(b, &line) != nil
		if !drop && isExecLine(line) {
			drop = gone[line.ID]
		} else if !drop {
			doneAt, isDone := done[line.ID]
			from := line.NotAfter
			if until := openUntil[line.Sandbox]; line.confirmedRemove() && until.After(from) {
				from = until
			}
			drop = !now.Before(from.Add(keepFor(line, doneAt, isDone)))
		}
		if drop {
			dropped++
			return true
		}
		kept.Write(b)
		kept.WriteByte('\n')
		return true
	})
	if err != nil || dropped == 0 {
		return err
	}
	// Before the lines: a directory left with no line would never be found
	// again, while a line left with no directory is dropped by the next prune.
	if err := j.removeExecDirs(gone); err != nil {
		return err
	}
	return hoststmt.WriteFile(j.dir, CommandsJournalName, kept.Bytes())
}

// keepFor is how long line is kept past its command's not_after. done is
// whether the journal holds a done line for the command, and doneAt the time
// of that line. A create done after its not_after is told by that time alone,
// so one that was already expired when it first came is kept as long too,
// which costs a line and changes no answer.
//
// For a confirmed remove, prune counts from the not_after of an unanswered
// create of the same sandbox when that is later than the remove's own. A
// create's validity has no upper bound, so one accepted before the remove can
// outlive it by any time, and the remove is all that keeps it from booting
// when it is delivered again. The two then go in the same prune. A create that
// is done is answered from its own line and needs no remove.
func keepFor(line managedEntry, doneAt time.Time, done bool) time.Duration {
	if line.Kind == hoststmt.ManagedCreate && (!done || doneAt.After(line.NotAfter)) {
		return unansweredKeep
	}
	if line.confirmedRemove() {
		return unansweredKeep
	}
	return managedKeep
}

// isExecLine reports whether line is one of an exec whose id can name its
// directory.
func isExecLine(line managedEntry) bool {
	return line.Kind == hoststmt.ManagedExec && pathSafeID(line.ID)
}

// lastExecLines returns the last line of each exec, by id, without its
// result. The caller holds mu.
func (j *managedJournal) lastExecLines() (map[string]managedEntry, error) {
	last := map[string]managedEntry{}
	_, err := j.scan(j.path(), 0, func(b []byte) bool {
		var line managedEntry
		if json.Unmarshal(b, &line) == nil && isExecLine(line) {
			line.Result = nil
			last[line.ID] = line
		}
		return true
	})
	return last, err
}

// execPastKeep reports whether the exec whose last line is last is past its
// keep time. Its lines are what stop a redelivery from being taken as a new
// command, and they stay while its supervisor runs, however long that is.
//
// One that was answered is kept managedKeep past its answer, or past its
// not_after when that is later: an answer lost on its way can be sent again.
// One that was not is kept managedOpenKeep past the time it was accepted, or
// past its not_after when that is later. A command's lifetime has no cap, and
// until its not_after a redelivery that no line answers would run it again.
// Its end is no guide: a supervisor that a reboot took recorded none.
func (j *managedJournal) execPastKeep(last managedEntry, now time.Time) bool {
	st, err := execsup.Inspect(j.execDir(last.ID))
	if st.Status == execsup.Running || (err != nil && !errors.Is(err, fs.ErrNotExist)) {
		// A directory that cannot be read may be a running one's.
		return false
	}
	end, keep := last.NotAfter, managedKeep
	if last.Time.After(end) {
		end = last.Time
	}
	if last.State != managedDone {
		keep = managedOpenKeep
	}
	return !now.Before(end.Add(keep))
}

// removeExecDirs deletes the directory of each exec in execs that is true. It
// goes through a root, so a link planted on the way is not followed out of
// the journal's directory.
func (j *managedJournal) removeExecDirs(execs map[string]bool) error {
	root, err := os.OpenRoot(j.dir)
	if err != nil {
		return err
	}
	defer root.Close()
	for id, gone := range execs {
		if gone {
			if err := root.RemoveAll(filepath.Join(execDirName, id)); err != nil {
				return err
			}
		}
	}
	return nil
}

func (j *managedJournal) path() string { return filepath.Join(j.dir, CommandsJournalName) }

// errJournal is a journal that could not be read or written: the command is
// not acted on, since nothing would stop it from being acted on twice.
var errJournal = errors.New("the command journal could not be read or written, so the command was not acted on")
