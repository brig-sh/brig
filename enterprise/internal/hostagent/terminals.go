// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
)

// terminalWatchEvery is how often the agent looks whether a terminal changed,
// so that a report goes at once and not at the next tick.
const terminalWatchEvery = 500 * time.Millisecond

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
	// Epoch and Writer are of the last attachment that was let type. They are
	// here before it is, so that an agent that starts again does not take an
	// earlier writer's grant once more.
	Epoch  uint64 `json:"epoch,omitempty"`
	Writer string `json:"writer,omitempty"`
	// Size is the last one that a browser gave the program, or nil.
	Size *terminalSize `json:"size,omitempty"`
	// Closed is a session whose credentials were revoked while its sandbox went
	// on. It has no terminal connection until the next start is accepted.
	Closed bool `json:"closed,omitempty"`
}

// terminalSize is a size of the terminal of a generation.
type terminalSize struct {
	Generation int64 `json:"generation"`
	Cols       int64 `json:"cols"`
	Rows       int64 `json:"rows"`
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
	// Failed is a start whose program never ran, as far as this host knows. A
	// supervisor that died after it started the runtime's client and before it
	// recorded that leaves the same state as one that started nothing, so the
	// program of a start marked so may have run.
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
// host, one for each boot. The command loop, the stopper and the report share
// it. It takes none of the command loop's locks, as a stop at the stop time
// must not wait for them.
type terminals struct {
	// dir is absolute, as a supervisor runs in /. It is not below the
	// directory of a connector: the path of a socket has room for about a
	// hundred bytes, and a boot id tells the directories apart by itself.
	dir  string
	logf func(string, ...any)
	// wake has a value once a terminal changed since the last report.
	wake chan struct{}
	// links are the terminal connections of the programs, or nil.
	links *terminalLinks
	// signIns has the state of the native sign-ins, on a host that announces
	// them, and is nil on any other. It is set before the first report.
	signIns *signIns

	mu sync.Mutex
	// launching are the starts in progress, by boot id: from before their
	// record is on disk until their supervisor is, or they have failed.
	launching map[string]*terminalLaunch
	// checking are the starts whose guest is being asked, before they are in
	// launching. The sandbox is not locked then, so there can be several of a
	// boot.
	checking map[*terminalCheck]struct{}
	// preparing ends each workspace_prepare in progress, by boot id.
	preparing map[string]context.CancelCauseFunc
	// refused is set once the deployment refused this host.
	refused bool
}

// terminalLaunch is a start in progress. ended is set by an end that came during
// it, which may have found no supervisor to signal yet.
type terminalLaunch struct {
	start string
	ended bool
}

// terminalCheck is a start of boot whose guest is being asked. ended is set by
// an end that came since.
type terminalCheck struct {
	boot  string
	ended bool
}

func newTerminals(stateDir string, logf func(string, ...any)) *terminals {
	dir := filepath.Join(stateDir, hostlease.HostDirName, "terminal")
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	return &terminals{dir: dir, logf: logf, wake: make(chan struct{}, 1), launching: map[string]*terminalLaunch{},
		checking: map[*terminalCheck]struct{}{}, preparing: map[string]context.CancelCauseFunc{}}
}

// path is the termsup directory of a boot. The boot id is the host's own, from
// its record.
func (t *terminals) path(boot string) string { return filepath.Join(t.dir, boot) }

// changed has the next report go at once.
func (t *terminals) changed() {
	select {
	case t.wake <- struct{}{}:
	default:
	}
}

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
	t.links.allow(boot)
	t.changed()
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
			t.changed()
		}
}

// check notes that the guest of boot is asked about a start that is not in
// progress yet. The caller holds the lock of the sandbox, and lets go of it
// after. ended says whether an end came since. It goes on to say so until done,
// so that no end is missed between the answer and begin.
func (t *terminals) check(boot string) (ended func() bool, done func()) {
	c := &terminalCheck{boot: boot}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.checking[c] = struct{}{}
	return func() bool {
			t.mu.Lock()
			defer t.mu.Unlock()
			return c.ended || t.refused
		}, func() {
			t.mu.Lock()
			defer t.mu.Unlock()
			delete(t.checking, c)
		}
}

// launches reports whether the start of boot is in progress.
func (t *terminals) launches(boot, start string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	l := t.launching[boot]
	return l != nil && l.start == start
}

// starting reports whether any start of boot is in progress.
func (t *terminals) starting(boot string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.launching[boot] != nil
}

// prepare notes a workspace_prepare of boot as in progress. ctx ends, with
// errPrepareEnded as its cause, once something stops the sandbox, which waits for
// nothing. The caller holds the lock of the sandbox and has seen that none is in
// progress. done ends the note, after the outcome is on disk.
func (t *terminals) prepare(parent context.Context, boot string) (ctx context.Context, done func()) {
	ctx, end := context.WithCancelCause(parent)
	t.mu.Lock()
	defer t.mu.Unlock()
	t.preparing[boot] = end
	if t.refused {
		end(errPrepareEnded)
	}
	return ctx, func() {
		t.mu.Lock()
		defer t.mu.Unlock()
		delete(t.preparing, boot)
		end(nil)
	}
}

// prepares reports whether a workspace_prepare of boot is in progress.
func (t *terminals) prepares(boot string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.preparing[boot] != nil
}

// endBoot is end for a boot that is over, with the terminal connection of it and
// the prepare of its workspace. Those are not waited for either.
func (t *terminals) endBoot(boot string) {
	t.mu.Lock()
	if end := t.preparing[boot]; end != nil {
		end(errPrepareEnded)
	}
	t.mu.Unlock()
	t.links.end(boot)
	t.end(boot)
}

// end tells the program of boot to end, and does not wait for it: the caller
// stops the sandbox next, and must be as fast as for one without a terminal. An
// end that comes while a start is in progress, or while its guest is asked, ends
// that one too.
func (t *terminals) end(boot string) {
	t.mu.Lock()
	if l := t.launching[boot]; l != nil {
		l.ended = true
	}
	for c := range t.checking {
		if c.boot == boot {
			c.ended = true
		}
	}
	t.mu.Unlock()
	if err := termsup.Stop(t.path(boot)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.logf("could not end the interactive program of boot %s: %s", boot, cleanReason(err))
	}
}

// endAll ends every program of connector, and each that is started from now on:
// the deployment refused this host, and no agent is left to take a terminal_end.
//
// The directories are those of every connector of this host, and the programs of
// another one are its own deployment's to end. So it ends each program that no
// record of another connector names. That takes in one whose record is gone or
// cannot be read, which nobody else would end. When a record of another
// connector cannot be read, any program could be that one's, and only those that
// connector's own records name are ended, with the starts in progress.
func (t *terminals) endAll(stateDir, connector string) {
	t.mu.Lock()
	t.refused = true
	boots := slices.Collect(maps.Keys(t.launching))
	for _, end := range t.preparing {
		end(errPrepareEnded)
	}
	t.mu.Unlock()
	t.links.endAll()
	// Before the records: a start writes its record first.
	found, err := t.boots()
	if err != nil {
		t.logf("could not read the interactive programs to end: %s", cleanReason(err))
	}
	others, err := recordedBoots(stateDir, connector)
	if err == nil {
		boots = append(boots, slices.DeleteFunc(found, func(boot string) bool { return others[boot] })...)
	} else {
		t.logf("could not tell every interactive program of another deployment, so only those in this one's sandbox records are ended: %s", cleanReason(err))
		own, err := newSandboxRecords(stateDir, connector).boots()
		if err != nil {
			t.logf("could not read every sandbox record for the interactive programs to end: %s", cleanReason(err))
		}
		boots = slices.AppendSeq(boots, maps.Keys(own))
	}
	slices.Sort(boots)
	for _, boot := range slices.Compact(boots) {
		t.end(boot)
	}
}

// boots are the boot ids that have a directory, of every connector of this host.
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

// watch notes a change of any program until ctx ends.
func (t *terminals) watch(ctx context.Context) {
	tick := time.NewTicker(terminalWatchEvery)
	defer tick.Stop()
	var last map[string]termsup.State
	for {
		// What cannot be read is no change: the next look, or the next report,
		// tells.
		if boots, err := t.boots(); err == nil {
			now := map[string]termsup.State{}
			for _, boot := range boots {
				if st, err := termsup.Inspect(t.path(boot)); err == nil {
					now[boot] = st
				} else if st, ok := last[boot]; ok && !errors.Is(err, fs.ErrNotExist) {
					now[boot] = st
				}
			}
			if last != nil && !maps.Equal(last, now) {
				t.changed()
			}
			last = now
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// report is where the interactive program of the sandbox stands, for its entry
// in the report, or nil when its boot at booted has none. An error says nothing
// of it.
func (t *terminals) report(records sandboxRecords, sandbox string, booted time.Time) (*controlroom.SandboxTerminal, error) {
	// A later start can take the place of the last one between the looks below.
	for again := false; ; again = true {
		rec, ok, err := records.read(sandbox)
		if err != nil {
			return nil, err
		}
		s := rec.Terminal.last()
		if !ok || s == nil || !rec.BootedAt.Equal(booted) {
			return nil, nil
		}
		out := &controlroom.SandboxTerminal{Session: rec.Terminal.Session, BootID: rec.BootID, Generation: s.Generation}
		stand, st, err := t.look(records, rec, *s)
		if s.native() && t.signIns != nil {
			out.SignIn = controlroom.SignInUnknown
			if stand == startRecorded && st.Status == termsup.Running {
				out.SignIn = t.signIns.state(rec.BootID, s.Start)
			}
		}
		switch {
		case err != nil:
			return nil, err
		case stand == startRecorded:
			fillTerminal(out, st)
		case stand == startLaunching:
			out.State = controlroom.TerminalStarting
		case stand == startNever:
			out.State, out.ExitKind = controlroom.TerminalExited, controlroom.TerminalNotStarted
		case stand == startReplaced && !again:
			continue
		default:
			out.State = controlroom.TerminalLost
		}
		return out, nil
	}
}

// fillTerminal puts st in out in the words of the report.
func fillTerminal(out *controlroom.SandboxTerminal, st termsup.State) {
	switch st.Status {
	case termsup.Starting:
		out.State = controlroom.TerminalStarting
	case termsup.Running:
		out.State = controlroom.TerminalRunning
	case termsup.Exited:
		out.State = controlroom.TerminalExited
		switch st.ExitKind {
		case termsup.ByExit:
			out.ExitKind, out.ExitCode = controlroom.TerminalByExit, &st.ExitCode
		case termsup.BySignal:
			out.ExitKind, out.ExitCode = controlroom.TerminalBySignal, &st.ExitCode
		default:
			out.ExitKind = controlroom.TerminalNotStarted
		}
	default:
		// Lost has neither a kind nor a code: nobody knows how it ended.
		out.State = controlroom.TerminalLost
	}
}

// startStand is where an accepted start stands.
type startStand int

const (
	// startUnknown is a start of which nothing is left: the record of the
	// sandbox is gone, and so is the state of the program.
	startUnknown startStand = iota
	// startNever is a start whose program never ran.
	startNever
	// startLaunching is a start in progress that has no supervisor yet.
	startLaunching
	// startRecorded is a start that termsup has a state of.
	startRecorded
	// startReplaced is a start that made a program, which a later start took the
	// directory of since.
	startReplaced
)

// look says where the start s of rec stands. The answer to a start, the answer
// to an end and the report all go by it, so that they agree on a generation that
// never started. The state is termsup's and is only set with startRecorded.
//
// A start that has a record, is not in progress and has no state never started:
// its agent died before it launched the supervisor, as termsup writes the state
// before the supervisor gets its job. A supervisor that died with Began false is
// another matter. It may have started the program and died before it recorded
// that, so it is not startNever. The start is then answered start_failed, as the
// host cannot show a program, the end end_unconfirmed, and the report says lost.
func (t *terminals) look(records sandboxRecords, rec sandboxRecord, s terminalStart) (startStand, termsup.State, error) {
	for again := false; ; again = true {
		now, ok, err := records.read(rec.Sandbox)
		if err != nil {
			return startUnknown, termsup.State{}, err
		}
		// A remove can have deleted the record, or a create written another one.
		found := now.Terminal.find(s.Start)
		if ok = ok && now.BootID == rec.BootID && found != nil; ok {
			s = *found
		}
		switch {
		case s.Failed:
			return startNever, termsup.State{}, nil
		case ok && s.Generation < now.Terminal.Generation:
			return startReplaced, termsup.State{}, nil
		}
		// Asked first: once a launch is over, termsup has its state.
		launching := t.launches(rec.BootID, s.Start)
		st, there, err := t.stateOf(rec.BootID, s)
		switch {
		case err != nil:
			return startUnknown, termsup.State{}, err
		case there && st.Status == termsup.Exited && st.ExitKind == termsup.NotStarted:
			return startNever, termsup.State{}, nil
		case there:
			return startRecorded, st, nil
		case launching:
			return startLaunching, termsup.State{}, nil
		case !again:
			// The launch can have failed, or a later start taken its place, since
			// the record was read.
		case ok:
			return startNever, termsup.State{}, nil
		default:
			return startUnknown, termsup.State{}, nil
		}
	}
}

// prune deletes the directory of each boot that no record of this host names any
// more, once its supervisor is gone. It holds the state of a program, which is
// only of use while its sandbox can be asked about. A program that still runs
// for such a boot is told to end: what took the record away ended it before, and
// no command can name it any more.
func (t *terminals) prune(stateDir string) error {
	// Before the records: a start writes its record first.
	boots, err := t.boots()
	if err != nil || len(boots) == 0 {
		return err
	}
	named, err := recordedBoots(stateDir, "")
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
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if st.Status == termsup.Starting || st.Status == termsup.Running {
			t.end(boot)
			continue
		}
		errs = append(errs, root.RemoveAll(boot))
	}
	return errors.Join(errs...)
}

// recordedBoots are the boot ids in the sandbox records of every connector of
// this host but except, or of every one when that is "". A record that cannot be
// read is an error, as it can name any.
func recordedBoots(stateDir, except string) (map[string]bool, error) {
	conns, err := os.ReadDir(filepath.Join(stateDir, hostlease.HostDirName))
	if err != nil {
		return nil, err
	}
	named := map[string]bool{}
	for _, conn := range conns {
		id, ok := strings.CutPrefix(conn.Name(), "managed-")
		if !ok || !conn.IsDir() || id == except {
			continue
		}
		boots, err := newSandboxRecords(stateDir, id).boots()
		if err != nil {
			return nil, err
		}
		maps.Copy(named, boots)
	}
	return named, nil
}

// boots are the boot ids of the interactive sandboxes in the records. With an
// error, they are those of the records that could be read.
func (s sandboxRecords) boots() (map[string]bool, error) {
	files, err := os.ReadDir(s.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	named, errs := map[string]bool{}, []error{err}
	for _, f := range files {
		sandbox, ok := strings.CutSuffix(f.Name(), ".json")
		if !ok {
			continue
		}
		rec, ok, err := s.read(sandbox)
		if err != nil {
			errs = append(errs, fmt.Errorf("the record of %s: %w", sandbox, err))
		}
		if ok && rec.interactive() {
			named[rec.BootID] = true
		}
	}
	return named, errors.Join(errs...)
}
