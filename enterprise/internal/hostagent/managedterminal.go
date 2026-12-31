// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/enterprise/internal/termsup"
)

const (
	// maxTerminalInFlight bounds the terminal commands taken at once. It is apart
	// from maxManagedInFlight: a start or an end waits for its program, and slow
	// ones would hold back every stop, remove and create until a slot frees.
	maxTerminalInFlight = 8
	// terminalPollEvery is how often a start or an end that waits looks at its
	// program.
	terminalPollEvery = 100 * time.Millisecond
	// terminalReadTries is how many looks in a row may fail before the command
	// is no longer waited for.
	terminalReadTries = 30
	// terminalStartLimit is how long a supervisor may take to start its program.
	// It looks for the runtime first, for preStartLimit at most. One that takes
	// longer is told to end.
	terminalStartLimit = 3 * preStartLimit
	// terminalEndLimit is how long an end waits: the supervisor gives the
	// program up after the three graces.
	terminalEndLimit = termsup.HangUpGrace + termsup.TerminateGrace + termsup.KillGrace + 5*time.Second
)

// The failures of a terminal_start and a terminal_end.
const (
	failureWrongBoot         = "wrong_boot"
	failureNotInteractive    = "not_interactive"
	failureWrongSession      = "wrong_session"
	failureWrongGeneration   = "wrong_generation"
	failureStartConflict     = "start_conflict"
	failureWorkspaceNotReady = "workspace_not_ready"
	failureAuthNotIsolated   = "auth_not_isolated"
	failureStartFailed       = "start_failed"
	failureEndUnconfirmed    = "end_unconfirmed"
)

// claimsTerminal reports whether a statement says it is a terminal command. As
// claimsExec does, it reads a statement that is not verified yet, and decides
// only which bound the command counts against.
func claimsTerminal(stmt []byte) bool {
	if peekType(stmt) != hoststmt.ManagedCommandV1Type {
		return false
	}
	kind := peekManaged(stmt).Kind
	return kind == hoststmt.ManagedTerminalStart || kind == hoststmt.ManagedTerminalEnd
}

// terminalRefusal is why a terminal command is not confirmed: the word for the
// Control Room and a detail.
type terminalRefusal struct{ failure, detail string }

func (r *terminalRefusal) answer(record managedRecord) managedResult {
	record.Failure = r.failure
	return managedResult{Detail: r.detail, Result: record}
}

// terminalBoot reads the record that a terminal command is for, and refuses a
// boot that is not the current one. The host's record alone says which boot is
// current and whether it is interactive. This is where a start for an earlier
// boot is stopped: termsup has one directory for each boot, so it would find
// nothing there and start the program, and a boot id does not say which of two
// came first. An error is a record that cannot be read.
func (m *managedCommander) terminalBoot(cmd hoststmt.ManagedCommand, boot string) (sandboxRecord, *terminalRefusal, error) {
	rec, ok, err := m.records.read(cmd.Sandbox)
	switch {
	case err != nil:
		return rec, nil, err
	case !ok || rec.SandboxRef != cmd.SandboxRef:
		return rec, &terminalRefusal{failureWrongBoot, "this host did not create the sandbox " + cmd.SandboxRef + " for the deployment; nothing was done"}, nil
	case !rec.interactive():
		return rec, &terminalRefusal{failureNotInteractive, "a version 0 create made " + cmd.Sandbox + ", which holds no terminal; nothing was done"}, nil
	case rec.BootID != boot:
		return rec, &terminalRefusal{failureWrongBoot, "the command names another boot than the current one of " + cmd.Sandbox + "; nothing was done"}, nil
	case !rec.Started || !m.bootedBy(rec):
		// A person can have run the name since, and the program would then
		// start in their sandbox.
		return rec, &terminalRefusal{failureWrongBoot, "the sandbox under the name " + cmd.Sandbox + " is not the boot this agent created, by brig's boot records; nothing was done"}, nil
	}
	return rec, nil, nil
}

// madeStart reports whether cmd is a start that the record of the sandbox holds,
// from an earlier delivery. The caller holds the sandbox's lock.
func (m *managedCommander) madeStart(cmd hoststmt.ManagedCommand) (bool, error) {
	if m.terminals == nil {
		return false, nil
	}
	rec, ok, err := m.records.read(cmd.Sandbox)
	return ok && rec.BootID == cmd.TerminalStart.BootID && rec.Terminal.find(cmd.TerminalStart.Start) != nil, err
}

// startTerminal answers a terminal_start. The caller holds the sandbox's lock,
// and startTerminal calls unlock once the start is accepted and on disk, so that
// a stop or a kill waits neither for the launch nor for the program: it ends
// both, see terminals.end. answered is false when the command is
// left for its next delivery, which finds a start that was accepted in the
// record and does not start it again.
//
// It is the record that makes a start happen once, not the journal: the same
// start can come under another command id, and after the journal has forgotten
// the first.
func (m *managedCommander) startTerminal(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, unlock func()) (res managedResult, answered bool) {
	return m.startProgram(ctx, cmd, record, unlock, nil)
}

// guestWord is what was found without the lock about a native start.
type guestWord struct {
	// blocked is why nothing can start in the sandbox, or nil. Its guest gave no
	// word on where a sign-in goes then.
	blocked error
	// why is why a sign-in does not stay in the guest, "" when it does.
	why string
	// ended says whether an end came since the lock was let go.
	ended func() bool
}

// askGuest finds the word on a start in the sandbox of rec, which takes as long
// as the runtime and the guest do.
func (m *managedCommander) askGuest(ctx context.Context, cmd hoststmt.ManagedCommand, rec sandboxRecord, ended func() bool) *guestWord {
	w := &guestWord{blocked: m.startable(cmd, rec), ended: ended}
	if w.blocked != nil {
		return w
	}
	if w.why = m.checkGuest(ctx, rec); w.why == nativeNoAnswer {
		// A sandbox that stopped while it was asked says nothing of a sign-in. A
		// guest that did answer is refused for what it said.
		w.blocked = m.startable(cmd, rec)
	}
	return w
}

// startProgram is startTerminal. checked is nil until the guest was asked whether
// a native sign-in stays in it, which is done without the lock: all that comes
// before is then judged again.
func (m *managedCommander) startProgram(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, unlock func(), checked *guestWord) (res managedResult, answered bool) {
	a := cmd.TerminalStart
	rec, refusal, err := m.terminalBoot(cmd, a.BootID)
	if err != nil {
		return m.leaveTerminal(cmd, "the sandbox record could not be read", err)
	}
	if refusal != nil {
		return refusal.answer(record), true
	}
	want := terminalStart{Start: a.Start, Generation: a.Generation, Cols: a.Cols, Rows: a.Rows, Workspace: a.Workspace, Auth: a.Auth}
	t := rec.Terminal
	if s := t.find(a.Start); s != nil {
		had := *s
		had.Failed = false
		if had != want || t.Session != a.Session {
			return (&terminalRefusal{failureStartConflict, "the start id was used with other args; nothing was started"}).answer(record), true
		}
		unlock()
		return m.awaitStart(ctx, cmd, rec, *s, record)
	}
	if t != nil && t.Session != a.Session {
		// One session for each boot. It is a conflict, and not a wrong
		// generation: that word says that another generation could work, and
		// none ever does for a second session of this boot.
		return (&terminalRefusal{failureStartConflict, "the boot has another session, and holds one; nothing was started"}).answer(record), true
	}
	if t == nil {
		t = &terminalRecord{Session: a.Session}
	}
	running := false
	if last := t.last(); last != nil && !last.Failed {
		stand, st, err := m.terminals.look(m.records, rec, *last)
		if err != nil {
			// A program may run, and a second one must not start beside it.
			return m.leaveTerminal(cmd, "the state of the last program could not be read", err)
		}
		running = stand == startLaunching || stand == startRecorded && (st.Status == termsup.Starting || st.Status == termsup.Running)
		// This start takes the directory over, so what a repeat of the last one
		// is answered with is noted now.
		last.Failed = !running && !(stand == startRecorded && st.Began)
	}
	if running || a.Generation != t.Generation+1 {
		detail := fmt.Sprintf("the last generation is %d; nothing was started", t.Generation)
		if running {
			detail = fmt.Sprintf("the program of generation %d runs; nothing was started", t.Generation)
		}
		return (&terminalRefusal{failureWrongGeneration, detail}).answer(record), true
	}
	// The sign-in of an earlier start is in the guest until its boot ends. Every
	// start after a native one is held to be native too, so the last one tells.
	// One that is marked failed counts as well: its program may have run.
	if t.last().native() && !want.native() {
		return (&terminalRefusal{failureAuthNotIsolated, nativeEarlier}).answer(record), true
	}
	if a.Workspace != hoststmt.ManagedWorkspaceEmpty && !rec.Workspace.holds(a.Workspace) {
		return (&terminalRefusal{failureWorkspaceNotReady, "the boot has no workspace ready at that commit; nothing was started"}).answer(record), true
	}
	// blocked is why an accepted start launches nothing.
	var blocked error
	if want.native() {
		why := m.nativeRefusal(rec)
		if why == "" && checked == nil {
			// A stop, a kill or a revoke waits neither for the runtime nor for the
			// guest, and is found here after them.
			ended, done := m.terminals.check(rec.BootID)
			defer done()
			unlock()
			word := m.askGuest(ctx, cmd, rec, ended)
			relock := sync.OnceFunc(m.locks.lock(cmd.Sandbox))
			defer relock()
			return m.startProgram(ctx, cmd, record, relock, word)
		}
		if why == "" {
			blocked, why = checked.blocked, checked.why
		}
		switch {
		case checked != nil && checked.ended():
			// Nothing else counts. Left for its next delivery, the start would
			// launch a program after its end.
		case checked != nil && !m.permitted():
			return m.leaveTerminal(cmd, "the managed lease no longer allows it", nil)
		case m.signalled() || ctx.Err() != nil:
			return m.leaveTerminal(cmd, "the agent is stopping", nil)
		case blocked == nil && why != "":
			return (&terminalRefusal{failureAuthNotIsolated, why}).answer(record), true
		}
	}
	over := checked != nil && checked.ended()
	if over {
		blocked = errEndedFirst
	} else if m.signalled() || ctx.Err() != nil {
		return m.leaveTerminal(cmd, "the agent is stopping", nil)
	}

	ended, done := m.terminals.begin(rec.BootID, a.Start)
	defer done()
	if over {
		// begin allows the boot a terminal connection again, which an end that
		// came before this start was accepted took away.
		m.terminals.links.end(rec.BootID)
	}
	if begun := ended; checked != nil {
		// An end can have come between the last look and begin.
		ended = func() bool { return begun() || checked.ended() }
	}
	t.Generation, t.Closed = a.Generation, over
	t.Starts = append(t.Starts, want)
	if n := len(t.Starts) - maxTerminalStarts; n > 0 {
		t.Starts = t.Starts[n:]
	}
	rec.Terminal = t
	if err := m.records.write(rec); err != nil {
		return m.leaveTerminal(cmd, "the sandbox record could not be written", err)
	}
	// The generation is used up from here on, whatever comes.
	unlock()
	if blocked == nil {
		blocked = m.launchTerminal(cmd, rec, want, ended)
	}
	if err := blocked; err != nil {
		m.noteFailedStart(rec, want)
		failed := want
		failed.Failed = true
		m.terminals.links.started(rec, failed)
		return failedStart(cleanReason(err)).answer(record), true
	}
	// An end that came during the launch can have found no supervisor.
	if ended() {
		m.terminals.end(rec.BootID)
	}
	// Before done: until then the connection is this start's to open.
	m.terminals.links.started(rec, want)
	done()
	m.logf("managed command %s: launched the program of generation %d in %s", cmd.Command, a.Generation, cmd.Sandbox)
	return m.awaitStart(ctx, cmd, rec, want, record)
}

// noteFailedStart marks the start s in the record on disk, which a remove can
// have deleted since. Without the mark, the start has no state in termsup
// either, and a repeat of it is answered the same.
func (m *managedCommander) noteFailedStart(rec sandboxRecord, s terminalStart) {
	defer m.locks.lock(rec.Sandbox)()
	now, ok, err := m.records.read(rec.Sandbox)
	if err == nil && ok && now.BootID == rec.BootID {
		if s := now.Terminal.find(s.Start); s != nil {
			s.Failed = true
			err = m.records.write(now)
		}
	}
	if err != nil {
		m.logf("could not note the failed start in the record of %s: %s", rec.Sandbox, cleanReason(err))
	}
}

func failedStart(why string) *terminalRefusal {
	return &terminalRefusal{failureStartFailed, "the program did not start: " + why}
}

// unshownStart is a start of which the host cannot tell whether its program ran.
// The contract has no word of its own for that.
func unshownStart(why string) *terminalRefusal {
	return &terminalRefusal{failureStartFailed, "this host cannot show that the program started: " + why}
}

// leaveTerminal leaves a terminal command for its next delivery: no word of the
// contract says that this host cannot tell.
func (m *managedCommander) leaveTerminal(cmd hoststmt.ManagedCommand, why string, err error) (managedResult, bool) {
	if err != nil {
		why += ": " + cleanReason(err)
	}
	m.logf("did not finish managed command %s: %s %s: %s", cmd.Command, cmd.Kind, cmd.Sandbox, why)
	return managedResult{}, false
}

// errEndedFirst is of a start that an end came for before its launch.
var errEndedFirst = errors.New("it was told to end first")

// startable is why nothing can start in the sandbox of rec now, or nil.
func (m *managedCommander) startable(cmd hoststmt.ManagedCommand, rec sandboxRecord) error {
	if cmd.Expired(m.now()) {
		return fmt.Errorf("the command is past its not_after")
	}
	if !m.now().Before(rec.StopAt) {
		return fmt.Errorf("the stop_at of the sandbox has passed")
	}
	switch _, state, err := m.sandboxState(rec.Sandbox); {
	case err != nil:
		return fmt.Errorf("the sandbox list could not be read: %w", err)
	case state != stateRunning:
		return fmt.Errorf("the sandbox reads back as %s, not running", state)
	}
	return nil
}

// launchTerminal starts the supervisor of an accepted start. The start is noted
// as in progress, so ended says whether an end came since. What an end before
// that left is a stop time that has passed or a sandbox that does not run.
func (m *managedCommander) launchTerminal(cmd hoststmt.ManagedCommand, rec sandboxRecord, s terminalStart, ended func() bool) error {
	if cmd.Expired(m.now()) {
		return fmt.Errorf("the command is past its not_after")
	}
	// The parser of the statement holds these bounds too, but s is read from disk.
	if s.Generation < 1 || s.Generation > hoststmt.ManagedMaxGeneration ||
		s.Cols < 1 || s.Cols > hoststmt.ManagedMaxTerminalSize ||
		s.Rows < 1 || s.Rows > hoststmt.ManagedMaxTerminalSize {
		return fmt.Errorf("the start names generation %d and a size of %d by %d", s.Generation, s.Cols, s.Rows)
	}
	dir := m.terminals.path(rec.BootID)
	run, err := m.terminal(rec, m.homes.path(rec.Sandbox), dir)
	if err != nil {
		return err
	}
	// After the load, which takes a while.
	if err := m.startable(cmd, rec); err != nil {
		return err
	}
	if err := hoststmt.EnsureDir(m.terminals.dir); err != nil {
		return err
	}
	// The load and the list take a while, and nothing may start past it.
	if cmd.Expired(m.now()) {
		return fmt.Errorf("the command is past its not_after")
	}
	// Both last. The sandbox that was just seen to run can be a later one of the
	// name: one that a person made during the load, or one made since a remove
	// ended this start.
	if !m.bootedBy(rec) {
		return fmt.Errorf("the sandbox under the name %s is no longer the boot of the command, by brig's boot records", rec.Sandbox)
	}
	if ended() {
		return errEndedFirst
	}
	_, err = termsup.Start(dir, termsup.Job{
		Session: rec.Terminal.Session, BootID: rec.BootID, Generation: int(s.Generation), StartID: s.Start,
		Cols: uint16(s.Cols), Rows: uint16(s.Rows), Argv: run.argv, Env: run.env,
	}, run.supervisor)
	return err
}

// awaitStart answers an accepted start once its program runs, has run or can no
// longer start. It holds no lock.
//
// The program runs, for this host, once the runtime's client does. One that the
// runtime or the guest rejects after that, as for a binary the image does not
// have, is confirmed all the same, and its end tells. The other way round, a
// supervisor that dies after it started the client and before it recorded that
// leaves a start that is answered start_failed although its program may have run.
func (m *managedCommander) awaitStart(ctx context.Context, cmd hoststmt.ManagedCommand, rec sandboxRecord, s terminalStart, record managedRecord) (managedResult, bool) {
	confirmed := func(detail string) (managedResult, bool) {
		record.BootID, record.Session, record.Generation = rec.BootID, rec.Terminal.Session, s.Generation
		return managedResult{Confirmed: true, Detail: detail, Result: record}, true
	}
	const once = "the program of the start was started"
	began, told := time.Now(), false
	for tries := 0; ; {
		stand, st, err := m.terminals.look(m.records, rec, s)
		switch {
		case err != nil:
			if tries++; tries >= terminalReadTries {
				return m.leaveTerminal(cmd, "the state of the program could not be read", err)
			}
		case stand == startLaunching:
			tries = 0
		case stand == startReplaced:
			return confirmed(once)
		case stand == startNever:
			return failedStart("it could not be launched, or it was told to end first; it is not tried again").answer(record), true
		case stand == startUnknown:
			return unshownStart("the record of the sandbox and the state of the program are gone").answer(record), true
		case st.Status == termsup.Running:
			return confirmed("the program runs")
		case st.Status != termsup.Starting && st.Began:
			return confirmed(once)
		case st.Status != termsup.Starting:
			// Lost: see look.
			return unshownStart("its supervisor is gone, and recorded no start").answer(record), true
		case !told && time.Since(began) > terminalStartLimit:
			told = true
			m.terminals.end(rec.BootID)
		default:
			tries = 0
		}
		if !m.sleep(ctx, terminalPollEvery) {
			return m.leaveTerminal(cmd, "the agent is stopping", nil)
		}
	}
}

// finishTerminal answers a terminal_end. The caller holds the sandbox's lock,
// under which the program is told to end, so that it is that of the generation
// named, and finishTerminal calls unlock before it waits.
//
// It confirms what termsup can show and no more. The program on this host is the
// runtime's client. One that ended by itself, or as it was told, ended with the
// status that the runtime gave it. One that a signal cut off did not pass that
// signal on. Its connection then drops, and the agent in the guest sends the
// program a SIGKILL, but nothing tells this host that it did. A lost program is
// not known to have ended either. Both are answered end_unconfirmed.
func (m *managedCommander) finishTerminal(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, unlock func()) (res managedResult, answered bool) {
	a := cmd.TerminalEnd
	rec, refusal, err := m.terminalBoot(cmd, a.BootID)
	if err != nil {
		return m.leaveTerminal(cmd, "the sandbox record could not be read", err)
	}
	if refusal != nil {
		// An end has no word for a sandbox that is not interactive: it has no
		// boot id, so the one named is wrong.
		refusal.failure = failureWrongBoot
		return refusal.answer(record), true
	}
	last := rec.Terminal.last()
	if last == nil || rec.Terminal.Session != a.Session {
		return (&terminalRefusal{failureWrongSession, "the boot has no such session; nothing was ended"}).answer(record), true
	}
	if a.Generation != last.Generation {
		return (&terminalRefusal{failureWrongGeneration, fmt.Sprintf("the last generation is %d; nothing was ended", last.Generation)}).answer(record), true
	}
	confirmed := func(detail string) (managedResult, bool) {
		record.BootID, record.Session, record.Generation = rec.BootID, a.Session, a.Generation
		return managedResult{Confirmed: true, Detail: detail, Result: record}, true
	}
	unconfirmed := func(detail string) (managedResult, bool) {
		return (&terminalRefusal{failureEndUnconfirmed, detail}).answer(record), true
	}
	s, began, told := *last, time.Now(), false
	for tries := 0; ; {
		stand, st, err := m.terminals.look(m.records, rec, s)
		switch {
		case err != nil:
			if tries++; tries >= terminalReadTries {
				return unconfirmed("the state of the program could not be read: " + cleanReason(err))
			}
		case stand == startNever:
			return confirmed("the program of the generation never started")
		case stand == startUnknown, stand == startReplaced:
			return unconfirmed("this host holds no state of the program any more")
		// A start in progress has no state yet, so none of these three holds for
		// it, and it is told to end below.
		case st.Status == termsup.Exited && st.ExitKind == termsup.ByExit:
			return confirmed("the program ended; a process it started may still run in the sandbox")
		case st.Status == termsup.Exited:
			return unconfirmed("the runtime's client was cut off by a signal, and the program may still run in the sandbox")
		case st.Status == termsup.Lost:
			// Also with Began false: see look.
			return unconfirmed("the supervisor of the program is gone, and the program may still run in the sandbox")
		case time.Since(began) > terminalEndLimit:
			return unconfirmed("the program did not end in time")
		case !told && cmd.Expired(m.now()):
			return unconfirmed("the command is past its not_after; the program was not told to end")
		case !told && m.signalled():
			return m.leaveTerminal(cmd, "the agent is stopping", nil)
		case !told:
			told = true
			m.terminals.end(rec.BootID)
			unlock()
		default:
			tries = 0
		}
		if !m.sleep(ctx, terminalPollEvery) {
			return m.leaveTerminal(cmd, "the agent is stopping", nil)
		}
	}
}

// endTerminalOf ends the interactive program of sandbox, if its record names
// one. A stop, a remove, a kill and a credential revoke call it first, as they
// call stopExecs, and none waits for it.
func (m *managedCommander) endTerminalOf(sandbox string) {
	rec, ok, err := m.records.read(sandbox)
	if err != nil {
		m.logf("could not read the record of %s for the program to end: %s", sandbox, cleanReason(err))
		return
	}
	if ok && rec.interactive() && m.terminals != nil {
		m.terminals.endBoot(rec.BootID)
	}
}

// noteTerminalClosed notes in the record of sandbox that its terminal was ended
// by a credential revoke. The sandbox goes on, so nothing else would keep the
// next agent from connecting the terminal again. The caller holds the sandbox's
// lock, and has done the revoke, which does not wait for the disk.
func (m *managedCommander) noteTerminalClosed(sandbox string) {
	if !m.terminals.links.enabled() {
		return
	}
	rec, ok, err := m.records.read(sandbox)
	if err == nil && ok && rec.Terminal != nil {
		rec.Terminal.Closed = true
		err = m.records.write(rec)
	}
	if err != nil {
		m.logf("could not note the closed terminal in the record of %s: %s", sandbox, cleanReason(err))
	}
}

// errOtherSession is of a record whose boot is not the one of the terminal
// connection that asks for a change of it.
var errOtherSession = errors.New("the sandbox record is of another boot")

// changeTerminal changes the session of boot in the record of sandbox by f, and
// writes nothing when f fails. It waits for the lock of the sandbox.
func (m *managedCommander) changeTerminal(sandbox, boot string, f func(*terminalRecord) error) error {
	defer m.locks.lock(sandbox)()
	rec, ok, err := m.records.read(sandbox)
	if err != nil {
		return err
	}
	if !ok || rec.BootID != boot || rec.Terminal == nil {
		return errOtherSession
	}
	if err := f(rec.Terminal); err != nil {
		return err
	}
	return m.records.write(rec)
}
