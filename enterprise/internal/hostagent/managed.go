// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// reasonWrongCommand answers a verified statement delivered under an id
// other than the command id it signs.
const reasonWrongCommand = "wrong_command"

// journalPruneEvery is how often a running agent prunes its managed command
// journal of lines past their keep time.
const journalPruneEvery = time.Hour

// pollSoon is the wait after a poll that brought a new command, which others
// often follow, and the least time between any two polls. pollGap is the wait
// in every other case, but for a slot that frees: see takeAndWait.
const pollSoon = 100 * time.Millisecond

// managedCapabilities is what every managed host announces on every poll. The
// deployment replaces its record of them with each poll, so the list is sent
// each time, not once. See managedCommander.capabilities.
var managedCapabilities = []string{controlroom.CapabilitySandboxPolicy}

// grantRefusals are the poll refusals that mean the lease the deployment
// holds for this host lacks a grant. On a managed host they are no reason to
// stop: the agent asks for a lease at once, which carries what the
// deployment grants now, and polls again on the back-off. Only the first in a
// row asks. See run.
var grantRefusals = map[string]bool{"manage_not_granted": true, "contain_not_granted": true}

// maxManagedInFlight and maxHostInFlight bound the commands taken at once,
// the first the managed commands and the second the host commands, a kill or
// a credential revoke. A command delivered while its bound is reached is
// left for a later poll, which delivers it again. The two are counted apart
// so that stops and removes queued behind a slow one never use up the slots
// a kill needs. An exec counts against neither: it can run for hours, and
// eight of them would keep out every stop and kill. Nor is one left for a
// later poll, which would deliver it without its values. The terminal commands
// have a bound of their own: see maxTerminalInFlight. So has the prepare of a
// workspace, which takes minutes and holds a bundle on disk.
const (
	maxManagedInFlight = 8
	maxHostInFlight    = 8
	maxPrepareInFlight = 4
)

// managedClient is the part of the controlroom client the managed command
// loop uses.
type managedClient interface {
	PollCommandsWith(ctx context.Context, capabilities []string) ([]controlroom.Command, error)
	PostCommandResult(ctx context.Context, id string, result any) error
	AppendCommandOutput(ctx context.Context, id string, offset int64, batch []byte) (controlroom.OutputAnswer, error)
}

// managedResult is the payload of a managed command's result. It has no
// refused key: the deployment refuses one on a managed command, and a
// command the host would not run is answered confirmed false with its reason
// in the detail.
type managedResult struct {
	Confirmed bool          `json:"confirmed"`
	Detail    string        `json:"detail"`
	Result    managedRecord `json:"result"`

	// unanswered marks a create that failed for want of an answer from the
	// deployment, or because the gate closed before its boot, which says
	// nothing of the create itself. It is neither
	// journaled as done nor posted, so the next delivery runs it again.
	unanswered bool
	// leftBehind marks a create whose cleanup could not remove what it
	// booted. It is journaled as done even while the agent stops, so a
	// redelivery is answered from the journal: left accepted, the
	// next agent could find brig's boot record gone with the failed remove, and
	// would then answer without saying why the create failed.
	leftBehind bool
	// dropRecord marks a version 1 create that failed and left no sandbox: its
	// record goes once the answer is journaled, and not before. See failStart
	// in create.
	dropRecord bool
	// contained marks a create that was not run again because a kill, a
	// credential revoke or a remove of its sandbox came since it began. It too is
	// journaled as done even while the agent stops: it is answered for good.
	contained bool
}

// managedRecord names the command a result answers. A confirmed create
// also names the policy the sandbox runs under, as the statement named it,
// and a version 1 one the boot id. A create refused for its policy carries
// failurePolicyNotLoaded; a version 1 one can carry another word of
// managedcreate.go. An exec that ran carries its ExecOutput. A confirmed
// terminal_start or terminal_end names the boot, the session and the generation,
// and one that is not carries a word of managedterminal.go. A confirmed
// workspace_prepare names the boot and the commit, and one that is not carries a
// word of managedworkspace.go.
type managedRecord struct {
	Op             string `json:"op"`
	Sandbox        string `json:"sandbox"`
	Nonce          string `json:"nonce"`
	Policy         string `json:"policy,omitempty"`
	PolicyRevision int64  `json:"policy_revision,omitempty"`
	PolicyDigest   string `json:"policy_digest,omitempty"`
	BootID         string `json:"boot_id,omitempty"`
	Session        string `json:"session,omitempty"`
	Generation     int64  `json:"generation,omitempty"`
	Commit         string `json:"commit,omitempty"`
	Failure        string `json:"failure,omitempty"`
	*ExecOutput
}

// managedCommander takes a managed host's commands. It polls while the
// managed gate is open and hands each command to a goroutine of its own, so
// a slow stop does not hold up the poll or a kill of another sandbox. Two
// commands for one sandbox run one after the other, and so do any two
// creates, stops or removes. One that waits for another holds nothing a kill
// needs, so a kill waits only for one of its own sandbox that has started,
// and for any other kill or credential revoke, as those run one at a time
// among themselves. A create of its own sandbox it ends first: see endCreate.
// An exec holds up none of them once it has started.
//
// A brig.host-command/v0 statement, a kill or a credential revoke, goes to
// host, the commander a laptop uses, with its journal and its nonce store.
// A brig.managed-host-command statement, version 0 or 1, is verified with
// checkManaged and guarded by journal.
type managedCommander struct {
	client  managedClient
	host    *commander
	journal *managedJournal
	pub     *compsig.PublicKey
	expect  hoststmt.ManagedExpect
	now     func() time.Time
	logf    func(string, ...any)
	// permitted reports whether the managed gate is open. It is asked before
	// each poll; while it is closed the loop waits and polls nothing. It is
	// asked again, from the command's goroutine, once a command holds its
	// locks, and before each part of an exec's output is sent.
	permitted func() bool
	// signalled reports whether a signal told the agent to stop. The ctx of run
	// does not say so: it also ends when the main loop does for another reason,
	// such as a logout, after which no next agent may come.
	signalled func() bool
	// ready is closed once the first report went out.
	ready <-chan struct{}
	// askLease makes the managed leaser ask for a lease at its next step.
	askLease func()
	stop     func(sandbox string, last func() string) readBack
	remove   func(sandbox string, last func() string) readBack
	sleep    func(ctx context.Context, d time.Duration) bool

	// lease returns the managed lease held now, and newLease asks the
	// deployment for one at once; a create looks for its policy in them, and
	// in the lease held once more just before it boots.
	lease    func() (hostlease.ManagedLease, bool)
	newLease func(ctx context.Context) (hostlease.ManagedLease, error)
	// load resolves the sandbox of a create without starting it, and list
	// reads the runtime's sandboxes. elsewhere is why the session index says
	// a name is a sandbox the runtime's list does not show, or "".
	load      func(createRequest) (*loadedSandbox, error)
	list      func() ([]brigruntime.Instance, error)
	elsewhere func(sandbox string) string
	// exists asks the runtime whether one sandbox is there, running or
	// stopped, or is nil when the runtime cannot say. See taken.
	exists func(sandbox string) (bool, error)
	// records are the records of the sandboxes this agent created.
	records sandboxRecords
	// homes are the guest homes of those sandboxes.
	homes sandboxHomes
	// recordBoot writes the run journal line of a boot a create made, under
	// the entry of the lease the create named.
	recordBoot func(hostlease.ManagedLease, hostlease.ManagedPolicy, wrap.BootedRun) error
	// boot reads a sandbox's boot record afresh, as a kill does.
	boot func(sandbox string) bootInfo
	// arm has the stopper of this agent keep the stop time of a record that is
	// on disk, or says why it does not. It is nil in an agent with no stopper,
	// which boots no version 1 create.
	arm func(sandboxRecord) error
	// supervisor is the command line of the supervisor of an exec, given its
	// directory and its sandbox, or why this host runs none.
	supervisor func(dir, sandbox string) ([]string, error)
	// outputPace is the cadence of the output of a running exec.
	outputPace outputPace
	// terminal resolves what a terminal_start runs in the sandbox of a record,
	// given its guest home and the directory of its supervisor, without starting
	// it. It is nil on a host whose runtime has no terminal.
	terminal func(rec sandboxRecord, home, dir string) (terminalExec, error)
	// terminalServed says whether the runtime as it is now can serve a terminal,
	// and whether that is known yet: see hostFacts.servesTerminal. See
	// servesTerminal too.
	terminalServed func() (served, known bool)
	// terminalUnserved is whether the log says that it cannot. Only the poll loop
	// uses it.
	terminalUnserved bool
	// native resolves the guest of a record, to be asked before and during a
	// start with a native sign-in. It is nil on a host that serves none.
	native func(rec sandboxRecord, home string) (nativeGuest, error)
	// workspace resolves the guest of a record to prepare a workspace in, given
	// its guest home. It is nil on a host that prepares none.
	workspace func(rec sandboxRecord, home string) (workspaceGuest, error)
	// bundle writes the bundle of a command to w: see
	// controlroom.Client.CommandBundle. bundles is the directory it is checked in.
	bundle  func(ctx context.Context, id string, w io.Writer, limit int64) (int64, error)
	bundles string
	// terminals are the directories of those programs.
	terminals *terminals

	locks keyedLocks
	// hostMu runs one host command at a time: host's nonce store reads and
	// rewrites one file for each check, and two at once could lose a nonce. It
	// orders no post, so it is released before one.
	hostMu sync.Mutex
	// actMu runs one create, stop or remove at a time, whatever its sandbox:
	// each reads and rewrites whole files that every sandbox shares, such as
	// the session index, and two at once could lose one's change. A create
	// holds it through its start too, since the start writes the session index
	// once the runtime has booted the sandbox, before the wait for the guest.
	// It is taken before the sandbox's lock, never after, so one that waits
	// here does not hold up a kill of its own sandbox. A host command does not
	// take it, so a kill does not wait for a slow stop or a slow boot of
	// another sandbox.
	actMu sync.Mutex

	// mu guards the commands in flight, by id, the count of each class, the
	// creates in progress, by sandbox, and unjournaled.
	mu       sync.Mutex
	creating map[string]*runningCreate
	// hostRefused is set by endCreates. No create runs after it. An exec that
	// passed the gate before it can still start; it then reads hostRefused and
	// stops itself: see exec. The sender of an exec's output reads it through
	// isHostRefused.
	hostRefused     bool
	inFlight        map[string]bool
	managedInFlight int
	hostInFlight    int
	// terminalInFlight counts the terminal_start and terminal_end commands.
	terminalInFlight int
	prepareInFlight  int
	// unjournaled is the result of each command whose done line could not be
	// written, by id, for this agent's life. The journal holds at most its
	// accepted line, and a redelivery answered from that would run the command
	// again, or answer that it failed once past its not_after.
	unjournaled map[string]managedResult
	// heldKills is each kill or credential revoke that ended a create, by
	// command id, until it is answered. mu guards it too.
	heldKills map[string]heldKill
	// left holds the count of each class whose bound kept the last poll's answer
	// from being taken whole, and slotFreed ends the wait of the poll loop once
	// a slot of such a class frees. Both are nil before the first poll. mu guards
	// both.
	left      map[*int]bool
	slotFreed context.CancelFunc
	// known is when a poll last listed each command, for the commands this agent
	// or one before it has seen. Only the poll loop uses it.
	known map[string]time.Time
	wg    sync.WaitGroup
}

// heldKill is a kill or a credential revoke that ended a create and is not
// answered yet. The create can finish and be forgotten before the command is
// delivered again. With no record of it, the command would then be refused as
// of an unknown sandbox though it took effect.
type heldKill struct {
	// create is the create that the command ended.
	create *runningCreate
	// entry is the line of a command that ran while the done line of the create
	// could not be written, and nil for one that did not run. It is kept here
	// and not in the journal of host commands: a redelivery would be answered
	// from that journal while the create has no done line, and an agent started
	// later would boot the create.
	entry *CommandEntry
	// nonce is the nonce the command spent as it ran. See heldNonce.
	nonce heldNonce
}

// heldNonce is a nonce store that keeps the nonce it is given in memory, for a
// command that runs while its answer is held back. On disk, the nonce would
// refuse the same statement as replayed after a restart. That agent finds no
// line for the create and none for the command, so the command would no longer
// end the create, and the sandbox would boot. This agent does not run the
// command twice meanwhile: see heldKill.entry. Nor does it run the statement
// under another command id: see hostNonces.
type heldNonce struct {
	hoststmt.NonceStore
	nonce string
	until time.Time
}

func (h *heldNonce) Remember(nonce string, until time.Time) error {
	h.nonce, h.until = nonce, until
	return nil
}

// spend records the nonce on disk, once the command is answered.
func (h *heldNonce) spend() error {
	if h.nonce == "" {
		return nil
	}
	return h.NonceStore.Remember(h.nonce, h.until)
}

// hostNonces is the nonce store of the host command id. It also takes for
// seen a nonce that another command holds in memory: see heldNonce. The disk
// does not know that nonce yet, so the same statement delivered under a second
// id would otherwise run again. A nonce that id itself holds is not seen, as
// the command delivered again must still end a create and get its answer.
type hostNonces struct {
	hoststmt.NonceStore
	m  *managedCommander
	id string
}

func (u hostNonces) Seen(nonce string) bool {
	return u.m.heldByAnother(u.id, nonce) || u.NonceStore.Seen(nonce)
}

// heldByAnother reports whether a held kill other than id spent nonce.
func (m *managedCommander) heldByAnother(id, nonce string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for other, k := range m.heldKills {
		if other != id && k.nonce.nonce == nonce {
			return true
		}
	}
	return false
}

// hostFor is host for the command id, with the nonces that other held kills
// spent taken for seen.
func (m *managedCommander) hostFor(id string) *commander {
	host := *m.host
	host.nonces = hostNonces{NonceStore: m.host.nonces, m: m, id: id}
	return &host
}

// errCreateEnded is why a create ended that a kill or a credential revoke for
// its sandbox ended.
var errCreateEnded = errors.New("a kill or a credential revoke for the sandbox ended the create")

// errHostRefused is why every create ended once the deployment refused the
// host in a way that ends the agent, such as a containment.
var errHostRefused = errors.New("the deployment refused this host, which ended the create")

// notRunAgain is the end of the answer to a create that was ended and that an
// earlier agent may have begun.
const notRunAgain = "it was not run again, and what an earlier start of it left, if anything, was left as it is"

// runningCreate is a create in progress. ctx ends only when a kill or a
// credential revoke for its sandbox does it, with errCreateEnded as its cause,
// or a refusal of the host does, with errHostRefused: an agent that is
// stopping for any other reason lets a create that has started finish.
type runningCreate struct {
	ctx context.Context
	end context.CancelCauseFunc
	// cmd is the create's statement, verified.
	cmd hoststmt.ManagedCommand
	// began is when the create first began, which for one an earlier agent
	// accepted is before this agent took it up: see firstBegan.
	began time.Time
	// accepted is whether the journal held the create as accepted before it
	// was noted, so that what it booted then may still be there. It is false
	// when the journal could not be read: see endUnjournaled.
	accepted bool
	// taken is set once the create's own goroutine has read the journal and
	// goes on with it, so that it may have journaled the create itself. Until
	// then that read can still fail, which leaves the create with no line. mu
	// guards it.
	taken bool
	// unseen is set once the poll loop has read the journal and found no line
	// for the create, which shows that it was not done before. It stays unset
	// while that read fails. mu guards it.
	unseen bool
	// turned is set once the create holds its sandbox's lock, and answer is
	// then the detail it was answered with when a kill or a credential revoke
	// ended it, or "" when none did. journaled is the result endUnjournaled
	// wrote for it, or nil: the create then writes no line of its own, as an
	// accepted one after that would have the next agent run it again. All
	// three are guarded by that lock.
	turned    bool
	answer    string
	journaled *managedResult
}

// ended is errCreateEnded once a kill or a credential revoke ended the create,
// and errHostRefused once a refusal of the host did. It is nil for no create.
func (r *runningCreate) ended() error {
	if r == nil {
		return nil
	}
	return context.Cause(r.ctx)
}

// firstBegan is when a create accepted before, at accepted, first began: the
// earlier of that time and the boot its record holds. A kill is judged against
// it. Judged against the clock of the agent that runs the create again, a kill
// of what the create booted before would be taken for one of an earlier
// sandbox of the name, and would not end the create. A record that cannot be
// read leaves the accepted time; reconcileCreate then answers the create
// failed.
func (m *managedCommander) firstBegan(cmd hoststmt.ManagedCommand, accepted time.Time) time.Time {
	rec, ok, err := m.records.read(cmd.Sandbox)
	if err == nil && ok && rec.Command == cmd.Command && !rec.BootedAt.IsZero() && rec.BootedAt.Before(accepted) {
		return rec.BootedAt
	}
	return accepted
}

// registerCreates notes each create of a poll's answer as in progress, in the
// poll loop, before any command of that answer is handed to its goroutine. A
// kill or a credential revoke in the same answer, or in a later one, then
// finds the create whichever goroutine runs first, and also when the create is
// held back by the in-flight bound. One that found none would be refused as of
// an unknown sandbox, and the create would then boot.
func (m *managedCommander) registerCreates(cmds []controlroom.Command) {
	polled := map[string]bool{}
	for _, raw := range cmds {
		polled[raw.ID] = true
	}
	for _, raw := range cmds {
		m.registerCreate(raw, polled)
	}
}

// registerCreate notes raw as in progress when it is a create that handle
// would run. Any other command it leaves to handle, which says why it does not
// run. polled holds the ids of the poll's answer. A create of the sandbox that
// was noted and held back, and that the deployment no longer delivers, was
// withdrawn, and gives up its place.
func (m *managedCommander) registerCreate(raw controlroom.Command, polled map[string]bool) {
	stmt, err1 := base64.StdEncoding.DecodeString(raw.Statement)
	sig, err2 := base64.StdEncoding.DecodeString(raw.Signature)
	if err1 != nil || err2 != nil || !isManagedType(peekType(stmt)) {
		return
	}
	// Only the poll loop puts a command in flight, so one that is not in flight
	// here is not until dispatch.
	m.mu.Lock()
	busy := m.inFlight[raw.ID]
	m.mu.Unlock()
	if busy {
		return
	}
	now := m.now()
	cmd, err := m.checkManaged(stmt, sig, now)
	if err != nil || cmd.Kind != hoststmt.ManagedCreate || cmd.Command != raw.ID {
		return
	}
	if _, ok := m.unjournaledResult(raw.ID); ok {
		return
	}
	prev, seen, err := m.journal.find(raw.ID)
	if err == nil && ((seen && prev.State == managedDone) || (!seen && cmd.Expired(now))) {
		return
	}
	m.mu.Lock()
	if r := m.creating[cmd.Sandbox]; r != nil && !m.inFlight[r.cmd.Command] && !polled[r.cmd.Command] {
		r.end(nil)
		delete(m.creating, cmd.Sandbox)
	}
	m.mu.Unlock()
	// One whose journal cannot be read is noted too, as it is left for its next
	// delivery: a kill that found none would be refused, and the create would
	// boot then. It is not noted as accepted, which the journal did not say:
	// endUnjournaled would then write no line for one that a kill ends.
	r := m.beginCreate(cmd, m.beganAt(cmd, prev, seen), seen)
	if r != nil && err == nil && !seen {
		m.mu.Lock()
		r.unseen = true
		m.mu.Unlock()
	}
}

// beganAt is when a create began: firstBegan for one the journal holds as
// accepted, in prev, and for a fresh one the earlier of now and when the
// deployment issued it. After a gap in the polls longer than CommandSkew, a
// kill issued just after the create would otherwise be judged to be for an
// earlier sandbox of the name, and would not end the create. The earlier time
// lets no kill of an earlier sandbox end a create that would have worked: with
// such a sandbox there, taken refuses the create.
func (m *managedCommander) beganAt(cmd hoststmt.ManagedCommand, prev managedEntry, seen bool) time.Time {
	if seen {
		return m.firstBegan(cmd, prev.Time)
	}
	if now := m.now(); now.Before(cmd.IssuedAt) {
		return now
	}
	return cmd.IssuedAt
}

// beginCreate notes a create, begun at began, as in progress. The caller has
// not waited for actMu yet: a kill that comes while the create waits there
// must find it, or it would be refused as of an unknown sandbox and the create
// would then boot. A create that registerCreates noted already keeps its one
// entry, ended if a kill ended it since. It returns nil when another create of
// the sandbox is noted, which stays: a kill must end that one, and a sandbox
// has one entry. Once the deployment refused the host, the create it notes has
// already ended.
func (m *managedCommander) beginCreate(cmd hoststmt.ManagedCommand, began time.Time, accepted bool) *runningCreate {
	m.mu.Lock()
	defer m.mu.Unlock()
	if r := m.creating[cmd.Sandbox]; r != nil {
		if r.cmd.Command == cmd.Command {
			return r
		}
		return nil
	}
	r := &runningCreate{cmd: cmd, began: began, accepted: accepted}
	r.ctx, r.end = context.WithCancelCause(context.Background())
	if m.creating == nil {
		m.creating = map[string]*runningCreate{}
	}
	m.creating[cmd.Sandbox] = r
	if m.hostRefused {
		r.end(errHostRefused)
	}
	return r
}

// endCreates ends every create in progress, and every later one as it begins:
// the deployment refused the host. The managed leaser calls it, from a
// create's own goroutine too, so it takes mu alone and waits for nothing.
func (m *managedCommander) endCreates() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hostRefused = true
	for sandbox, r := range m.creating {
		m.logf("the deployment refused this host, which ends the create of %s in progress", sandbox)
		r.end(errHostRefused)
	}
}

// isHostRefused reports whether the deployment refused this host for good.
func (m *managedCommander) isHostRefused() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hostRefused
}

// createDone forgets the create that the command id is, if it is noted still.
// The caller is that command's goroutine.
func (m *managedCommander) createDone(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for sandbox, r := range m.creating {
		if r.cmd.Command == id {
			r.end(nil)
			delete(m.creating, sandbox)
		}
	}
}

// createOf is the create of sandbox in progress, or nil.
func (m *managedCommander) createOf(sandbox string) *runningCreate {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.creating[sandbox]
}

// endUnjournaled journals r as accepted and done, failed, in one append, when a
// kill or a credential revoke ended it before the journal held it: while the
// in-flight bound held it back, while it waited for actMu, or when the journal
// could not be read for it, also while the goroutine that met the read error
// has yet to return. The caller does so before it answers the kill. An agent
// that died after that answer would otherwise leave a create that the next one
// does not know, looks for no kill of, and boots. One accepted before is left
// to reconcileCreate, as what it booted then may be there. The journal is read
// again to tell, as it may not have been readable when r was noted. When it
// cannot be read, r is journaled as done all the same if an earlier read found
// no line for it, as a create with no line would boot. That is not for one that
// no read has shown to have no line: the journal may hold it as done and
// confirmed, and a failed line after that one would answer its redelivery
// failed though the sandbox booted. Nor is it for a create that its goroutine
// has taken: it may have written its own lines, which these would replace. The
// caller holds the sandbox's lock, under which a create in its turn writes its
// own lines.
//
// The accepted line holds when the create began, not when the kill came: see
// beganAt. Should a power loss cut the write after the accepted line, the next
// agent takes its time for the create's start, and a kill that came late is
// still judged to be for this sandbox.
//
// An error is a journal that could not be written, or that could not be read
// for a create that was taken or that may be done. The create's end is then only in this agent's memory.
func (m *managedCommander) endUnjournaled(r *runningCreate) error {
	if r == nil || r.accepted || !errors.Is(r.ended(), errCreateEnded) {
		return nil
	}
	cmd := r.cmd
	m.mu.Lock()
	mayBeDone := r.taken || !r.unseen
	m.mu.Unlock()
	detail := errCreateEnded.Error() + "; nothing was started"
	if _, seen, err := m.journal.find(cmd.Command); err != nil {
		if mayBeDone {
			return err
		}
		detail = errCreateEnded.Error() + "; " + notRunAgain
	} else if seen {
		return nil
	}
	res := managedResult{Detail: detail, Result: managedRecord{Op: cmd.Kind, Sandbox: cmd.Sandbox, Nonce: cmd.Nonce}}
	accepted := managedEntry{Time: r.began.UTC(), ID: cmd.Command, State: managedAccepted, Kind: cmd.Kind,
		Sandbox: cmd.Sandbox, Nonce: cmd.Nonce, NotAfter: cmd.NotAfter}
	done := accepted
	done.Time, done.State, done.Result = m.now().UTC(), managedDone, &res
	// One append, so that a crash cannot leave the accepted line alone.
	if err := m.journal.append(accepted, done); err != nil {
		return err
	}
	r.journaled, r.answer = &res, res.Detail
	// Forgotten only once journaled, and only while no goroutine has it: one
	// that read the journal before the lines must still find the create ended.
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.creating[cmd.Sandbox] == r && !m.inFlight[cmd.Command] {
		delete(m.creating, cmd.Sandbox)
	}
	return nil
}

// endCreate ends the create, in progress or still waiting its turn, of the
// sandbox that raw, a kill or a credential revoke, names. The runtime lists
// that sandbox from its boot on, while the create can still wait minutes for
// its guest and its plugin installs, holding the sandbox's lock. A kill that
// waited for all of that took effect only after the guest held its secret files.
// Ended, the create delivers no more secret files and installs no more plugins.
// Credentials passed in the boot environment are part of the boot, so a guest
// that has booted holds them until the create's cleanup removes it.
// The create fails, removes what it booted, and gives up the lock. raw is
// verified first. It returns the create, or nil when raw ends none. An error
// is a command journal that could not be read. raw ends the create then too,
// but is not to be decided: see mayAct.
func (m *managedCommander) endCreate(sandbox string, raw controlroom.Command) (*runningCreate, error) {
	r := m.createOf(sandbox)
	if r == nil {
		return nil, nil
	}
	ends, err := m.hostFor(raw.ID).mayAct(raw, r.began)
	if !ends {
		return nil, err
	}
	m.logf("command %s ends the create of %s in progress", raw.ID, sandbox)
	r.end(errCreateEnded)
	return r, err
}

// run polls until ctx ends. It returns only once every command it started
// is done, so no journal line or result is cut off half written. An exec that
// still runs is not waited for: its supervisor goes on without the agent.
func (m *managedCommander) run(ctx context.Context) {
	defer m.wg.Wait()
	select {
	case <-ctx.Done():
		return
	case <-m.ready:
	}
	m.known = m.journaled()
	var pruned time.Time
	backoff := time.Duration(0)
	closed := false
	// grantRefused is whether a poll was refused for want of a grant since one
	// was last accepted.
	grantRefused := false
	for ctx.Err() == nil {
		// Pruned at start and then hourly, so a long-lived agent's journal,
		// which find reads whole, stays at about a day of commands and what
		// unansweredKeep keeps for longer.
		if now := m.now(); pruned.IsZero() || now.Sub(pruned) >= journalPruneEvery {
			pruned = now
			if err := m.journal.prune(now); err != nil {
				m.logf("could not prune the managed command journal: %s", cleanReason(err))
			}
			maps.DeleteFunc(m.known, func(_ string, listed time.Time) bool { return now.Sub(listed) >= managedKeep })
			if m.terminals != nil {
				if err := m.terminals.prune(m.host.stateDir); err != nil {
					m.logf("could not prune the state of ended interactive programs: %s", cleanReason(err))
				}
			}
		}
		if !m.permitted() {
			if !closed {
				closed = true
				m.logf("not polling for commands while the managed lease does not allow it")
			}
			if !m.sleep(ctx, pollGap) {
				return
			}
			continue
		}
		if closed {
			closed = false
			m.logf("polling for commands again: the managed lease allows it")
		}
		cmds, err := m.client.PollCommandsWith(ctx, m.capabilities())
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			if backoff == 0 {
				backoff = pollRetryMin
			} else {
				backoff = min(2*backoff, pollRetryMax)
			}
			var se *controlroom.StatusError
			// Only the first refusal in a row asks for a lease: asking clears
			// the lease back-off, so a deployment that goes on refusing polls
			// would otherwise be asked after each one.
			if errors.As(err, &se) && se.Status == http.StatusForbidden && grantRefusals[se.Code] && !grantRefused {
				grantRefused = true
				m.logf("the deployment refused the command poll (%s); asking it for a lease, polling again in %s", se.Code, backoff)
				m.askLease()
			} else {
				m.logf("the command poll failed: %s; polling again in %s", cleanReason(err), backoff)
			}
			if !m.sleep(ctx, backoff) {
				return
			}
			continue
		}
		backoff, grantRefused = 0, false
		if !m.takeAndWait(ctx, cmds) {
			return
		}
	}
}

// takeAndWait hands out the commands of a poll's answer, and waits until the
// next poll is due. It reports whether the loop goes on.
//
// The deployment lists an open command on each poll until it is answered, and
// answers such a poll at once. Only a command that was not listed before
// shortens the wait, therefore: shortened for any command, one long exec would
// have the agent poll without a pause.
func (m *managedCommander) takeAndWait(ctx context.Context, cmds []controlroom.Command) bool {
	// Made before any command is handed out, so that a slot that frees before
	// the wait begins ends it too.
	slot, freed := context.WithCancel(ctx)
	defer freed()
	m.mu.Lock()
	m.left, m.slotFreed = map[*int]bool{}, freed
	m.mu.Unlock()
	m.registerCreates(cmds)
	tookNew := false
	for _, cmd := range cmds {
		_, known := m.known[cmd.ID]
		if m.dispatch(ctx, cmd) && !known {
			tookNew = true
		}
	}
	now := m.now()
	for _, cmd := range cmds {
		m.known[cmd.ID] = now
	}
	m.mu.Lock()
	left := len(m.left) > 0
	m.mu.Unlock()
	switch {
	case tookNew:
		return m.sleep(ctx, pollSoon)
	case left:
		// The first part is not cut short: slots that free one after the other
		// would otherwise each bring a poll.
		if !m.sleep(ctx, pollSoon) {
			return false
		}
		m.sleep(slot, pollGap-pollSoon)
		return ctx.Err() == nil
	}
	return m.sleep(ctx, pollGap)
}

// journaled returns the commands that the journals hold as the agent starts,
// each as listed now. A journal that cannot be read only makes a command in it
// look new, which shortens one wait.
func (m *managedCommander) journaled() map[string]time.Time {
	now, ids := m.now(), map[string]time.Time{}
	if err := m.journal.each(func(e managedEntry) { ids[e.ID] = now }); err != nil {
		m.logf("could not read the managed command journal for the commands taken before: %s", cleanReason(err))
	}
	if m.host != nil {
		if _, _, err := lastCommandIn(m.host.scan, m.host.stateDir, func(e CommandEntry) bool {
			if e.Deployment == m.host.deployment {
				ids[e.ID] = now
			}
			return false
		}); err != nil {
			m.logf("could not read the command journal for the commands taken before: %s", cleanReason(err))
		}
	}
	return ids
}

// servesTerminal reports whether this host starts programs on a terminal, and
// whether that is known yet. One that does not announces nothing of it and answers
// a start as not run. It still ends a program that it has on record.
func (m *managedCommander) servesTerminal() (served, known bool) {
	if m.terminal == nil || m.terminalServed == nil {
		return false, true
	}
	return m.terminalServed()
}

// capabilities is what this host announces.
func (m *managedCommander) capabilities() []string {
	served, _ := m.servesTerminal()
	if unserved := m.terminal != nil && !served; unserved != m.terminalUnserved {
		m.terminalUnserved = unserved
		if unserved {
			m.logf("not serving interactive programs: on macOS they need a hull whose `version --json` reports capabilities.exec.ttySignals, and the hull here does not, or its report cannot be read")
		} else {
			m.logf("serving interactive programs: hull reports capabilities.exec.ttySignals")
		}
	}
	if !served {
		return managedCapabilities
	}
	caps := append(slices.Clone(managedCapabilities), controlroom.CapabilityTerminalV1)
	if m.terminals != nil && m.terminals.links.enabled() {
		caps = append(caps, controlroom.CapabilityTerminalTransportV1)
	}
	if m.native != nil {
		caps = append(caps, controlroom.CapabilityNativeAuthV1)
	}
	if workspaceDiffServed && m.workspace != nil {
		caps = append(caps, controlroom.CapabilityWorkspaceV1)
	}
	return caps
}

// dispatch starts one delivered command in its own goroutine, unless it is
// already in flight or the bound of its class is reached. It reports whether it
// did, and notes in left a bound that kept it from doing so.
func (m *managedCommander) dispatch(ctx context.Context, raw controlroom.Command) (taken bool) {
	// A run's values come only with an exec. They are secrets, so on any
	// other command they are dropped here, before anything could log or
	// journal them.
	isExec := claimsExec(raw)
	if !isExec {
		raw.Env = nil
	}
	if !controlroom.ValidCommandID(raw.ID) {
		// No result can be addressed to it, so the deployment would never
		// hear what a command run under this id did.
		m.logf("dropped a delivered command whose id is not valid")
		return false
	}
	// The class is what the statement claims, before it is verified. It only
	// picks which bound the command counts against.
	count, bound := &m.managedInFlight, maxManagedInFlight
	if stmt, err := base64.StdEncoding.DecodeString(raw.Statement); err == nil {
		switch {
		case peekType(stmt) == hoststmt.CommandType:
			count, bound = &m.hostInFlight, maxHostInFlight
		case claimsTerminal(stmt):
			count, bound = &m.terminalInFlight, maxTerminalInFlight
		case peekManaged(stmt).Kind == hoststmt.ManagedWorkspacePrepare:
			count, bound = &m.prepareInFlight, maxPrepareInFlight
		}
	}
	if isExec {
		count = nil
	}
	m.mu.Lock()
	if m.inFlight == nil {
		m.inFlight = map[string]bool{}
	}
	// The deployment delivers a command on each poll until it is answered,
	// so one still being acted on comes again meanwhile.
	if m.inFlight[raw.ID] {
		m.mu.Unlock()
		return false
	}
	if count != nil && *count >= bound {
		if m.left != nil {
			m.left[count] = true
		}
		m.mu.Unlock()
		return false
	}
	m.inFlight[raw.ID] = true
	if count != nil {
		*count++
	}
	m.mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		held := false
		defer func() {
			// A create noted in the poll loop that was answered before its turn,
			// as one that expired since, is forgotten here.
			if !held {
				m.createDone(raw.ID)
			}
			m.mu.Lock()
			delete(m.inFlight, raw.ID)
			if count != nil {
				*count--
				if m.left[count] {
					m.slotFreed()
				}
			}
			m.mu.Unlock()
		}()
		held = m.handle(ctx, raw)
	}()
	return true
}

// handle sends one command by the type its statement claims. A host command
// goes to host whatever its signature looks like, so that one with none is
// journaled and answered as a laptop's is. Only a statement that is no host
// command gets the managed answer to one that is malformed. held is as for
// handleManaged.
func (m *managedCommander) handle(ctx context.Context, raw controlroom.Command) (held bool) {
	stmt, err1 := base64.StdEncoding.DecodeString(raw.Statement)
	if err1 == nil && peekType(stmt) == hoststmt.CommandType {
		m.handleHost(ctx, raw, stmt)
		return
	}
	sig, err2 := base64.StdEncoding.DecodeString(raw.Signature)
	if err1 != nil || err2 != nil || len(stmt) == 0 || len(sig) == 0 {
		m.refuse(ctx, raw.ID, managedClaim{}, reasonMalformed)
		return
	}
	if !isManagedType(peekType(stmt)) {
		m.refuse(ctx, raw.ID, peekManaged(stmt), hoststmt.ErrManagedWrongType.Reason)
		return
	}
	return m.handleManaged(ctx, raw.ID, stmt, sig, raw.Env)
}

// handleHost hands a kill or a credential revoke to host once it is its turn,
// and posts its result once both locks are released, so that no other command
// waits for the deployment to answer: see handleManaged.
func (m *managedCommander) handleHost(ctx context.Context, raw controlroom.Command, stmt []byte) {
	res, ok := m.answerHost(raw, stmt)
	if !ok {
		return
	}
	ctx, cancel := postContext(ctx)
	defer cancel()
	m.host.post(ctx, raw.ID, res)
}

// hostPostAfterStop bounds the post of a command's result once the command
// loop has ended.
const hostPostAfterStop = 10 * time.Second

// postContext is the context to post a result on. It outlives loop, the ctx of
// the command loop, by hostPostAfterStop, and ends at once when the caller
// cancels it. A command can finish after the loop ended, and a post can be in
// flight as it ends. Cut off with the loop, the result would be lost, and with
// no next agent the Control Room would keep the command pending though it took
// effect.
func postContext(loop context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(context.WithoutCancel(loop))
	stop := context.AfterFunc(loop, func() {
		sleepCtx(ctx, hostPostAfterStop)
		cancel()
	})
	return ctx, func() {
		stop()
		cancel()
	}
}

// answerHost decides and journals a kill or a credential revoke once it is its
// turn, and returns the result to post. ok is false when the command is left
// unanswered, for its next delivery.
func (m *managedCommander) answerHost(raw controlroom.Command, stmt []byte) (res commandResult, ok bool) {
	// The lock is keyed by what the statement claims, before it is verified;
	// it only orders work, and host verifies before it acts.
	sandbox := peekClaim(stmt).Sandbox
	ended, err := m.endCreate(sandbox, raw)
	kept := m.heldKill(raw.ID)
	if ended != nil && ended != kept.create {
		kept = heldKill{create: ended}
		m.holdKill(raw.ID, kept)
	}
	if err != nil {
		// Left for its next delivery, whether or not it ended a create: the
		// journal may hold its answer already. It is left before host reads the
		// journal again: decided on a read that works then, one that ended no
		// create would be refused as of an unknown sandbox while the create
		// waits its turn.
		m.host.logUnread(raw.ID, err)
		return commandResult{}, false
	}
	unlock := m.locks.lock(sandbox)
	defer unlock()
	// endedBefore is whether only an earlier delivery of the command ended a
	// create, which may be forgotten by now.
	endedBefore := ended == nil && kept.create != nil && kept.create.cmd.Sandbox == sandbox
	if endedBefore {
		ended = kept.create
	}
	// ran is whether an earlier delivery of the command ran, and its answer was
	// held back. One refused for a reason that can pass is decided again, as it
	// would be from the journal.
	ran := ended != nil && kept.entry != nil && !decideAgain(*kept.entry, raw)
	// held is whether the answer is held back though the command runs: see
	// below.
	held := false
	if err := m.endUnjournaled(ended); err != nil {
		// Answered now, the command would not be delivered to the next agent,
		// which would find no line for the create and boot it. Left unanswered,
		// it is delivered again and ends the create there too. It still runs
		// when a sandbox of the name is on the host, or that cannot be told: a
		// create that an earlier agent began may have booted it, and it would
		// keep its credentials while the journal stays as it is. It runs once:
		// see heldKill.
		m.logf("did not answer host command %s: could not read or write the managed command journal: %s", raw.ID, cleanReason(err))
		if ran || endedBefore {
			// One that ended no create this time is not to run: endCreate found
			// its answer in the journal, or it does not verify any more.
			return commandResult{}, false
		}
		if present, err := m.onHost(sandbox); err == nil && !present {
			return commandResult{}, false
		}
		held = true
	}
	m.hostMu.Lock()
	defer m.hostMu.Unlock()
	// Judged again now that both locks are held, as for a managed command: see
	// handleManaged.
	if !m.permitted() {
		m.logf("did not run host command %s: the managed lease no longer allows it", raw.ID)
		return commandResult{}, false
	}
	// A signal told the agent to stop while the command waited its turn. run
	// waits for every command, so without this each one queued would still run,
	// one after the other. The deployment delivers it again to the next agent.
	// When the agent ends for another reason the command runs: no next agent
	// may come, and the sandbox would keep its credentials. One that ended a
	// create goes on after a signal too: it has taken effect, and the next
	// agent, which finds neither the create nor its sandbox, would refuse it as
	// of an unknown sandbox. Its journal line does not depend on the ctx of
	// run, and answers it when it is delivered again if that ctx cuts off the
	// post of its result.
	if ended == nil && m.signalled() {
		m.logf("did not run host command %s: the agent is stopping", raw.ID)
		return commandResult{}, false
	}
	host := m.hostFor(raw.ID)
	if ended == nil {
		return host.answer(raw)
	}
	if ran {
		m.host.journal(*kept.entry)
		if err := kept.nonce.spend(); err != nil {
			m.logf("could not record the nonce of host command %s: %s", raw.ID, cleanReason(err))
		}
		m.dropHeldKill(raw.ID)
		return resultOf(*kept.entry), true
	}
	amend := func(e CommandEntry) CommandEntry { return m.answerEnded(ended, e) }
	if held {
		k := heldKill{create: ended, nonce: heldNonce{NonceStore: host.nonces}}
		host.nonces = &k.nonce
		entry := amend(host.decide(raw))
		m.host.logDecided(entry)
		k.entry = &entry
		m.holdKill(raw.ID, k)
		return commandResult{}, false
	}
	if endedBefore {
		// The journal is read first here: it may hold an answer that could not
		// be read when the command ended the create.
		if res, ok = host.answerAmended(raw, amend); ok {
			m.dropHeldKill(raw.ID)
		}
		return res, ok
	}
	// endCreate has read the journal for it, and no other command writes a line
	// under its id meanwhile, so it is not read again: a read that fails would
	// leave the command unanswered though it took effect.
	res = host.decideAmended(raw, amend)
	m.dropHeldKill(raw.ID)
	return res, true
}

// heldKill is what is kept of the kill or credential revoke id. Its create is
// nil when nothing is.
func (m *managedCommander) heldKill(id string) heldKill {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.heldKills[id]
}

func (m *managedCommander) holdKill(id string, k heldKill) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.heldKills == nil {
		m.heldKills = map[string]heldKill{}
	}
	m.heldKills[id] = k
}

func (m *managedCommander) dropHeldKill(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.heldKills, id)
}

// answerEnded is the journal line of a kill or a credential revoke that ended
// the create r, given e, the line the host commander would write. The create's
// cleanup has removed the sandbox by then, so a command that did what it was
// for would be refused as of an unknown sandbox, or of another boot when the
// last view still holds the one removed. One can expire too while it waits
// for a boot the runtime does not cut short, and one that did run after the
// cleanup, as a revoke at the broker, had no sandbox to act on. It is
// confirmed instead, with what it ended, but only when nothing is under the
// name. Otherwise e stands: a sandbox that is still there was not contained,
// and a refusal for one the view does not hold yet is decided again: see
// decideAgain. The caller holds the sandbox's lock.
func (m *managedCommander) answerEnded(r *runningCreate, e CommandEntry) CommandEntry {
	if r == nil || !errors.Is(r.ended(), errCreateEnded) || (r.turned && r.answer == "") {
		return e
	}
	switch {
	case e.Outcome != OutcomeRefused && r.turned:
	case e.Reason == reasonUnknownSandbox, e.Reason == reasonWrongBoot, e.Reason == hoststmt.ErrCmdExpired.Reason:
	default:
		return e
	}
	if present, err := m.onHost(e.Sandbox); err != nil || present {
		return e
	}
	e.Outcome, e.Reason, e.State = OutcomeConfirmed, "", stateAbsent
	e.Detail = "the command ended the create of the sandbox in progress, which was waiting its turn and starts nothing"
	if r.turned {
		e.Detail = "the command ended the create of the sandbox in progress, which was answered: " + r.answer
	}
	return e
}

// handleManaged verifies a managed command, looks it up in the journal, and
// answers it: from the journal when it was answered before, and otherwise
// by acting on it or saying why not.
//
// A command that fails verification is answered with its refusal code and is
// not journaled. Its id is the deployment's, and a forged statement under a
// real command's id must not leave a line that would answer the real one.
// The same bytes delivered again fail the same way.
//
// values are an exec's environment values, as the poll delivered them. held
// is whether the command was left for its next delivery because the journal
// could not be read. A create then stays noted, as one that the in-flight
// bound holds back does, so that a kill meanwhile still ends it.
func (m *managedCommander) handleManaged(ctx context.Context, id string, stmt, sig []byte, values controlroom.EnvValues) (held bool) {
	now := m.now()
	cmd, err := m.checkManaged(stmt, sig, now)
	if err != nil {
		reason := reasonMalformed
		var re *hoststmt.RefusalError
		if errors.As(err, &re) {
			reason = re.Reason
		}
		m.refuse(ctx, id, peekManaged(stmt), reason)
		return
	}
	// The journal is keyed on the id the command was delivered under, and
	// the signature does not cover that id. The statement signs its own
	// command id, which the deployment delivers it under, so the two must
	// match: otherwise one signed stop or remove could run again under a
	// fresh id while it is still valid.
	if cmd.Command != id {
		m.refuse(ctx, id, managedClaim{Kind: cmd.Kind, Sandbox: cmd.Sandbox, Nonce: cmd.Nonce}, reasonWrongCommand)
		return
	}
	record := managedRecord{Op: cmd.Kind, Sandbox: cmd.Sandbox, Nonce: cmd.Nonce}
	if res, ok := m.unjournaledResult(id); ok {
		m.post(ctx, id, res)
		return
	}
	// Read before any lock: an id is in flight only once, so no other command
	// writes its line meanwhile, and an answer the journal holds does not
	// wait for another sandbox's stop.
	prev, seen, err := m.journal.find(id)
	if err != nil {
		// Whether the command was done is not known, and a result would say
		// that it was not and end its delivery. It is left unanswered, so the
		// deployment delivers it again.
		m.logf("did not run managed command %s: could not read the managed command journal: %s", id, cleanReason(err))
		// An exec is answered failed instead: its values are handed out once,
		// so a redelivery could not run it, and would be answered that a
		// variable is missing. One that was started before has a directory. It
		// needs no values, and may have run, so it is left as the others are.
		if _, statErr := os.Lstat(m.journal.execDir(id)); cmd.Kind == hoststmt.ManagedExec && errors.Is(statErr, fs.ErrNotExist) {
			m.post(ctx, id, managedResult{Detail: errJournalUnread.Error(), Result: record})
			return false
		}
		return true
	}
	if seen && prev.State == managedDone && prev.Result != nil {
		// Answered before; the answer was lost. It is posted again as it
		// was, and nothing is acted on.
		m.post(ctx, id, *prev.Result)
		return
	}
	acts := cmd.Kind == hoststmt.ManagedStop || cmd.Kind == hoststmt.ManagedRemove || cmd.Kind == hoststmt.ManagedCreate
	expired := cmd.Expired(now)
	queued := acts && (!expired || (seen && cmd.Kind == hoststmt.ManagedCreate))
	releaseAct := func() {}
	var creating *runningCreate
	// A create the agent died during is reconciled even past its not_after:
	// what it left may be removed.
	if queued {
		if cmd.Kind == hoststmt.ManagedCreate {
			if creating = m.beginCreate(cmd, m.beganAt(cmd, prev, seen), seen); creating == nil {
				m.refuseSecondCreate(ctx, cmd, record, seen)
				return
			}
			m.mu.Lock()
			creating.taken = true
			m.mu.Unlock()
		}
		// Before the sandbox's lock: see actMu.
		m.actMu.Lock()
		releaseAct = sync.OnceFunc(func() {
			if creating != nil {
				m.createDone(cmd.Command)
			}
			m.actMu.Unlock()
		})
		defer releaseAct()
	}
	// Once, as an exec releases it before it waits for its command, and a
	// create, stop or remove before it posts its result.
	unlock := sync.OnceFunc(m.locks.lock(cmd.Sandbox))
	defer unlock()
	if creating != nil {
		creating.turned = true
	}
	// Judged again now that both locks are held: the wait for them can
	// outlast not_after, and nothing may run past it.
	expired = expired || cmd.Expired(m.now())
	entry := managedEntry{ID: id, Kind: cmd.Kind, Sandbox: cmd.Sandbox, Nonce: cmd.Nonce, NotAfter: cmd.NotAfter}
	// So can the managed gate: the lease may have expired, or a new one may
	// grant less. Nothing is answered then, so the deployment delivers the
	// command again once the gate opens. This is asked for every kind, one that
	// acts on nothing included: all of what follows journals the command and
	// answers it. Only a create that was ended while it waited is journaled,
	// unless the kill that ended it did so: a redelivery that the journal does
	// not know looks for no kill, and would boot what the kill was for. An exec
	// is the other exception, judged in checkExec: its values are handed out
	// once, so a redelivery could not run it, and it is answered failed instead.
	// A native terminal_start that an end came to while its guest was asked is
	// the third, judged in startProgram: a redelivery would start a program after
	// its end.
	if !m.permitted() && cmd.Kind != hoststmt.ManagedExec {
		m.logf("did not run managed command %s: the managed lease no longer allows it", id)
		if ended := creating.ended(); ended != nil && creating.journaled == nil {
			detail := ended.Error() + "; nothing was started"
			if seen {
				// An agent that died during it may have booted a sandbox, and
				// with the gate closed this one may not remove it. Its record
				// stays, so a stop or a remove still reaches it.
				detail = ended.Error() + "; " + notRunAgain
			}
			creating.answer = detail
			entry.Time, entry.State, entry.Result = m.now().UTC(), managedDone, &managedResult{Detail: detail, Result: record}
			m.journalDone(entry)
		}
		return
	}
	if creating != nil && creating.journaled != nil {
		// The kill that ended it while it waited has journaled its answer.
		res := *creating.journaled
		releaseAct()
		unlock()
		m.logf("managed command %s: %s %s, failed: %s", id, cmd.Kind, cmd.Sandbox, res.Detail)
		m.post(ctx, id, res)
		return
	}
	// A signal told the agent to stop while the command waited its turn. It
	// only lets a command already started finish: this one has not, and the
	// deployment delivers it again to the next agent. When the agent ends for
	// another reason no next agent may come, so a stop or a remove runs, as a
	// kill does: see answerHost. A create goes on too, but boots nothing: see
	// create. One that expired meanwhile runs nothing, and is answered so
	// below, and so is a create that a kill ended meanwhile: the next agent
	// must not boot it.
	if queued && !expired && m.signalled() && creating.ended() == nil {
		m.logf("did not run managed command %s: the agent is stopping", id)
		return
	}
	var res managedResult
	startServed, known := true, true
	if cmd.TerminalStart != nil {
		if startServed, known = m.servesTerminal(); !startServed {
			// What an earlier delivery made needs nothing from hull to be told.
			// Its program may run, so without the record the start is left until it
			// expires.
			made, err := m.madeStart(cmd)
			switch {
			case made:
				startServed, known = true, true
			case err != nil && !expired:
				m.leaveTerminal(cmd, "the sandbox record could not be read", err)
				return
			}
		}
	}
	switch {
	case !known && !expired:
		// The deployment delivers it again, and the hull may have answered by then.
		m.leaveTerminal(cmd, "hull has not said yet whether it can serve a terminal", nil)
		return
	case cmd.Kind == hoststmt.ManagedExec:
		// Before the cases below judge its not_after: one accepted runs to its
		// own timeout, however late its answer.
		var answered bool
		if res, answered = m.exec(ctx, cmd, seen, values, entry, record, unlock); !answered {
			m.logf("managed command %s: exec in %s, left for the next agent because this one is stopping", id, cmd.Sandbox)
			return
		}
	case cmd.TerminalStart != nil && startServed, cmd.TerminalEnd != nil && m.terminals != nil,
		m.workspace != nil && cmd.WorkspacePrepare != nil:
		// Before the cases below judge its not_after too: a repeat of a start is
		// answered with what it made, however late. The record of the sandbox
		// says what was accepted, so the journal holds only the answer.
		run := m.startTerminal
		switch {
		case cmd.TerminalEnd != nil:
			run = m.finishTerminal
		case cmd.WorkspacePrepare != nil:
			run = m.prepareWorkspace
		}
		var answered bool
		if res, answered = run(ctx, cmd, record, unlock); !answered {
			return
		}
	case seen && cmd.Kind == hoststmt.ManagedCreate:
		// Accepted, and never done: the agent died first, the request for its
		// lease had no answer, or the gate closed before its boot. The runtime
		// says how far the create got.
		res = m.reconcileCreate(ctx, cmd, record, prev.Time)
	case seen && expired:
		// Accepted, and the agent died before it was done.
		res = managedResult{Detail: "the agent stopped while it acted on the command, and the command is now past its not_after", Result: record}
	case seen:
		// A stop or a remove is idempotent on the runtime, so acting again
		// on one the agent died during is safe, while it is still valid.
		res = m.act(ctx, cmd, record)
	case expired:
		// Only a command the journal does not know is judged by its
		// not_after: one it knows is answered as above, however late.
		res = managedResult{Detail: "expired", Result: record}
	default:
		entry.Time, entry.State = now.UTC(), managedAccepted
		if err := m.journal.append(entry); err != nil {
			m.logf("could not write the managed command journal: %s", cleanReason(err))
			releaseAct()
			unlock()
			m.post(ctx, id, managedResult{Detail: errJournal.Error(), Result: record})
			return
		}
		res = m.act(ctx, cmd, record)
	}
	// Read before the create is forgotten, which ends its context too.
	ended := creating.ended()
	killed := ended != nil || res.contained
	if errors.Is(ended, errCreateEnded) && !res.Confirmed {
		creating.answer = res.Detail
	}
	// Both locks are released before the result is posted, so that no other
	// command waits for the deployment to answer. The next create, stop or
	// remove of this sandbox waits for the sandbox's lock while it holds actMu,
	// so that lock held through the post would hold up those of every sandbox.
	// It is held until the done line is written and the record of a removed
	// sandbox is gone: a create of the name writes a new one.
	releaseAct()
	if res.unanswered && !killed && ctx.Err() == nil {
		// Journaled as done, one lease request that failed, or a lease that
		// expired during the load, would answer the command for good. It stays
		// accepted, and is reconciled when the deployment delivers it again,
		// which it does until it has an answer.
		m.logf("managed command %s: %s %s, left unfinished until it is delivered again: %s", id, cmd.Kind, cmd.Sandbox, res.Detail)
		return
	}
	if cmd.Kind == hoststmt.ManagedCreate && !res.Confirmed && !killed && !res.leftBehind && ctx.Err() != nil {
		// The agent is stopping, and that may be all that failed the create:
		// it ends the request for a lease, and the signal may reach the
		// runtime's processes too. Journaled as done, the failure would
		// answer the command for good. The command stays accepted, so the
		// next agent reconciles it when it is delivered again. A create that a
		// kill or a refusal of the host ended is done: the next agent must not
		// boot it again.
		m.logf("managed command %s: %s %s, left unfinished because the agent is stopping: %s", id, cmd.Kind, cmd.Sandbox, res.Detail)
		return
	}
	entry.Time, entry.State, entry.Result = m.now().UTC(), managedDone, &res
	if m.journalDone(entry) && ((cmd.Kind == hoststmt.ManagedRemove && res.Confirmed) || res.dropRecord) {
		// The record goes with the sandbox, so a later create of the name
		// starts clean. It goes only once the remove is journaled as done: an
		// agent that died between the two would find no record when the remove
		// is delivered again, and answer that it never created the sandbox.
		// One left behind names a sandbox that is gone. A version 1 create
		// that failed drops its record on the same terms: an agent that found
		// the create accepted and no record would boot it a second time.
		if err := m.records.remove(cmd.Sandbox); err != nil {
			m.logf("could not delete the record of sandbox %s: %s", cmd.Sandbox, cleanReason(err))
		}
	}
	unlock()
	outcome := "failed"
	if res.Confirmed {
		outcome = "confirmed"
	}
	m.logf("managed command %s: %s %s, %s: %s", id, cmd.Kind, cmd.Sandbox, outcome, res.Detail)
	m.post(ctx, id, res)
	return false
}

// refuseSecondCreate answers a create of a sandbox that another create is in
// progress or waiting its turn for. It is refused rather than made to wait: it
// would find the name taken after a create that worked, and after one that a
// kill ended it would boot what the kill was for. It is journaled as done, so
// a redelivery does not run it either. One that an agent accepted before is
// left for its next delivery instead: what it booted then may be running, and
// only reconcileCreate can say.
func (m *managedCommander) refuseSecondCreate(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord, seen bool) {
	if seen || !m.permitted() {
		m.logf("did not run managed command %s: another create of %s is in progress", cmd.Command, cmd.Sandbox)
		return
	}
	res := managedResult{Detail: "another create of the sandbox " + cmd.Sandbox + " is in progress; nothing was started", Result: record}
	entry := managedEntry{Time: m.now().UTC(), ID: cmd.Command, State: managedDone, Kind: cmd.Kind, Sandbox: cmd.Sandbox,
		Nonce: cmd.Nonce, NotAfter: cmd.NotAfter, Result: &res}
	m.journalDone(entry)
	m.logf("managed command %s: %s %s, failed: %s", cmd.Command, cmd.Kind, cmd.Sandbox, res.Detail)
	m.post(ctx, cmd.Command, res)
}

// journalDone writes the done line of a command, and reports whether it could.
// The result of one it could not write is kept to answer a redelivery with.
func (m *managedCommander) journalDone(e managedEntry) bool {
	err := m.journal.append(e)
	if err == nil {
		return true
	}
	m.logf("could not write the managed command journal: %s", cleanReason(err))
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unjournaled == nil {
		m.unjournaled = map[string]managedResult{}
	}
	m.unjournaled[e.ID] = *e.Result
	return false
}

func (m *managedCommander) unjournaledResult(id string) (managedResult, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res, ok := m.unjournaled[id]
	return res, ok
}

// act runs a create, a stop or a remove and words its result. The caller
// holds actMu and the sandbox's lock.
func (m *managedCommander) act(ctx context.Context, cmd hoststmt.ManagedCommand, record managedRecord) managedResult {
	switch cmd.Kind {
	case hoststmt.ManagedCreate:
		return m.create(ctx, cmd, record)
	case hoststmt.ManagedStop, hoststmt.ManagedRemove:
	default:
		// A kind that verifies and that this agent does not run. Named here,
		// so that no kind falls through to the remove below.
		return managedResult{Detail: "this version of brig does not run " + cmd.Kind + "; nothing was done", Result: record}
	}
	why, gone := m.refMismatch(cmd)
	if why != "" {
		return managedResult{Detail: why, Result: record}
	}
	var last func() string
	if gone {
		last = func() string { return m.stillGone(cmd.Sandbox) }
	}
	m.stopExecs(cmd.Sandbox)
	m.endTerminalOf(cmd.Sandbox)
	var rb readBack
	if cmd.Kind == hoststmt.ManagedStop {
		rb = m.stop(cmd.Sandbox, last)
	} else {
		rb = m.remove(cmd.Sandbox, last)
	}
	detail := rb.Detail
	if detail == "" {
		// The deployment refuses a result with no detail.
		detail = "the " + cmd.Kind + " ran; the sandbox reads back as " + rb.State
	}
	return managedResult{Confirmed: rb.Confirmed, Detail: detail, Result: record}
}

// refuse answers a command that failed before it could be verified, with
// what its statement claims and the fixed reason.
func (m *managedCommander) refuse(ctx context.Context, id string, c managedClaim, reason string) {
	m.logf("refused managed command %s: %s", id, reason)
	m.post(ctx, id, managedResult{Detail: reason, Result: managedRecord{Op: c.Kind, Sandbox: c.Sandbox, Nonce: c.Nonce}})
}

// post sends a result on the signed result route. One that fails is not kept
// to send again: the deployment delivers the command until it has an answer,
// and the journal answers the redelivery, or unjournaled when the journal
// could not take the result.
func (m *managedCommander) post(ctx context.Context, id string, res managedResult) {
	ctx, cancel := postContext(ctx)
	defer cancel()
	err := m.client.PostCommandResult(ctx, id, res)
	if err == nil || errors.Is(err, controlroom.ErrCommandID) {
		return
	}
	m.logf("could not send the result of command %s: %s", id, cleanReason(err))
}

// isManagedType reports whether typ is a version of the managed host command
// that this agent takes.
func isManagedType(typ string) bool {
	return typ == hoststmt.ManagedCommandType || typ == hoststmt.ManagedCommandV1Type
}

// checkManaged verifies a managed host command of either version, by the
// check of the version its type claims. Each check refuses the other's type.
func (m *managedCommander) checkManaged(stmt, sig []byte, now time.Time) (hoststmt.ManagedCommand, error) {
	if peekType(stmt) != hoststmt.ManagedCommandV1Type {
		return hoststmt.CheckManaged(stmt, sig, m.pub, m.expect, now)
	}
	cmd, err := hoststmt.CheckManagedV1(stmt, sig, m.pub, m.expect, now)
	if err != nil {
		return hoststmt.ManagedCommand{}, err
	}
	return cmd.Managed(), nil
}

// peekType is the type a statement claims, read before it is verified.
func peekType(stmt []byte) string {
	var typed struct {
		Type string `json:"type"`
	}
	_ = json.Unmarshal(stmt, &typed)
	return typed.Type
}

// managedClaim is what a managed statement says about itself, read before it
// is verified, so a refusal names what was refused. Nothing read here is
// acted on.
type managedClaim struct {
	Kind    string `json:"kind"`
	Sandbox string `json:"sandbox"`
	Nonce   string `json:"nonce"`
}

func peekManaged(stmt []byte) managedClaim {
	var c managedClaim
	_ = json.Unmarshal(stmt, &c)
	return c
}

// keyedLocks is one mutex for each key in use, dropped once no one holds or
// waits for it.
type keyedLocks struct {
	mu sync.Mutex
	m  map[string]*keyedLock
}

type keyedLock struct {
	sync.Mutex
	users int
}

// lock takes the mutex of key and returns its release.
func (k *keyedLocks) lock(key string) func() {
	k.mu.Lock()
	if k.m == nil {
		k.m = map[string]*keyedLock{}
	}
	l := k.m[key]
	if l == nil {
		l = &keyedLock{}
		k.m[key] = l
	}
	l.users++
	k.mu.Unlock()
	l.Lock()
	return func() {
		l.Unlock()
		k.mu.Lock()
		if l.users--; l.users == 0 {
			delete(k.m, key)
		}
		k.mu.Unlock()
	}
}
