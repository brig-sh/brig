// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// reasonWrongCommand answers a verified statement delivered under an id
// other than the command id it signs.
const reasonWrongCommand = "wrong_command"

// journalPruneEvery is how often a running agent prunes its managed command
// journal of lines past their keep time.
const journalPruneEvery = time.Hour

// managedCapabilities is what a managed host announces on every poll. The
// deployment replaces its record of them with each poll, so the list is sent
// each time, not once. It is empty while the agent runs no create: a
// deployment that sends creates to the hosts that announce sandbox_policy
// would get a failed answer for each.
var managedCapabilities []string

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
// a kill needs.
const (
	maxManagedInFlight = 8
	maxHostInFlight    = 8
)

// managedClient is the part of the controlroom client the managed command
// loop uses.
type managedClient interface {
	PollCommandsWith(ctx context.Context, capabilities []string) ([]controlroom.Command, error)
	PostCommandResult(ctx context.Context, id string, result any) error
}

// managedResult is the payload of a managed command's result. It has no
// refused key: the deployment refuses one on a managed command, and a
// command the host would not run is answered confirmed false with its reason
// in the detail.
type managedResult struct {
	Confirmed bool          `json:"confirmed"`
	Detail    string        `json:"detail"`
	Result    managedRecord `json:"result"`
}

// managedRecord names the command a result answers.
type managedRecord struct {
	Op      string `json:"op"`
	Sandbox string `json:"sandbox"`
	Nonce   string `json:"nonce"`
}

// managedCommander takes a managed host's commands. It polls while the
// managed gate is open and hands each command to a goroutine of its own, so
// a slow stop does not hold up the poll or a kill of another sandbox. Two
// commands for one sandbox run one after the other, and so do any two stops
// or removes. A stop or remove that waits for another holds nothing a kill
// needs, so a kill waits only for one of its own sandbox that has started,
// and for any other kill or credential revoke, as those run one at a time
// among themselves.
//
// A brig.host-command/v0 statement, a kill or a credential revoke, goes to
// host, the commander a laptop uses, with its journal and its nonce store.
// A brig.managed-host-command/v0 statement is verified with CheckManaged and
// guarded by journal.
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
	// locks.
	permitted func() bool
	// ready is closed once the first report went out.
	ready <-chan struct{}
	// askLease makes the managed leaser ask for a lease at its next step.
	askLease func()
	stop     func(sandbox string) readBack
	remove   func(sandbox string) readBack
	sleep    func(ctx context.Context, d time.Duration) bool

	locks keyedLocks
	// hostMu runs one host command at a time: host's nonce store reads and
	// rewrites one file for each check, and two at once could lose a nonce.
	hostMu sync.Mutex
	// actMu runs one stop or remove at a time, whatever its sandbox: each
	// reads and rewrites whole files that every sandbox shares, such as the
	// session index, and two at once could lose one's change. It is taken
	// before the sandbox's lock, never after, so a stop or remove that waits
	// here does not hold up a kill of its own sandbox. A host command does
	// not take it, so a kill does not wait for a slow stop of another
	// sandbox.
	actMu sync.Mutex

	// mu guards the commands in flight, by id, the count of each class, and
	// unjournaled.
	mu              sync.Mutex
	inFlight        map[string]bool
	managedInFlight int
	hostInFlight    int
	// unjournaled is the result of each command whose done line could not be
	// written, by id, for this agent's life. The journal holds at most its
	// accepted line, and a redelivery answered from that would run the command
	// again, or answer that it failed once past its not_after.
	unjournaled map[string]managedResult
	wg          sync.WaitGroup
}

// run polls until ctx ends. It returns only once every command it started
// is done, so no journal line or result is cut off half written.
func (m *managedCommander) run(ctx context.Context) {
	defer m.wg.Wait()
	select {
	case <-ctx.Done():
		return
	case <-m.ready:
	}
	var pruned time.Time
	backoff := time.Duration(0)
	closed := false
	// grantRefused is whether a poll was refused for want of a grant since one
	// was last accepted.
	grantRefused := false
	for ctx.Err() == nil {
		// Pruned at start and then hourly, so a long-lived agent's journal,
		// which find reads whole, stays at about a day of commands.
		if now := m.now(); pruned.IsZero() || now.Sub(pruned) >= journalPruneEvery {
			pruned = now
			if err := m.journal.prune(now); err != nil {
				m.logf("could not prune the managed command journal: %s", cleanReason(err))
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
		cmds, err := m.client.PollCommandsWith(ctx, managedCapabilities)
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
		for _, cmd := range cmds {
			m.dispatch(ctx, cmd)
		}
		if !m.sleep(ctx, pollGap) {
			return
		}
	}
}

// dispatch starts one delivered command in its own goroutine, unless it is
// already in flight or the bound of its class is reached.
func (m *managedCommander) dispatch(ctx context.Context, raw controlroom.Command) {
	// A run's values come only with an exec, which this agent does not run
	// yet. They are secrets, so they are dropped here, before anything could
	// log or journal them.
	raw.Env = nil
	if !controlroom.ValidCommandID(raw.ID) {
		// No result can be addressed to it, so the deployment would never
		// hear what a command run under this id did.
		m.logf("dropped a delivered command whose id is not valid")
		return
	}
	// The class is what the statement claims, before it is verified. It only
	// picks which bound the command counts against.
	count, bound := &m.managedInFlight, maxManagedInFlight
	if stmt, err := base64.StdEncoding.DecodeString(raw.Statement); err == nil && peekType(stmt) == hoststmt.CommandType {
		count, bound = &m.hostInFlight, maxHostInFlight
	}
	m.mu.Lock()
	if m.inFlight == nil {
		m.inFlight = map[string]bool{}
	}
	// The deployment delivers a command on each poll until it is answered,
	// so one still being acted on comes again meanwhile.
	if m.inFlight[raw.ID] || *count >= bound {
		m.mu.Unlock()
		return
	}
	m.inFlight[raw.ID] = true
	*count++
	m.mu.Unlock()
	m.wg.Add(1)
	go func() {
		defer m.wg.Done()
		defer func() {
			m.mu.Lock()
			delete(m.inFlight, raw.ID)
			*count--
			m.mu.Unlock()
		}()
		m.handle(ctx, raw)
	}()
}

// handle sends one command by the type its statement claims. A host command
// goes to host whatever its signature looks like, so that one with none is
// journaled and answered as a laptop's is. Only a statement that is no host
// command gets the managed answer to one that is malformed.
func (m *managedCommander) handle(ctx context.Context, raw controlroom.Command) {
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
	if peekType(stmt) != hoststmt.ManagedCommandType {
		m.refuse(ctx, raw.ID, peekManaged(stmt), hoststmt.ErrManagedWrongType.Reason)
		return
	}
	m.handleManaged(ctx, raw.ID, stmt, sig)
}

// handleHost hands a kill or a credential revoke to host once it is its turn.
func (m *managedCommander) handleHost(ctx context.Context, raw controlroom.Command, stmt []byte) {
	// The lock is keyed by what the statement claims, before it is verified;
	// it only orders work, and host verifies before it acts.
	unlock := m.locks.lock(peekClaim(stmt).Sandbox)
	defer unlock()
	m.hostMu.Lock()
	defer m.hostMu.Unlock()
	// Judged again now that both locks are held, as for a managed command: see
	// handleManaged.
	if !m.permitted() {
		m.logf("did not run host command %s: the managed lease no longer allows it", raw.ID)
		return
	}
	// The agent was told to stop while the command waited its turn. run waits
	// for every command, so without this each one queued would still run, one
	// after the other. The deployment delivers it again to the next agent.
	if ctx.Err() != nil {
		m.logf("did not run host command %s: the agent is stopping", raw.ID)
		return
	}
	m.host.handle(ctx, raw)
}

// handleManaged verifies a managed command, looks it up in the journal, and
// answers it: from the journal when it was answered before, and otherwise
// by acting on it or saying why not.
//
// A command that fails verification is answered with its refusal code and is
// not journaled. Its id is the deployment's, and a forged statement under a
// real command's id must not leave a line that would answer the real one.
// The same bytes delivered again fail the same way.
func (m *managedCommander) handleManaged(ctx context.Context, id string, stmt, sig []byte) {
	now := m.now()
	cmd, err := hoststmt.CheckManaged(stmt, sig, m.pub, m.expect, now)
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
		return
	}
	if seen && prev.State == managedDone && prev.Result != nil {
		// Answered before; the answer was lost. It is posted again as it
		// was, and nothing is acted on.
		m.post(ctx, id, *prev.Result)
		return
	}
	acts := cmd.Kind == hoststmt.ManagedStop || cmd.Kind == hoststmt.ManagedRemove
	expired := cmd.Expired(now)
	queued := acts && !expired
	releaseAct := func() {}
	if queued {
		// Before the sandbox's lock: see actMu.
		m.actMu.Lock()
		releaseAct = sync.OnceFunc(m.actMu.Unlock)
		defer releaseAct()
	}
	unlock := sync.OnceFunc(m.locks.lock(cmd.Sandbox))
	defer unlock()
	// Judged again now that both locks are held: the wait for them can
	// outlast not_after, and nothing may run past it.
	expired = expired || cmd.Expired(m.now())
	// So can the managed gate: the lease may have expired, or a new one may
	// grant less. Nothing is journaled or answered then, so the deployment
	// delivers the command again once the gate opens. This is asked for every
	// kind, one that acts on nothing included: all of what follows journals
	// the command and answers it.
	if !m.permitted() {
		m.logf("did not run managed command %s: the managed lease no longer allows it", id)
		return
	}
	// The agent was told to stop while the command waited its turn. It only
	// lets a command already started finish: this one has not, and the
	// deployment delivers it again to the next agent. One that expired
	// meanwhile runs nothing, and is answered so below.
	if queued && !expired && ctx.Err() != nil {
		m.logf("did not run managed command %s: the agent is stopping", id)
		return
	}
	entry := managedEntry{ID: id, Kind: cmd.Kind, Sandbox: cmd.Sandbox, Nonce: cmd.Nonce, NotAfter: cmd.NotAfter}
	var res managedResult
	switch {
	case seen && (!acts || expired):
		// Accepted, and the agent died before it was done. Only a stop or
		// a remove is ever accepted.
		res = managedResult{Detail: "the agent stopped while it acted on the command, and the command is now past its not_after", Result: record}
	case seen:
		// A stop or a remove is idempotent on the runtime, so acting again
		// on one the agent died during is safe, while it is still valid.
		res = m.act(cmd, record)
	case expired:
		// Only a command the journal does not know is judged by its
		// not_after: one it knows is answered as above, however late.
		res = managedResult{Detail: "expired", Result: record}
	case !acts:
		res = managedResult{Detail: "this agent does not run " + cmd.Kind + " yet", Result: record}
	default:
		entry.Time, entry.State = now.UTC(), managedAccepted
		if err := m.journal.append(entry); err != nil {
			m.logf("could not write the managed command journal: %s", cleanReason(err))
			releaseAct()
			unlock()
			m.post(ctx, id, managedResult{Detail: errJournal.Error(), Result: record})
			return
		}
		res = m.act(cmd, record)
	}
	// Both locks are released before the result is posted, so that no other
	// command waits for the deployment to answer. The next stop or remove of
	// this sandbox waits for the sandbox's lock while it holds actMu, so that
	// lock held through the post would hold up those of every sandbox. It is
	// held until the done line is written, after the act it records.
	releaseAct()
	entry.Time, entry.State, entry.Result = m.now().UTC(), managedDone, &res
	if err := m.journal.append(entry); err != nil {
		m.logf("could not write the managed command journal: %s", cleanReason(err))
		m.keepUnjournaled(id, res)
	}
	unlock()
	outcome := "failed"
	if res.Confirmed {
		outcome = "confirmed"
	}
	m.logf("managed command %s: %s %s, %s: %s", id, cmd.Kind, cmd.Sandbox, outcome, res.Detail)
	m.post(ctx, id, res)
}

// keepUnjournaled keeps the result of a command whose done line could not be
// written, to answer a redelivery with.
func (m *managedCommander) keepUnjournaled(id string, res managedResult) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.unjournaled == nil {
		m.unjournaled = map[string]managedResult{}
	}
	m.unjournaled[id] = res
}

func (m *managedCommander) unjournaledResult(id string) (managedResult, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	res, ok := m.unjournaled[id]
	return res, ok
}

// act runs a stop or a remove and words its result. The caller holds actMu
// and the sandbox's lock.
func (m *managedCommander) act(cmd hoststmt.ManagedCommand, record managedRecord) managedResult {
	var rb readBack
	if cmd.Kind == hoststmt.ManagedStop {
		rb = m.stop(cmd.Sandbox)
	} else {
		rb = m.remove(cmd.Sandbox)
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
	err := m.client.PostCommandResult(ctx, id, res)
	if err == nil || errors.Is(err, controlroom.ErrCommandID) {
		return
	}
	m.logf("could not send the result of command %s: %s", id, cleanReason(err))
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
