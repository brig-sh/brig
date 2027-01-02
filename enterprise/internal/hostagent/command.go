// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/wrap"
)

// The command loop's cadence: a pause between polls that answered, and the
// back-off after a poll that failed, from pollRetryMin doubling to pollRetryMax.
const (
	pollGap      = 2 * time.Second
	pollRetryMin = 2 * time.Second
	pollRetryMax = 60 * time.Second
)

// The refusal reasons the agent adds to those of hoststmt.Check.
const (
	reasonUnsigned       = "unsigned"
	reasonMalformed      = "malformed"
	reasonUnknownSandbox = "unknown_sandbox"
	reasonWrongBoot      = "wrong_boot"
	reasonNotRecorded    = "nonce_not_recorded"
	// reasonSandboxCreating answers a command that does not end a create,
	// delivered while a create of its sandbox is in progress.
	reasonSandboxCreating = "sandbox_creating"
)

// endsCreate reports whether a command of op ends a create of its sandbox that
// is in progress. It names the ops that do, so that an op added to the catalog
// ends none until it is listed here.
func endsCreate(op string) bool {
	return op == hoststmt.OpKill || op == hoststmt.OpRevokeCredentials
}

// refusedWhileCreating reports whether a command of op is not to run because a
// create of its sandbox is in progress, as creating says.
func refusedWhileCreating(op string, creating bool) bool {
	return creating && !endsCreate(op)
}

// The poll refusals that mean this host takes no commands. The agent stops
// polling for the rest of its run and goes on reporting.
var noCommandCodes = map[string]bool{"report_only_host": true, "contain_not_granted": true}

// commandClient is the part of the controlroom client the command loop uses.
type commandClient interface {
	PollCommands(ctx context.Context) ([]controlroom.Command, error)
	PostCommandResult(ctx context.Context, id string, result any) error
}

// commandResult is the payload of a command's result.
type commandResult struct {
	Confirmed bool         `json:"confirmed"`
	Detail    string       `json:"detail"`
	Result    resultRecord `json:"result"`
}

// resultRecord is what the agent read back, and whether it refused.
type resultRecord struct {
	Op         string `json:"op"`
	Sandbox    string `json:"sandbox"`
	BootID     string `json:"boot_id"`
	Nonce      string `json:"nonce"`
	State      string `json:"state"`
	VerifiedBy string `json:"verified_by"`
	Refused    string `json:"refused"`
}

// bootInfo is what Brig knows of a sandbox's current boot: when it booted, or
// zero when Brig holds no boot record for it, and the image it booted with the
// signature check it booted under, which the report carries to the Control Room.
type bootInfo struct {
	BootedAt time.Time
	// NoHostCredentials is brig's mark that the sandbox holds no credential of
	// this host.
	NoHostCredentials bool
	// Home is the guest home of that boot, or, with BootedAt zero, of one that
	// brig has begun. Empty when an older brig booted it. It never leaves the
	// host.
	Home string
	// ImageDigest is the digest of the image the sandbox booted, or empty when
	// the record holds none.
	ImageDigest string
	// VerificationOutcome and VerificationMode are Brig's own words for the
	// image signature check: the outcome (verified, not-ours and the rest) and
	// the mode (off, warn, require).
	VerificationOutcome string
	VerificationMode    string
	// Relaxation is what a relaxation let the sandbox start with, or nil.
	Relaxation *wrap.BootRelaxation
}

// commander takes the deployment's containment commands: it polls, verifies
// each command against the pinned key, runs the two ops of the closed catalog,
// journals every command it took or refused, and posts each result on the
// batch chain. It runs one command at a time.
type commander struct {
	client     commandClient
	stateDir   string
	scan       lineScan // reads the command journal
	deployment string
	pub        *compsig.PublicKey
	expect     hoststmt.CommandExpect
	nonces     hoststmt.NonceStore
	now        func() time.Time
	logf       func(string, ...any)
	// permitted reports whether commands may still be taken: the kept lease
	// grants contain and the person accepted. It is asked before each poll, so
	// a lease renewed without contain ends the polling.
	permitted func() bool
	// ready is closed once the command loop may start; nil starts it at once.
	ready <-chan struct{}
	// live reports whether a sandbox is live and this deployment's, and if so
	// the boot that makes it so.
	live func(sandbox string) (time.Time, bool)
	// boot reads the sandbox's boot record afresh, just before an op runs.
	boot func(sandbox string) bootInfo
	// bound reads the run journal afresh, just before an op runs, and
	// reports the boot it binds the sandbox to for this deployment now.
	bound func(sandbox string) (time.Time, bool)
	// created is asked for a sandbox that live does not hold, on a managed host
	// alone and nil elsewhere: the boot of a running sandbox that the agent's own
	// record of a create holds, while brig's boot records hold none. It then
	// takes the place of the boot record, before the op too. See runsUnrecorded.
	created func(sandbox string) (time.Time, bool)
	kill    func(sandbox string) readBack
	revoke  func(sandbox, issuedBy string) readBack
	sleep   func(ctx context.Context, d time.Duration) bool
	// creating is set on a managed host, on the copy that answers one command:
	// a create of the sandbox it names is in progress. See answerWhileCreating.
	creating bool
}

// run polls until ctx ends, commands are no longer permitted, or the
// deployment says this host takes none.
func (c *commander) run(ctx context.Context) {
	if c.ready != nil {
		select {
		case <-ctx.Done():
			return
		case <-c.ready:
		}
	}
	backoff := time.Duration(0)
	for ctx.Err() == nil {
		if !c.permitted() {
			c.logf("containment commands are no longer permitted; not polling")
			return
		}
		cmds, err := c.client.PollCommands(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var se *controlroom.StatusError
			if errors.As(err, &se) && se.Status == http.StatusForbidden && noCommandCodes[se.Code] {
				c.logf("the deployment takes no containment commands from this host (%s); not polling", se.Code)
				return
			}
			if backoff == 0 {
				backoff = pollRetryMin
			} else {
				backoff = min(2*backoff, pollRetryMax)
			}
			c.logf("the command poll failed: %s; polling again in %s", cleanReason(err), backoff)
			if !c.sleep(ctx, backoff) {
				return
			}
			continue
		}
		backoff = 0
		for _, cmd := range cmds {
			if ctx.Err() != nil {
				return
			}
			c.handle(ctx, cmd)
		}
		if !c.sleep(ctx, pollGap) {
			return
		}
	}
}

// handle answers one delivered command. A command id this host already
// handled is answered with the result its journal line records: the
// deployment delivers a command again, signed afresh with a new nonce, until it
// has a result, and running it again would act twice on one command, while
// checking it again would refuse its first nonce as replayed after a restart.
// Any other command is verified, run when it passes, and journaled and
// answered either way.
//
// When the journal cannot be read, whether the command was handled is not
// known. It is then neither run nor answered, and the deployment delivers it
// again.
func (c *commander) handle(ctx context.Context, raw controlroom.Command) {
	if res, ok := c.answer(raw); ok {
		c.post(ctx, raw.ID, res)
	}
}

// answer is handle but for the post: it returns the result to post, so that a
// caller can give up its locks first. ok is false when the journal could not
// be read, and the command is then not answered.
func (c *commander) answer(raw controlroom.Command) (res commandResult, ok bool) {
	return c.answerAmended(raw, func(e CommandEntry) CommandEntry { return e })
}

// answerAmended is answer, but a command that the journal does not answer has
// its line passed through amend: see decideAmended.
func (c *commander) answerAmended(raw controlroom.Command, amend func(CommandEntry) CommandEntry) (res commandResult, ok bool) {
	prev, seen, err := findCommand(c.scan, c.stateDir, c.deployment, raw.ID)
	if err != nil {
		c.logUnread(raw.ID, err)
		return commandResult{}, false
	}
	if seen && !decideAgain(prev, raw) {
		return resultOf(prev), true
	}
	return c.decideAmended(raw, amend), true
}

// decideAmended decides a command that the journal is known not to answer, and
// passes its line through amend before it is journaled. It returns the result
// to post. It does not read the journal, so a read that fails cannot keep a
// command that has already ended a create from its answer.
func (c *commander) decideAmended(raw controlroom.Command, amend func(CommandEntry) CommandEntry) commandResult {
	entry := amend(c.decide(raw))
	c.journal(entry)
	c.logDecided(entry)
	return resultOf(entry)
}

// journal writes the line of a decided command. One that cannot be written is
// logged, and the command is answered all the same.
func (c *commander) journal(e CommandEntry) {
	if err := appendCommand(c.stateDir, e); err != nil {
		c.logf("could not write the command journal: %s", cleanReason(err))
	}
}

// logDecided says what was decided for a command.
func (c *commander) logDecided(e CommandEntry) {
	if e.Outcome == OutcomeRefused {
		c.logf("refused command %s (%s): %s", e.ID, e.Op, e.Reason)
	} else {
		c.logf("ran command %s: %s %s, %s", e.ID, e.Op, e.Sandbox, e.Outcome)
	}
}

// logUnread says that command id was left alone because the command journal
// could not be read.
func (c *commander) logUnread(id string, err error) {
	c.logf("did not run command %s: could not read the command journal: %s", id, cleanReason(err))
}

// decideAgain reports whether a command refused before is decided again when it
// is delivered again, not answered from the journal. Answered from the journal, a
// kill refused once for a full disk would never run. Only a refusal local to this
// host that can pass qualifies. A nonce that could not be recorded was not spent,
// so the same statement is decided again. A sandbox missing from the listing is
// decided again only under a fresh nonce: the first decision spent the old one, so
// the same statement would only come back as replayed.
func decideAgain(prev CommandEntry, raw controlroom.Command) bool {
	if prev.Outcome != OutcomeRefused {
		return false
	}
	switch prev.Reason {
	case reasonNotRecorded:
		return true
	case reasonUnknownSandbox:
		stmt, err := base64.StdEncoding.DecodeString(raw.Statement)
		return err == nil && peekClaim(stmt).Nonce != prev.Nonce
	}
	return false
}

// readOnlyNonces is a nonce store that records nothing, for a check of a
// command that is decided for good later.
type readOnlyNonces struct{ hoststmt.NonceStore }

func (readOnlyNonces) Remember(string, time.Time) error { return nil }

// mayAct reports whether raw is a command this host has yet to act on, for a
// sandbox that began to be made at began: it verifies, was not answered
// before, is no replay, and was not first issued for an earlier sandbox of the
// name. It spends no nonce and writes nothing, as handle decides the command
// again. A create is ended only on a command that passes, as one ended on a
// command that is then refused would have been stopped by nobody.
//
// unread is the error of a journal that could not be read, which does not say
// whether raw was answered before. raw is then judged without that: ending a
// create that can be asked for again is safer than letting one boot that a
// kill was for. The nonce of a command decided before still refuses the same
// statement, and its first issue one that is for an earlier sandbox.
func (c *commander) mayAct(raw controlroom.Command, began time.Time) (acts bool, unread error) {
	prev, seen, unread := findCommand(c.scan, c.stateDir, c.deployment, raw.ID)
	if unread == nil && seen && !decideAgain(prev, raw) {
		return false, nil
	}
	stmt, err1 := base64.StdEncoding.DecodeString(raw.Statement)
	sig, err2 := base64.StdEncoding.DecodeString(raw.Signature)
	if err1 != nil || err2 != nil {
		return false, unread
	}
	cmd, err := hoststmt.Check(stmt, sig, c.pub, c.expect, c.now(), readOnlyNonces{c.nonces})
	return err == nil && !wrongBoot(cmd, bootInfo{BootedAt: began}), unread
}

// resultOf is the result a journal line records. The first answer to a
// command and every later one are built here from the same line, so a
// redelivery is answered with exactly what was posted first.
func resultOf(e CommandEntry) commandResult {
	r := commandResult{Detail: e.Detail, Confirmed: e.Outcome == OutcomeConfirmed, Result: resultRecord{
		Op: e.Op, Sandbox: e.Sandbox, BootID: e.BootID, Nonce: e.Nonce, State: e.State, VerifiedBy: "agent",
	}}
	if e.Outcome == OutcomeRefused {
		r.Result.Refused = e.Reason
	}
	return r
}

// decide verifies raw and, when it passes, runs it. It returns the journal
// line, which holds everything the result says.
func (c *commander) decide(raw controlroom.Command) CommandEntry {
	e := c.verifyAndRun(raw)
	// The deployment refuses a result with no detail, so a line whose op or
	// refusal gave none still says what happened.
	if e.Detail == "" {
		e.Detail = "the " + e.Op + " ran; the sandbox reads back as " + e.State
	}
	return e
}

func (c *commander) verifyAndRun(raw controlroom.Command) CommandEntry {
	now := c.now()
	entry := CommandEntry{Time: now.UTC(), Deployment: c.deployment, ID: raw.ID}
	refuse := func(reason, detail string, claimed claim) CommandEntry {
		entry.Op, entry.Sandbox, entry.IssuedBy = claimed.Op, claimed.Sandbox, claimed.IssuedBy
		entry.BootID, entry.Nonce = claimed.BootID, claimed.Nonce
		entry.Outcome, entry.Reason, entry.Detail = OutcomeRefused, reason, detail
		return entry
	}

	if !controlroom.ValidCommandID(raw.ID) {
		// Its result could not be addressed, so the deployment would never hear
		// what a command run under this id did.
		return refuse(reasonMalformed, "the command id is not valid", claim{})
	}
	if raw.Statement == "" || raw.Signature == "" {
		return refuse(reasonUnsigned, "the command carries no statement or no signature", claim{})
	}
	stmt, err1 := base64.StdEncoding.DecodeString(raw.Statement)
	sig, err2 := base64.StdEncoding.DecodeString(raw.Signature)
	if err1 != nil || err2 != nil {
		return refuse(reasonMalformed, "the command's statement or signature is not base64", claim{})
	}
	claimed := peekClaim(stmt)
	// Read once for every line from here on: for a command that verifies, it
	// is the time the statement signs.
	entry.CommandIssuedAt = claimed.issuedAt()
	cmd, err := hoststmt.Check(stmt, sig, c.pub, c.expect, now, c.nonces)
	if err != nil {
		var ce *hoststmt.RefusalError
		if errors.As(err, &ce) {
			return refuse(ce.Reason, ce.Error(), claimed)
		}
		// The nonce could not be recorded, so a replay could not be refused
		// later: the command is not run.
		return refuse(reasonNotRecorded, "the command's nonce could not be recorded: "+cleanReason(err), claimed)
	}
	verified := claim{Op: cmd.Op, Sandbox: cmd.Sandbox, IssuedBy: cmd.IssuedBy, BootID: cmd.BootID, Nonce: cmd.Nonce}
	// Before the sandbox is looked for: a create may not have booted it yet.
	if refusedWhileCreating(cmd.Op, c.creating) {
		return refuse(reasonSandboxCreating, "a create of the sandbox is in progress", verified)
	}
	owned, ok := c.live(cmd.Sandbox)
	recorded := func() bool {
		b := c.boot(cmd.Sandbox)
		return !b.BootedAt.IsZero() && b.BootedAt.Equal(owned)
	}
	if !ok && c.created != nil {
		if owned, ok = c.created(cmd.Sandbox); ok {
			recorded = func() bool {
				at, ok := c.created(cmd.Sandbox)
				return ok && at.Equal(owned)
			}
		}
	}
	if !ok {
		return refuse(reasonUnknownSandbox, "this host reports no such sandbox for this deployment", verified)
	}
	if wrongBoot(cmd, bootInfo{BootedAt: owned}) {
		return refuse(reasonWrongBoot, "the command is for another boot of the sandbox", verified)
	}
	// The sandbox was this deployment's when the view last read it, which can
	// be a tick ago. A sandbox of the same name booted since, for another
	// deployment or for none, is not, and neither is one a run for another
	// deployment attached to since, which writes a journal line and no boot.
	// So the boot record and the run journal are both read again just before
	// the op, and the op runs only on the boot the decision was made on, while
	// the journal still binds it to this deployment.
	if !recorded() {
		return refuse(reasonUnknownSandbox, "the sandbox booted again, or its boot record went, after the command was checked", verified)
	}
	if at, ok := c.bound(cmd.Sandbox); !ok || !at.Equal(owned) {
		return refuse(reasonUnknownSandbox, "a run for another deployment took the sandbox after the command was checked", verified)
	}

	var rb readBack
	switch cmd.Op {
	case hoststmt.OpKill:
		rb = c.kill(cmd.Sandbox)
	case hoststmt.OpRevokeCredentials:
		rb = c.revoke(cmd.Sandbox, cmd.IssuedBy)
	default:
		// Check admits only the catalog; this is the backstop should it grow.
		return refuse(hoststmt.ErrCmdUnknownOp.Reason, hoststmt.ErrCmdUnknownOp.Error(), verified)
	}
	entry.Op, entry.Sandbox, entry.IssuedBy = cmd.Op, cmd.Sandbox, cmd.IssuedBy
	entry.BootID, entry.Nonce = cmd.BootID, cmd.Nonce
	entry.Outcome, entry.State, entry.Detail = OutcomeUnconfirmed, rb.State, rb.Detail
	if rb.Confirmed {
		entry.Outcome = OutcomeConfirmed
	}
	return entry
}

// wrongBoot reports whether cmd was meant for an earlier sandbox of the same
// name: it was first issued before the current boot, beyond the clock skew a
// command may have. The time compared is command_issued_at, which a
// redelivery keeps. issued_at is signed afresh on each redelivery, so an old
// kill delivered again after a new sandbox of the same name started passed
// this check on it and killed the new sandbox.
func wrongBoot(cmd hoststmt.Command, b bootInfo) bool {
	return !b.BootedAt.IsZero() && cmd.CommandIssuedAt.Add(hoststmt.CommandSkew).Before(b.BootedAt)
}

// post sends a result. One that fails is not kept to try again: the
// deployment delivers the command again until it has a result, and each
// delivery posts it once more. A queue of its own once grew a copy per poll
// and sent each copy every two seconds.
func (c *commander) post(ctx context.Context, id string, res commandResult) {
	err := c.client.PostCommandResult(ctx, id, res)
	if err == nil || errors.Is(err, controlroom.ErrCommandID) {
		return
	}
	c.logf("could not send the result of command %s: %s", id, cleanReason(err))
}

// claim is what a statement says about itself, read before or after it is
// verified.
type claim struct {
	Op       string `json:"op"`
	Sandbox  string `json:"sandbox"`
	IssuedBy string `json:"issued_by"`
	BootID   string `json:"boot_id"`
	Nonce    string `json:"nonce"`
	// CommandIssuedAt is kept as written: a time that does not parse would
	// otherwise cost the fields after it.
	CommandIssuedAt string `json:"command_issued_at"`
}

// issuedAt is when the statement says its command was first issued, or zero
// when it does not say so in the one spelling a verified statement has: UTC,
// to the whole second. A claim is read before its statement is verified, and
// the time goes into the journal line of a refusal. Another spelling can
// parse to a time that JSON cannot write, an offset of 24 hours or a year
// past 9999 once in UTC, and the refusal of that statement would then be
// kept out of the journal.
func (c claim) issuedAt() time.Time {
	t, err := time.Parse(time.RFC3339, c.CommandIssuedAt)
	if err != nil || c.CommandIssuedAt != t.UTC().Format(time.RFC3339) {
		return time.Time{}
	}
	return t.UTC()
}

// peekClaim reads the fields of an unverified statement for the journal and the
// result, so a refusal says what was refused. Nothing read here is acted on.
func peekClaim(stmt []byte) claim {
	var c claim
	_ = json.Unmarshal(stmt, &c)
	return c
}

// sleepCtx waits d, or until ctx ends; it reports whether the wait finished.
func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// bootRecords reads what Brig knows of each sandbox's boot from its boot
// records, keyed by sandbox name. A record that cannot be read is no record.
func bootRecords() map[string]bootInfo {
	recs := wrap.BootRecords()
	out := make(map[string]bootInfo, len(recs))
	for name, rec := range recs {
		out[name] = bootInfo{
			BootedAt:            rec.BootedAt,
			Home:                rec.Home,
			ImageDigest:         rec.Image.Digest,
			VerificationOutcome: rec.Image.Verification.Outcome,
			VerificationMode:    rec.Image.Verification.Mode,
			Relaxation:          rec.Relaxation,
			NoHostCredentials:   rec.NoHostCredentials,
		}
	}
	return out
}

// containPermitted reports whether the agent may take commands: the person
// accepted at login and the kept lease, verified now, grants contain. A
// declined or unasked consent wins over any lease.
//
// A managed host is the exception. No person owns the machine, so none is
// asked: the managed lease is the permission, and commands are taken only
// while the managed gate is open. ml, which is nil on a laptop, holds that
// lease and is asked, not the lease on disk: when a new lease cannot be
// written, the disk still holds the one before it, which may grant more or
// expire sooner than the one that opens and closes the gate for reports.
func containPermitted(rec hostlease.HostRecord, leases *hostlease.LeaseStore, ml *managedLeaser, now time.Time) bool {
	if rec.Managed {
		return ml != nil && ml.usable(now)
	}
	if rec.Contain != hostlease.ContainAccepted {
		return false
	}
	l, err := leases.Verified(rec, now)
	return err == nil && !l.Expired(now) && l.Grants(hostlease.CapabilityContain)
}
