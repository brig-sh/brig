// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"crypto/sha256"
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
)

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

// bootInfo is what Brig knows of a sandbox's current boot. ID is "" when Brig
// records no boot id for it, which today it never does; BootedAt is zero when
// it has no boot record.
type bootInfo struct {
	ID       string
	BootedAt time.Time
}

// commander takes the deployment's containment commands: it polls, verifies
// each command against the pinned key, runs the two ops of the closed catalog,
// journals every command it took or refused, and posts each result on the
// batch chain. It runs one command at a time.
type commander struct {
	client     commandClient
	stateDir   string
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
	// sandboxes is the sandboxes this agent reports for this deployment.
	sandboxes func() map[string]string
	boot      func(sandbox string) bootInfo
	kill      func(sandbox string) readBack
	revoke    func(sandbox, issuedBy string) readBack
	sleep     func(ctx context.Context, d time.Duration) bool

	// done holds the result of each command id already handled, with the digest
	// of what was delivered, so a command delivered again is answered with its
	// first result and not run twice.
	done map[string]handled
	// unsent are results whose post failed; each is tried again before the
	// next poll.
	unsent []unsentResult
}

type handled struct {
	digest [32]byte
	result commandResult
}

type unsentResult struct {
	id     string
	result commandResult
}

// maxUnsent bounds the results kept for a retry, so a deployment that never
// takes them cannot grow the agent without bound. The journal keeps them all.
const maxUnsent = 64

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
		c.retryUnsent(ctx)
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

// handle verifies one delivered command, runs it when it passes, and journals
// and reports the outcome either way.
func (c *commander) handle(ctx context.Context, raw controlroom.Command) {
	digest := sha256.Sum256([]byte(raw.Statement + "\x00" + raw.Signature))
	if prev, ok := c.done[raw.ID]; ok && prev.digest == digest {
		// The same command again, as when the deployment did not see the result:
		// the first result is the answer, and nothing is run or journaled again.
		c.post(ctx, raw.ID, prev.result)
		return
	}
	entry, res := c.decide(raw)
	if err := appendCommand(c.stateDir, entry); err != nil {
		c.logf("could not write the command journal: %s", cleanReason(err))
	}
	if entry.Outcome == OutcomeRefused {
		c.logf("refused command %s (%s): %s", raw.ID, entry.Op, entry.Reason)
	} else {
		c.logf("ran command %s: %s %s, %s", raw.ID, entry.Op, entry.Sandbox, entry.Outcome)
	}
	if c.done == nil {
		c.done = map[string]handled{}
	}
	c.done[raw.ID] = handled{digest: digest, result: res}
	c.post(ctx, raw.ID, res)
}

// decide verifies raw and, when it passes, runs it. It returns the journal line
// and the result to post.
func (c *commander) decide(raw controlroom.Command) (CommandEntry, commandResult) {
	now := c.now()
	entry := CommandEntry{Time: now.UTC(), Deployment: c.deployment, ID: raw.ID}
	refuse := func(reason, detail string, claimed claim) (CommandEntry, commandResult) {
		entry.Op, entry.Sandbox, entry.IssuedBy = claimed.Op, claimed.Sandbox, claimed.IssuedBy
		entry.Outcome, entry.Reason, entry.Detail = OutcomeRefused, reason, detail
		return entry, commandResult{Detail: detail, Result: resultRecord{
			Op: claimed.Op, Sandbox: claimed.Sandbox, BootID: claimed.BootID, Nonce: claimed.Nonce,
			VerifiedBy: "agent", Refused: reason,
		}}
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
	cmd, err := hoststmt.Check(stmt, sig, c.pub, c.expect, now, c.nonces)
	if err != nil {
		var ce *hoststmt.CommandError
		if errors.As(err, &ce) {
			return refuse(ce.Reason, ce.Error(), claimed)
		}
		// The nonce could not be recorded, so a replay could not be refused
		// later: the command is not run.
		return refuse(reasonNotRecorded, "the command's nonce could not be recorded: "+cleanReason(err), claimed)
	}
	verified := claim{Op: cmd.Op, Sandbox: cmd.Sandbox, IssuedBy: cmd.IssuedBy, BootID: cmd.BootID, Nonce: cmd.Nonce}
	if _, ok := c.sandboxes()[cmd.Sandbox]; !ok {
		return refuse(reasonUnknownSandbox, "this host reports no such sandbox for this deployment", verified)
	}
	if b := c.boot(cmd.Sandbox); wrongBoot(cmd, b) {
		return refuse(reasonWrongBoot, "the command is for another boot of the sandbox", verified)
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
	entry.Outcome, entry.State, entry.Detail = OutcomeUnconfirmed, rb.State, rb.Detail
	if rb.Confirmed {
		entry.Outcome = OutcomeConfirmed
	}
	return entry, commandResult{Confirmed: rb.Confirmed, Detail: rb.Detail, Result: resultRecord{
		Op: cmd.Op, Sandbox: cmd.Sandbox, BootID: cmd.BootID, Nonce: cmd.Nonce,
		State: rb.State, VerifiedBy: "agent",
	}}
}

// wrongBoot reports whether cmd is for a boot other than the sandbox's current
// one. Brig keeps no boot id today, so when it knows none the boot time stands
// in: a command issued before the current boot, beyond the clock skew a
// command may have, was meant for an earlier sandbox of the same name.
func wrongBoot(cmd hoststmt.Command, b bootInfo) bool {
	if b.ID != "" {
		return cmd.BootID != b.ID
	}
	return !b.BootedAt.IsZero() && cmd.IssuedAt.Add(hoststmt.CommandSkew).Before(b.BootedAt)
}

// post sends a result. One that fails is kept to try again before the next
// poll; the journal has it whatever happens.
func (c *commander) post(ctx context.Context, id string, res commandResult) {
	if err := c.client.PostCommandResult(ctx, id, res); err != nil {
		if errors.Is(err, controlroom.ErrCommandID) {
			return
		}
		c.logf("could not send the result of command %s: %s", id, cleanReason(err))
		if len(c.unsent) < maxUnsent {
			c.unsent = append(c.unsent, unsentResult{id: id, result: res})
		}
	}
}

func (c *commander) retryUnsent(ctx context.Context) {
	pending := c.unsent
	c.unsent = nil
	for _, u := range pending {
		c.post(ctx, u.id, u.result)
	}
}

// claim is what a statement says about itself, read before or after it is
// verified.
type claim struct {
	Op       string `json:"op"`
	Sandbox  string `json:"sandbox"`
	IssuedBy string `json:"issued_by"`
	BootID   string `json:"boot_id"`
	Nonce    string `json:"nonce"`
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

// currentBoot reads what Brig knows of a sandbox's boot from its boot records.
func currentBoot(sandbox string) bootInfo {
	if rec, ok := wrap.BootRecords()[sandbox]; ok {
		return bootInfo{BootedAt: rec.BootedAt}
	}
	return bootInfo{}
}

// containPermitted reports whether the agent may take commands: the person
// accepted at login and the kept lease, verified now, grants contain. A
// declined or unasked consent wins over any lease.
func containPermitted(rec hostlease.HostRecord, leases *hostlease.LeaseStore, now time.Time) bool {
	if rec.Contain != hostlease.ContainAccepted {
		return false
	}
	stored, ok := leases.Load(rec.Deployment)
	if !ok {
		return false
	}
	l, err := hostlease.VerifyLease(rec, stored.Statement, stored.Signature, stored.KeyID, now, leases.Floors(rec.Deployment))
	return err == nil && !l.Expired(now) && l.Grants(hostlease.CapabilityContain)
}
