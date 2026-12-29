package cli

import (
	"errors"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// Exit codes brig promises to a script. They are documented in docs/cli.md,
// under "Exit codes".
//
// The mapping below is no longer the only thing that produces them:
// internal/exitcode classifies the same numbers for brigd, which cannot import
// this package. The two agree today -- same order, same classes, same
// numbers -- and they agree by construction rather than by sharing code, which
// is the drift this comment used to rule out. Collapsing them means lifting
// usageError and notFoundError somewhere both can see, since those are the
// types this file reads and that package has to approximate. Until then, a
// change here belongs in internal/exitcode too.
//
// 1 stays the general failure and 2 stays the usage error, so a caller written
// against either keeps working. The rest name the failure shapes brig's own
// paths already produce -- a profile that does not exist, a runtime that is
// missing or broken, a boot refused over verification, a credential that could
// not be resolved, a run path that cannot enforce a property the run asks
// for, a run of a Brigfile target that no approval covers, a session that is
// not as the line required -- and nothing else, because a code no path returns is worse than no code at all.
const (
	exitOK          = 0
	exitFailure     = 1
	exitUsage       = 2
	exitNotFound    = 3
	exitRuntime     = 4
	exitVerify      = 5
	exitCredentials = 6
	exitCapability  = 7
	exitApproval    = 8
	exitCondition   = 9
)

// agentExit carries the agent's own exit status up to main, so brig returns
// exactly what the agent returned under --json. It is not a failure of brig's:
// the Run object has already been printed and the agent's output has already
// gone to the inherited streams, so main neither prints nor decorates it -- it
// reads the code off here and exits with it. Error is empty for that reason;
// nothing prints it.
type agentExit struct{ code int }

func (e *agentExit) Error() string { return "" }

// StatusError is an error a command a build adds returns to exit with Code,
// a status outside the classes above that something other than a script
// reads: brig host serve exits 78, EX_CONFIG, so that systemd stops
// restarting an agent no restart can fix. Main prints Err as it prints any
// error. No core command returns it, so internal/exitcode, which classifies
// brigd's errors, has no case for it.
type StatusError struct {
	Code int
	Err  error
}

func (e *StatusError) Error() string { return e.Err.Error() }
func (e *StatusError) Unwrap() error { return e.Err }

// ExitCode is exitCode, so that a command a build adds can test the status
// its errors give.
func ExitCode(err error) int { return exitCode(err) }

// exitCode reads the exit status for a finished run out of its error. It reads
// the cause rather than the message, so a wrapped error keeps its class the
// whole way up the stack, and the order is most specific first.
func exitCode(err error) int {
	if err == nil {
		return exitOK
	}
	// The agent's own status, when the agent ran under --json. Read first: it is
	// the one error whose code is not a class of brig's but a number brig is
	// passing through unchanged.
	var ae *agentExit
	if errors.As(err, &ae) {
		return ae.code
	}
	// A status a build's command chose. Ahead of the classes, since the error
	// it carries may be of one of them and the command meant its own code.
	var se *StatusError
	if errors.As(err, &se) && se.Code > 0 {
		return se.Code
	}
	var ue *usageError
	if errors.As(err, &ue) {
		return exitUsage
	}
	var nf *notFoundError
	if errors.As(err, &nf) {
		return exitNotFound
	}
	var gone *wrap.NoSandboxError
	if errors.As(err, &gone) {
		return exitNotFound
	}
	// A runtime that works and cannot enforce what the run asked for, or cannot
	// confirm it does. Read ahead of the runtime class, since the refusal is
	// about a property the run asked for and 7 is the code that says so.
	var refusal *runtime.CapabilityError
	if errors.As(err, &refusal) {
		return exitCapability
	}
	// A run that required a microVM and would not get one it can establish.
	// The same class: the run path cannot give what the run asks for.
	var isolation *runtime.IsolationError
	if errors.As(err, &isolation) {
		return exitCapability
	}
	// Missing and broken are one class to a script: both mean "fix the runtime
	// before this can run", and neither is something the command itself did
	// wrong.
	if errors.Is(err, runtime.ErrNoRuntime) || errors.Is(err, runtime.ErrBadRuntime) {
		return exitRuntime
	}
	var vr *wrap.VerifyRefusedError
	if errors.As(err, &vr) {
		return exitVerify
	}
	// A run of a Brigfile target that no approval covers: nothing booted, and
	// the message carries the digest a script would approve.
	var ar *wrap.ApprovalRequiredError
	if errors.As(err, &ar) {
		return exitApproval
	}
	// The line required something of the session that does not hold, as
	// `brig run --new` does of one that exists. Nothing was done.
	var pe *wrap.PreconditionError
	if errors.As(err, &pe) {
		return exitCondition
	}
	// Both credential-failure shapes -- a required secret the store did not have
	// and a store that could not be opened -- are one class here.
	var ce creds.CredentialError
	if errors.As(err, &ce) {
		return exitCredentials
	}
	return exitFailure
}
