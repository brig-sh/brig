package wrap

// TTYMode is what the run line said about the guest terminal.
type TTYMode int

const (
	// TTYAuto decides from brig's own stdin and stdout. See GuestTTY.
	TTYAuto TTYMode = iota
	// TTYAlways is --tty: the guest process gets a terminal whatever brig is
	// attached to.
	TTYAlways
	// TTYNever is --no-tty: the guest process gets pipes, even at a terminal.
	TTYNever
)

// GuestTTY reports whether a process brig starts in the guest runs on a guest
// terminal. It is the one place that decides, for `brig sh`, for a run of a
// shell profile, for an agent run and for the --json form of each, so the four
// cannot drift.
//
// The rule is that a command run through brig sees the terminal a local
// command in the same place of the pipeline sees. A guest terminal rewrites
// what passes through it: every "\n" leaves as "\r\n", and stderr leaves on the
// stream stdout uses. So `brig sh x cat f > out` wrote a file with CRLF line
// endings and the command's warnings in it, and a program that spoke a framed
// protocol over `brig sh` had to strip both from every message.
//
// loginShell is `brig sh <ref>` with no command. It keeps its terminal: an
// interactive login shell is what the reader asked for, and bash without one
// has no prompt and no job control.
//
// A command needs both stdin and stdout to be terminals. Stdin alone is the
// wrong half. The terminal rewrites output, so stdout is the descriptor that
// decides whether bytes get mangled, and `brig sh x cat f > out` typed at a
// terminal has a terminal for stdin.
//
// The mode overrides both: `brig run --tty claude 2>&1 | tee log` records a
// terminal session, and `--no-tty` gives a script plain pipes when it is
// started from a terminal that it does not read.
func GuestTTY(mode TTYMode, loginShell, stdinTTY, stdoutTTY bool) bool {
	switch mode {
	case TTYAlways:
		return true
	case TTYNever:
		return false
	}
	if loginShell {
		return true
	}
	return stdinTTY && stdoutTTY
}
