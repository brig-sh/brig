// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/execsup"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

const (
	// execPollEvery is how often a running exec's directory is looked at, and
	// execPollSoon how often in the first execPollSoonFor of a new one: most
	// commands are short, and their answer waits for the next look.
	execPollEvery   = time.Second
	execPollSoon    = 200 * time.Millisecond
	execPollSoonFor = 10 * time.Second
	// execReadFor is how long the looks may fail without a break before the exec
	// is answered as one whose state cannot be read. It is a time and not a
	// count, so that more frequent looks do not give up sooner.
	execReadFor = 29 * time.Second
	// maxExecOutput is the most output an answer carries: the deployment
	// keeps no more of a stream than its last 32 KiB.
	maxExecOutput = 32 << 10
)

// ExecOutput is the part of a managed result only an exec that ran has. Its
// fields are always present then: an exit code of 0 and an empty stderr are
// answers. It is exported because encoding/json cannot decode an embedded
// pointer to an unexported struct, and the journal is read back.
type ExecOutput struct {
	ExitCode     int    `json:"exit_code"`
	Stdout       string `json:"stdout"`
	Stderr       string `json:"stderr"`
	Truncated    bool   `json:"truncated"`
	MergedOutput bool   `json:"merged_output"`
}

// claimsExec reports whether a delivered command says it is a managed exec.
// It is read before the statement is verified, and decides only whether the
// command keeps its values and takes one of the in-flight slots.
func claimsExec(raw controlroom.Command) bool {
	stmt, err := base64.StdEncoding.DecodeString(raw.Statement)
	var c struct {
		Type string `json:"type"`
		Kind string `json:"kind"`
	}
	return err == nil && json.Unmarshal(stmt, &c) == nil &&
		c.Type == hoststmt.ManagedCommandType && c.Kind == hoststmt.ManagedExec
}

// exec answers an exec: it starts one the journal does not know, and takes up
// one it holds as accepted, which an earlier agent started, without running
// it again. The caller holds the sandbox's lock, and exec calls unlock before
// it waits, so that a kill, a stop or a remove of the sandbox is taken while
// the command runs. The exec's output is sent while exec waits, and the rest of
// it before exec returns. answered is false when the agent is stopping and the
// exec is left as it is for the next agent.
//
// values are secrets: no error, log line or journal line here may hold one.
func (m *managedCommander) exec(ctx context.Context, cmd hoststmt.ManagedCommand, seen bool, values controlroom.EnvValues, entry managedEntry, record managedRecord, unlock func()) (res managedResult, answered bool) {
	dir := m.journal.execDir(cmd.Command)
	if !seen {
		// The supervisor runs in /, where a dir under a relative
		// BRIG_STATE_DIR is another directory, and execsup.Start refuses one.
		var argv []string
		abs, err := filepath.Abs(dir)
		if err == nil {
			argv, err = m.checkExec(cmd, values, abs)
		}
		if err != nil {
			// A check can fail because the agent is stopping. Nothing is
			// journaled, so the next agent checks again.
			return managedResult{Detail: cleanReason(err), Result: record}, ctx.Err() == nil
		}
		entry.Time, entry.State = m.now().UTC(), managedAccepted
		if err := m.journal.append(entry); err != nil {
			m.logf("could not write the managed command journal: %s", cleanReason(err))
			return managedResult{Detail: errJournal.Error(), Result: record}, true
		}
		if err := execsup.Start(abs, execJob(*cmd.Exec, values), argv); err != nil {
			return managedResult{Detail: "the command could not be started: " + cleanReason(err), Result: record}, true
		}
		m.logf("managed command %s: exec in %s started", cmd.Command, cmd.Sandbox)
		// A refusal of the host after the gate was asked above can have read
		// the journal before the accepted line, and missed this exec.
		m.mu.Lock()
		refused := m.hostRefused
		m.mu.Unlock()
		if refused {
			m.stopExec(cmd.Command)
		}
	}
	unlock()
	out := m.sendOutput(ctx, cmd.Command, dir, seen)
	// Before the caller posts the result, which settles the command: the
	// deployment takes no output after it.
	defer out.finish()
	return m.awaitExec(ctx, dir, record, seen)
}

// checkExec makes every check a new exec must pass before it runs, and
// returns the command line of its supervisor. An error may name a variable
// and never holds a value.
func (m *managedCommander) checkExec(cmd hoststmt.ManagedCommand, values controlroom.EnvValues, dir string) ([]string, error) {
	// Read now and not when the command came: it may have waited for a slow
	// create of its sandbox.
	if cmd.Expired(m.now()) {
		return nil, errors.New("expired")
	}
	// The gate may have closed while the command waited for its sandbox. A
	// stop or a remove is left unanswered then, to be delivered again, but an
	// exec's values are handed out once, so it is answered here. permitted
	// asks the lease the agent holds in memory, the one that opens and
	// closes the gate for reports too.
	if !m.permitted() {
		return nil, errors.New("the managed lease no longer allows commands, so nothing was run")
	}
	// The host's own record says that a version 1 create made the sandbox, not a
	// field of the command. A terminal is what runs there, and an exec would
	// bring it the values that the create promised to keep out.
	if rec, ok, err := m.records.read(cmd.Sandbox); err == nil && ok && rec.interactive() {
		return nil, fmt.Errorf("%s is an interactive_sandbox, made by a version 1 create, and takes no exec; nothing was run", cmd.Sandbox)
	}
	// What a create that was cut off left gets that reason first: it has no
	// boot time, and refMismatch would refuse it as another boot.
	if rec, ok, err := m.records.read(cmd.Sandbox); err == nil && ok && rec.SandboxRef == cmd.SandboxRef && !rec.Started {
		return nil, fmt.Errorf("the create of %s did not finish, so nothing was run", cmd.Sandbox)
	}
	// Whose sandbox it is comes before whether this runtime can run an exec:
	// a sandbox this agent did not create, or another boot under the name, is
	// refused as that, on any runtime. One someone removed and ran again with
	// brig run is theirs, with their files and credentials.
	if why, _ := m.refMismatch(cmd); why != "" {
		return nil, errors.New(why)
	}
	argv, err := m.supervisor(dir, cmd.Sandbox)
	if err != nil {
		return nil, err
	}
	switch _, state, err := m.sandboxState(cmd.Sandbox); {
	case err != nil:
		return nil, fmt.Errorf("the sandbox list could not be read, so nothing was run: %w", err)
	case state == statePaused:
		return nil, fmt.Errorf("%w, so nothing was run", wrap.ErrSandboxPaused)
	case state != stateRunning:
		return nil, fmt.Errorf("the sandbox reads back as %s, not running, so nothing was run", state)
	}
	if err := cmd.Exec.CheckEnv(values); err != nil {
		return nil, err
	}
	for _, v := range cmd.Exec.Env {
		// Its value could reach the guest only on hull's command line. The
		// supervisor would refuse it too, without a reason to answer with.
		if brigruntime.ReadsForItself(v.Name) {
			return nil, fmt.Errorf("the environment variable %q cannot be passed without its value on a command line, so nothing was run", v.Name)
		}
		if changesHostProcess(v.Name) {
			return nil, fmt.Errorf("the environment variable %q would also change how the runtime runs on the host, so nothing was run", v.Name)
		}
	}
	return argv, nil
}

// changesHostProcess reports whether a variable of this name changes how a
// host process loads or behaves. A value reaches the guest through hull's own
// environment on the host, so such a name would act on hull too: an
// LD_PRELOAD could load a library the guest wrote into a host process. The
// CONTAINERD_, ROOTLESSKIT_ and CNI names below say which containerd daemon,
// namespace, rootless state and CNI config hull uses, so an exec value under
// one of them would send hull to a sandbox the agent never created or checked.
// The names the runtime reads for itself, such as HOME, are not repeated here:
// see ReadsForItself.
func changesHostProcess(name string) bool {
	switch name {
	case "GLIBC_TUNABLES",
		"GODEBUG", "GOTRACEBACK", "GOGC", "GOMEMLIMIT", "GOMAXPROCS",
		"SSL_CERT_FILE", "SSL_CERT_DIR",
		"CONTAINERD_NAMESPACE", "CONTAINERD_ADDRESS", "ROOTLESSKIT_STATE_DIR",
		"CNI_PATH", "NETCONFPATH":
		return true
	}
	// Programs read the proxy settings in either case.
	switch strings.ToUpper(name) {
	case "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY":
		return true
	}
	// glibc spells its malloc settings MALLOC_ and macOS's libmalloc spells
	// them Malloc, as MallocLogFile, which names a file it writes on the host.
	if strings.HasPrefix(strings.ToUpper(name), "MALLOC") {
		return true
	}
	for _, prefix := range []string{"LD_", "DYLD_", "HULL_", "BRIG_"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// execJob is the job of an exec whose values passed CheckEnv.
func execJob(a hoststmt.ManagedExecArgs, values controlroom.EnvValues) execsup.Job {
	job := execsup.Job{Argv: a.Argv, Script: string(a.Script), Timeout: time.Duration(a.TimeoutSeconds) * time.Second}
	for _, v := range a.Env {
		job.Env = append(job.Env, execsup.Var{Name: v.Name, Value: execsup.NewValue(values[v.Name])})
	}
	return job
}

// awaitExec waits for the supervisor in dir to end, and words its outcome.
// answered is false when ctx ended first: the supervisor runs on. takenUp is
// whether an agent before this one started the exec.
func (m *managedCommander) awaitExec(ctx context.Context, dir string, record managedRecord, takenUp bool) (res managedResult, answered bool) {
	fail := func(detail string) (managedResult, bool) {
		return managedResult{Detail: detail, Result: record}, true
	}
	began := time.Now()
	// unread is how long the looks have failed since the last that did not.
	for unread := time.Duration(0); ; {
		every := execPollEvery
		if !takenUp && time.Since(began) < execPollSoonFor {
			every = execPollSoon
		}
		st, err := execsup.Inspect(dir)
		switch {
		case errors.Is(err, fs.ErrNotExist), err == nil && st.Status == execsup.Lost && emptyDir(dir):
			// Its values were handed out once, to the agent that stopped.
			return fail("the agent stopped before it started the command, and does not run it again")
		case err != nil:
			// One failed look says nothing of the command, and the answer is
			// for good.
			if unread >= execReadFor {
				return fail("the state of the command could not be read: " + cleanReason(err))
			}
			unread += every
		case st.Status == execsup.Finished && st.Outcome.Failure != "":
			return fail(st.Outcome.Failure)
		case st.Status == execsup.Finished:
			return m.execResult(st.Outcome, dir, record), true
		case st.Status == execsup.Lost && !st.Began:
			// As when a stop reaches the supervisor while it starts.
			return fail("the supervisor ended before it started the command, so nothing was run")
		case st.Status == execsup.Lost:
			return fail("the supervisor of the command ended without recording an outcome")
		default:
			unread = 0
		}
		if !m.sleep(ctx, every) {
			return managedResult{}, false
		}
	}
}

// emptyDir reports whether dir holds nothing: a supervisor was never recorded
// in it.
func emptyDir(dir string) bool {
	entries, err := os.ReadDir(dir)
	return err == nil && len(entries) == 0
}

// execResult is the answer to an exec that ran, whatever its exit code.
func (m *managedCommander) execResult(o execsup.Outcome, dir string, record managedRecord) managedResult {
	detail := fmt.Sprintf("the command ended with exit code %d", o.ExitCode)
	switch {
	case o.TimedOut:
		// Only the client on the host is known to have ended: a process the
		// command started, or one that ignores the signal, can run on in the
		// guest until the sandbox stops.
		detail = "the command reached its timeout and was told to end; a process it started may still run in the sandbox until the sandbox stops"
	case o.Killed:
		// Who sent the signal is not recorded: a stop or a remove of the
		// sandbox, a reboot, or a person on the host. As at the timeout, only
		// the client on the host is known to have ended.
		detail = "the command was ended by SIGTERM; a process it started may still run in the sandbox"
	}
	out, cut, err := execTail(dir)
	if err != nil {
		// The command ran all the same, and its exit code is known.
		detail += "; its output could not be read: " + cleanReason(err)
		cut = true
	}
	record.ExecOutput = &ExecOutput{ExitCode: o.ExitCode, Stdout: out, Truncated: o.Truncated || cut, MergedOutput: true}
	return managedResult{Confirmed: true, Detail: detail, Result: record}
}

// execTail returns the end of the output in dir, and whether anything before
// it was cut. Each byte that is not UTF-8 is replaced by U+FFFD, as
// encoding/json does, and only then is the output cut to its last
// maxExecOutput bytes, less the rest of a character the cut fell in: a
// replacement is three bytes long, so output cut first could outgrow the cap.
func execTail(dir string) (tail string, cut bool, err error) {
	// No replacement is shorter than what it replaces, so the last
	// maxExecOutput bytes of the replaced output come from no more bytes than
	// that. The few more keep a character this first cut splits out of them.
	const keep = maxExecOutput + utf8.UTFMax
	var buf []byte
	for off := int64(0); ; {
		b, next, err := execsup.ReadOutput(dir, off, 1<<20)
		if err != nil {
			return "", false, err
		}
		if len(b) == 0 {
			break
		}
		off = next
		buf = append(buf, b...)
		if n := len(buf) - keep; n > 0 {
			buf, cut = append(buf[:0], buf[n:]...), true
		}
	}
	// The conversion to runes replaces byte by byte. strings.ToValidUTF8 would
	// put one replacement for a whole run of invalid bytes.
	tail = string([]rune(string(buf)))
	if n := len(tail) - maxExecOutput; n > 0 {
		for !utf8.RuneStart(tail[n]) {
			n++
		}
		tail, cut = tail[n:], true
	}
	return tail, cut, nil
}

// stopExecs ends every running exec of sandbox, or of every sandbox when it is
// "", that this agent, or one before it, started. A stop or a remove calls it,
// so no supervisor outlives its sandbox, and so does a refusal of the host,
// after which no agent polls for the stop that would end one. Each is answered
// by the goroutine that waits for it, once its supervisor records the outcome.
// One that cannot be stopped does not hold up the stop or the remove, which
// ends its command too. It takes none of the commander's locks.
func (m *managedCommander) stopExecs(sandbox string) {
	ids, err := m.journal.openExecs(sandbox)
	if err != nil {
		m.logf("could not read the managed command journal for the execs to stop: %s", cleanReason(err))
	}
	for _, id := range ids {
		m.stopExec(id)
	}
}

// stopExec ends the exec id if it runs.
func (m *managedCommander) stopExec(id string) {
	if err := execsup.Stop(m.journal.execDir(id)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		m.logf("could not stop the exec %s: %s", id, cleanReason(err))
	}
}
