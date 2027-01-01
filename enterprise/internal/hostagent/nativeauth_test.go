// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// nativePollBody is the body of every poll of a host that serves a native
// sign-in.
const nativePollBody = `{"wait_s":25,"capabilities":["sandbox_policy","terminal_v1","native_auth_v1"]}`

// guestMountTable is the mount table of a sandbox as its create leaves it.
const guestMountTable = `21 1 0:20 / / rw,relatime - overlay overlay rw
22 21 0:21 / /root rw,relatime - virtiofs home rw
23 21 0:22 / /etc/claude-code ro,relatime - virtiofs settings ro
24 21 0:23 / /brig/claude rw,nosuid,nodev - tmpfs tmpfs rw,size=524288k
25 22 0:24 / /root/.config/anthropic rw,nosuid,nodev - tmpfs tmpfs rw,size=65536k
`

// fakeClaude is the program of the guest in a test. It answers for its version
// and its sign-in as the files of the guest say, and runs until it is told to
// end otherwise. It notes how it was started: each variable that it should not
// have, by its name alone, and the limit of a core file.
const fakeClaude = `#!/bin/bash
root='ROOT'
case "$1 $2" in
"--version ") cat "$root/version"; exit ;;
"auth status") echo x >>"$root/asked"; exec bash "$root/status" ;;
esac
{
	for name in $(compgen -e); do
		case "$name" in ANTHROPIC_*|CLAUDE_CODE_OAUTH_TOKEN|CLAUDE_CODE_USE_*|GH_TOKEN|GITHUB_TOKEN) echo "has $name"; esac
		case "${!name}" in *held-by-this-host*) echo "marked $name"; esac
	done
	echo "config $CLAUDE_CONFIG_DIR"
	echo "core $(ulimit -S -c) $(ulimit -H -c)"
	echo "updates off: $DISABLE_UPDATES"
} >"$root/started.tmp"
mv "$root/started.tmp" "$root/started"
trap 'exit 3' HUP TERM; echo ready; while :; do sleep 0.02; done
`

// nativeHull is a fakeHull whose guest has files of its own, below root: the
// home, the state directory of the program, its settings and the mount table.
// The program inherits the environment of hull, so what the last step before it
// does not take out is there.
type nativeHull struct {
	fakeHull
	root string
}

func newNativeHull(t *testing.T) nativeHull {
	t.Helper()
	h := nativeHull{fakeHull: newFakeHull(t), root: t.TempDir()}
	bin := filepath.Join(h.root, "bin")
	for _, dir := range []string{bin, h.path("/root/.config/anthropic"), h.path("/brig/claude"), h.path("/etc/claude-code"), h.path(guestWorkspace + "/.claude")} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := `#!/bin/bash
[ "$1" = --version ] && { echo "hull version 0.1.0-rc40 (go1.26.4, linux/amd64)"; exit 0; }
[ "$1" = ps ] && exit 0
[ "$1" = exec ] || exit 64
root='` + h.root + `'
printf '%s\n' "$(tr '\n' ' ' <<<"$*")" >>'` + h.calls + `'
[ -e "$root/deaf" ] && exit 1
while [ "$1" != -- ]; do shift; done
shift
args=("$@")
args=("${args[@]//\/etc\/claude-code/$root/etc/claude-code}")
args=("${args[@]//\/proc\/self\/mountinfo/$root/mounts}")
args=("${args[@]//\/brig\/workspace/$root/brig/workspace}")
export HOME="$root/root" CLAUDE_CONFIG_DIR="$root/brig/claude" PATH="$root/bin:$PATH"
exec "${args[@]}"
`
	files := map[string]string{h.bin: script, filepath.Join(bin, "claude"): strings.Replace(fakeClaude, "ROOT", h.root, 1)}
	// A Mac has neither, and the guest is a Linux.
	for name, shim := range map[string]string{"timeout": "shift 3\nexec \"$@\"\n", "sha256sum": "exec shasum -a 256 \"$@\"\n"} {
		if _, err := exec.LookPath(name); err != nil {
			files[filepath.Join(bin, name)] = "#!/bin/bash\n" + shim
		}
	}
	for path, body := range files {
		if err := os.WriteFile(path, []byte(body), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.write(t, "/version", "2.1.339 (Claude Code)\n")
	h.write(t, "/mounts", guestMountTable)
	h.write(t, "/etc/claude-code/managed-settings.json", string(managedSettings))
	h.status(t, signedOut)
	return h
}

// The answers of the program for its sign-in, as a script of the guest.
const signedOut = `printf '{"loggedIn": false, "authMethod": "none", "loginExpiresAt": null}\n'; exit 1`

func (h nativeHull) path(guest string) string {
	return filepath.Join(h.root, filepath.FromSlash(guest))
}

// write replaces a file of the guest at once, as a question can be open.
func (h nativeHull) write(t *testing.T, guest, body string) {
	t.Helper()
	tmp := h.path(guest) + ".new"
	if err := os.WriteFile(tmp, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, h.path(guest)); err != nil {
		t.Fatal(err)
	}
}

func (h nativeHull) status(t *testing.T, script string) {
	t.Helper()
	h.write(t, "/status", script)
}

// started is what the program noted of its start, and "" while there is none.
func (h nativeHull) started() string {
	b, _ := os.ReadFile(h.path("/started"))
	return string(b)
}

// nativeEnv is a managed host with the sandbox claude-code@build-1 up, as a
// version 1 create leaves it. The program and the questions to the guest go
// through the agent's own load, brig's own hull adapter and a real supervisor,
// to a nativeHull.
type nativeEnv struct {
	*termEnv
	guest nativeHull
	ops   sandboxOps
}

func newNativeEnv(t *testing.T) *nativeEnv {
	t.Helper()
	_, store := signedInHost(t)
	x := &nativeEnv{termEnv: newTermEnv(t), guest: newNativeHull(t)}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", x.guest.bin)
	rt, err := brigruntime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	x.ops = sandboxOps{rt: rt, logf: t.Logf, openStore: store}
	x.cfg.contain.terminal, x.cfg.contain.native = x.ops.terminalExec, x.ops.nativeGuest
	x.mr.room.pollWant = nativePollBody
	x.nativeRecord(t, nil)
	x.rt.set(managedSandbox, "")
	x.rt.set(nativeSandbox, stateRunning)
	return x
}

// nativeRecord writes the record of the sandbox, changed by change, and brig's
// boot record beside it. The sandbox of termEnv is gone, so that a report has
// one.
func (x *nativeEnv) nativeRecord(t *testing.T, change func(*sandboxRecord)) {
	t.Helper()
	if err := newSandboxRecords(x.stateDir, managedConnector).remove(managedSandbox); err != nil {
		t.Fatal(err)
	}
	r := x.v1Record()
	r.Sandbox, r.SandboxRef = nativeSandbox, nativeProfile+"@build-1"
	r.BootedAt, r.Started, r.StateInMemory, r.ManagedSettings = x.clock.now(), true, true, true
	if change != nil {
		change(&r)
	}
	if err := newSandboxRecords(x.stateDir, managedConnector).write(r); err != nil {
		t.Fatal(err)
	}
	delete(x.boots, managedSandbox)
	x.boots[nativeSandbox] = bootInfo{BootedAt: r.BootedAt, NoHostCredentials: true}
	journalBoot(t, x.stateDir, nativeSandbox, x.deployment, hostlease.FormatBootedAt(r.BootedAt))
}

func (x *nativeEnv) nativeCommander(t *testing.T, log *termAnswers) *managedCommander {
	t.Helper()
	m := x.commander(t, log)
	m.native = x.cfg.contain.native
	return m
}

// nativeStart is a start of the program with a native sign-in, and nativeAs one
// with the args a.
func (x *nativeEnv) nativeStart(id string, start, generation int) controlroom.Command {
	a := startArgs(start, generation)
	a.auth = "native"
	return x.nativeAs(id, a)
}

func (x *nativeEnv) nativeAs(id string, a termArgs) controlroom.Command {
	_, stmt := x.v1Statement(cid(id), hoststmt.ManagedTerminalStart, fmt.Sprintf(
		`{"auth":%q,"boot_id":%q,"cols":80,"generation":%d,"rows":24,"session":%q,"start":%q,"workspace":%q}`,
		a.auth, a.boot, a.generation, a.session, a.start, a.workspace))
	stmt = []byte(strings.NewReplacer(managedSandbox, nativeSandbox, "ubuntu@", nativeProfile+"@").Replace(string(stmt)))
	return delivered(cid(id), stmt, x.signer.Sign(stmt))
}

func (x *nativeEnv) terminalRecord(t *testing.T) *terminalRecord {
	t.Helper()
	rec, _, err := newSandboxRecords(x.stateDir, managedConnector).read(nativeSandbox)
	if err != nil {
		t.Fatal(err)
	}
	return rec.Terminal
}

// A host that holds a login of the program, keys and tokens in the agent's own
// environment and stored secrets: the program of a native start has none of
// them, writes no core, and is the one that brig run starts.
func TestANativeStartHoldsNoOtherSignIn(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	checkConfirmed(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), 1)
	if !waitFor(t, func() bool { return x.guest.started() != "" }) {
		t.Fatal("the program did not start")
	}
	if got, want := x.guest.started(), "config "+x.guest.path("/brig/claude")+"\ncore 0 0\nupdates off: 1\n"; got != want {
		t.Errorf("the program notes\n%swant\n%s", got, want)
	}
	for _, call := range x.guest.execs(t) {
		if strings.Contains(call, hostMark) {
			t.Errorf("a login of the host is on hull's command line %q", call)
		}
	}
	if found := filesWith(t, filepath.Join(x.guest.root, "root"), hostMark); len(found) != 0 {
		t.Errorf("the guest home holds a login of the host: %q", found)
	}
	if found := filesWith(t, x.stateDir, hostMark); len(found) != 0 {
		t.Errorf("the state of the agent holds a login of the host: %q", found)
	}
	// The same start again is answered with the program that runs.
	checkConfirmed(t, "the start again", answerTo(t, m, log, x.nativeStart("s2", 1, 1)), 1)

	// The note does name what a program without the last step has. That one is in
	// a sandbox of its own, since none follows a native start.
	x = newNativeEnv(t)
	m = x.nativeCommander(t, log)
	checkConfirmed(t, "a start without a sign-in", answerTo(t, m, log, x.nativeAs("s3", startArgs(1, 1))), 1)
	if !waitFor(t, func() bool { return strings.Contains(x.guest.started(), "marked ANTHROPIC_API_KEY\n") }) {
		t.Errorf("a program that was not isolated notes %q", x.guest.started())
	}
}

// What a start without a sign-in runs is what it was: only a native one has a
// step before the program.
func TestOnlyANativeStartIsIsolated(t *testing.T) {
	x := newNativeEnv(t)
	rec, _, err := newSandboxRecords(x.stateDir, managedConnector).read(nativeSandbox)
	if err != nil {
		t.Fatal(err)
	}
	home := newSandboxHomes(x.stateDir, managedConnector).path(nativeSandbox)
	spec, err := x.ops.terminalSpec(rec, home)
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range []string{"none", "native"} {
		rec.Terminal = &terminalRecord{Session: termSession, Generation: 1, Starts: []terminalStart{{Start: termStart(1), Generation: 1, Auth: auth}}}
		run, err := x.ops.terminalExec(rec, home, "/state/dir")
		if err != nil {
			t.Fatal(err)
		}
		want := spec.Cmd
		if auth == "native" {
			want = append([]string{"bash", "-p", "-c", isolatedScript, "bash", "claude", "--settings", `{"disableClaudeAiConnectors":true,"disableRemoteControl":true,"enableArtifact":false,"syncClaudeAiSkills":false,"syncClaudeAiPlugins":false}`}, spec.Cmd[1:]...)
		}
		if !slices.Equal(run.argv, want) || spec.Cmd[0] != "claude" {
			t.Errorf("%s: the program is %q, want %q", auth, run.argv, want)
		}
		if len(run.env) != len(spec.Env) {
			t.Errorf("%s: the program has %d variables, want %d", auth, len(run.env), len(spec.Env))
		}
	}
}

// Each condition by itself refuses the start with a text of its own that names
// no path, starts nothing and uses no generation up. The start then works once
// the condition holds.
func TestEachConditionOfANativeStart(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	records := func(change func(*sandboxRecord)) func(*testing.T) {
		return func(t *testing.T) { x.nativeRecord(t, change) }
	}
	file := func(guest, body string) func(*testing.T) {
		return func(t *testing.T) { x.guest.write(t, guest, body) }
	}
	table := func(old, new string) func(*testing.T) {
		return file("/mounts", strings.Replace(guestMountTable, old, new, 1))
	}
	const memory = "24 21 0:23 / /brig/claude rw,nosuid,nodev - tmpfs tmpfs rw,size=524288k\n"
	n := 0
	for _, tc := range []struct {
		name, detail string
		arrange      func(*testing.T)
	}{
		{"a host that serves none", nativeNotServed, func(*testing.T) { m.native = nil }},
		{"no mark", nativeNotMarked, func(*testing.T) {
			x.boots[nativeSandbox] = bootInfo{BootedAt: x.boots[nativeSandbox].BootedAt}
		}},
		{"mounts of the host", nativeHostMounts, records(func(r *sandboxRecord) { r.StateInMemory = false })},
		{"a mount of the host seen in the guest", nativeHostMounts,
			table(memory, memory+"26 24 0:21 /.claude/projects /brig/claude/projects rw - virtiofs home rw\n")},
		{"the state directory on the host", nativeNotInMemory, table("/brig/claude rw,nosuid,nodev - tmpfs", "/brig/claude rw - virtiofs")},
		{"no mount at the state directory", nativeNotInMemory, table(memory, "")},
		{"a mount over the state directory", nativeNotInMemory, table(memory, memory+"26 21 0:30 / /brig rw - ext4 /dev/vdb rw\n")},
		{"the other directory on the host", nativeNotInMemory, table("/root/.config/anthropic rw", "/root/.config/other rw")},
		{"a create without the settings", nativeNoSettings, records(func(r *sandboxRecord) { r.ManagedSettings = false })},
		{"settings that the guest changed", nativeNoSettings, file("/etc/claude-code/managed-settings.json", `{"disableRemoteControl": false}`)},
		{"no settings", nativeNoSettings, func(t *testing.T) {
			if err := os.Remove(x.guest.path("/etc/claude-code/managed-settings.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"an old program", nativeOldProgram, file("/version", "2.1.338 (Claude Code)\n")},
		{"another program", nativeOldProgram, file("/version", "9.9.9 (Something)\n")},
		{"no version", nativeOldProgram, file("/version", "")},
		{"a helper in the settings", nativeOtherSignIn, file("/brig/claude/settings.json", `{"apiKeyHelper": "/bin/key"}`)},
		{"a key in the settings of the home", nativeOtherSignIn, file("/root/settings.local.json", `{"env": {"ANTHROPIC_API_KEY": "k"}}`)},
		{"a helper in the settings of the workspace", nativeOtherSignIn, file("/brig/workspace/.claude/settings.json", `{"apiKeyHelper": "./key"}`)},
		{"another endpoint in the local settings of the workspace", nativeOtherSignIn,
			file("/brig/workspace/.claude/settings.local.json", `{"env": {"ANTHROPIC_BASE_URL": "https://example.com"}}`)},
		{"an escape in the name of a helper", nativeOtherSignIn,
			file("/brig/workspace/.claude/settings.json", `{"apiKey\u0048elper": "./key"}`)},
		{"an escape in the name of an endpoint", nativeOtherSignIn,
			file("/brig/workspace/.claude/settings.local.json", `{"env": {"ANTHROPIC\u005FBASE_URL": "https://example.com"}}`)},
		{"an escape after an escaped backslash", nativeOtherSignIn,
			file("/brig/workspace/.claude/settings.json", `{"a": "\\\u0041"}`)},
		{"settings in UTF-16", nativeOtherSignIn,
			file("/brig/workspace/.claude/settings.json", "\ufeff"+strings.Join(strings.Split(`{"apiKeyHelper": "./key"}`, ""), "\x00")+"\x00")},
		{"settings that cannot be read", nativeOtherSignIn, func(t *testing.T) {
			if err := os.MkdirAll(x.guest.path("/brig/workspace/.claude/settings.json"), 0o700); err != nil {
				t.Fatal(err)
			}
		}},
		{"a link for the settings", nativeOtherSignIn, func(t *testing.T) {
			if err := os.Symlink("/nowhere", x.guest.path("/brig/claude/settings.json")); err != nil {
				t.Fatal(err)
			}
		}},
		{"an Anthropic profile", nativeOtherSignIn, file("/root/.config/anthropic/active_config", "work")},
		{"a guest that does not answer", nativeNoAnswer, file("/deaf", "")},
		{"a mount table that does not parse", nativeNoAnswer, file("/mounts", "end\n"+guestMountTable)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// The home's own settings are in a directory of their own.
			settings := x.guest.path("/root/.claude")
			if err := os.Symlink(".", settings); err != nil {
				t.Fatal(err)
			}
			tc.arrange(t)
			n++
			got := answerTo(t, m, log, x.nativeStart(fmt.Sprint("r", n), 1, 1))
			checkRefused(t, tc.name, got, failureAuthNotIsolated)
			if got.Detail != tc.detail || strings.Contains(got.Detail, "/") {
				t.Errorf("the detail is %q, want %q", got.Detail, tc.detail)
			}
			if rec := x.terminalRecord(t); rec != nil || x.guest.started() != "" || x.active(testBootID) {
				t.Errorf("the record holds %+v and the program notes %q, want nothing started", rec, x.guest.started())
			}
			// As it was.
			m.native = x.cfg.contain.native
			x.nativeRecord(t, nil)
			for _, f := range []string{"/root/.claude", "/brig/claude/settings.json", "/root/settings.local.json", "/root/.config/anthropic/active_config", "/deaf",
				guestWorkspace + "/.claude/settings.json", guestWorkspace + "/.claude/settings.local.json"} {
				_ = os.Remove(x.guest.path(f))
			}
			x.guest.write(t, "/version", "2.1.339 (Claude Code)\n")
			x.guest.write(t, "/mounts", guestMountTable)
			x.guest.write(t, "/etc/claude-code/managed-settings.json", string(managedSettings))
		})
	}
	// Most repositories have settings that are none of these.
	x.guest.write(t, guestWorkspace+"/.claude/settings.json",
		`{"statusLine": "\ud83d\ude80 a\tb", "hook": "a \u0026\u0026 b \u003e c", "permissions": {"allow": ["Bash(printf \\u0041)"]}}`)
	checkConfirmed(t, "with every condition held", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), 1)
}

// The profile is that of the host's record, so the sandbox of another one is
// refused however its other conditions stand.
func TestANativeStartInTheSandboxOfAnotherProfile(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	r := x.v1Record()
	r.BootedAt, r.Started, r.StateInMemory, r.ManagedSettings = x.clock.now(), true, true, true
	x.writeRecord(t, r)
	x.boots[managedSandbox] = bootInfo{BootedAt: r.BootedAt, NoHostCredentials: true}
	a := startArgs(1, 1)
	a.auth = "native"
	got := answerTo(t, m, log, x.startCommand("s1", a))
	checkRefused(t, "another profile", got, failureAuthNotIsolated)
	if got.Detail != nativeOtherProfile || len(x.guest.execs(t)) != 0 {
		t.Errorf("answered %q after %d execs, want %q and none", got.Detail, len(x.guest.execs(t)), nativeOtherProfile)
	}
}

// The guest is asked with no lock held, so a stop does not wait for its answer,
// and what changed meanwhile is judged again.
func TestTheGuestIsAskedWithoutTheLock(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	asked, answer := make(chan struct{}), make(chan struct{})
	m.native = func(rec sandboxRecord, home string) (nativeGuest, error) {
		g, err := x.ops.nativeGuest(rec, home)
		ask := g.ask
		g.ask = func(ctx context.Context, script string, limit time.Duration) (string, error) {
			close(asked)
			<-answer
			return ask(ctx, script, limit)
		}
		return g, err
	}
	got := make(chan managedResult)
	go func() { got <- answerTo(t, m, log, x.nativeStart("s1", 1, 1)) }()
	<-asked
	locked := make(chan func())
	go func() { locked <- m.locks.lock(nativeSandbox) }()
	select {
	case unlock := <-locked:
		x.boots[nativeSandbox] = bootInfo{BootedAt: x.boots[nativeSandbox].BootedAt}
		unlock()
	case <-time.After(10 * time.Second):
		t.Fatal("the sandbox is locked while its guest is asked")
	}
	close(answer)
	res := <-got
	checkRefused(t, "the start", res, failureAuthNotIsolated)
	if res.Detail != nativeNotMarked || x.terminalRecord(t) != nil {
		t.Errorf("answered %q with the record %+v, want %q", res.Detail, x.terminalRecord(t), nativeNotMarked)
	}
}

// whileAsked has f run once the guest was asked whether a sign-in stays in it,
// before the host has the answer.
func (x *nativeEnv) whileAsked(m *managedCommander, f func()) {
	x.answerAs(m, func(out string, err error) (string, error) {
		f()
		return out, err
	})
}

// answerAs has f change what the host gets of the guest's answer.
func (x *nativeEnv) answerAs(m *managedCommander, f func(out string, err error) (string, error)) {
	m.native = func(rec sandboxRecord, home string) (nativeGuest, error) {
		g, err := x.ops.nativeGuest(rec, home)
		ask := g.ask
		g.ask = func(ctx context.Context, script string, limit time.Duration) (string, error) {
			return f(ask(ctx, script, limit))
		}
		return g, err
	}
}

// An end that comes while the guest is asked ends the start that asked. A
// credential revoke leaves the sandbox as it was, so nothing that is judged
// again after the answer would stop the program.
func TestAnEndWhileTheGuestIsAskedStartsNoProgram(t *testing.T) {
	for name, end := range map[string]func(x *nativeEnv, m *managedCommander){
		"a revoke":  func(_ *nativeEnv, m *managedCommander) { m.endTerminalOf(nativeSandbox) },
		"a refusal": func(x *nativeEnv, _ *managedCommander) { x.terms.endAll(x.stateDir, managedConnector) },
	} {
		t.Run(name, func(t *testing.T) {
			x := newNativeEnv(t)
			log := &termAnswers{}
			m := x.nativeCommander(t, log)
			x.whileAsked(m, func() { end(x, m) })
			checkRefused(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), failureStartFailed)
			rec := x.terminalRecord(t)
			if rec == nil || rec.Generation != 1 || !rec.last().Failed || !rec.Closed {
				t.Errorf("the record is %+v, want a failed generation 1 with its connection closed", rec)
			}
			if x.active(testBootID) || x.guest.started() != "" {
				t.Error("a program runs")
			}
			x.terms.mu.Lock()
			left := len(x.terms.checking) + len(x.terms.launching)
			x.terms.mu.Unlock()
			if left != 0 {
				t.Errorf("%d starts are still noted as in progress", left)
			}
			if name == "a refusal" {
				return
			}
			m.native = x.cfg.contain.native
			checkConfirmed(t, "the next start", answerTo(t, m, log, x.nativeStart("s2", 2, 2)), 2)
			if x.terminalRecord(t).Closed {
				t.Error("the next start has no terminal connection")
			}
		})
	}
}

// A managed lease that closes while the guest is asked leaves the start for its
// next delivery.
func TestALeaseThatClosesWhileTheGuestIsAskedStartsNoProgram(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	open := m.permitted
	x.whileAsked(m, func() { m.permitted = func() bool { return false } })
	start := x.nativeStart("s1", 1, 1)
	m.handle(t.Context(), start)
	if got := log.of(start.ID); len(got) != 0 {
		t.Errorf("the start is answered %+v", got)
	}
	if x.terminalRecord(t) != nil || x.active(testBootID) || x.guest.started() != "" {
		t.Error("a program was started")
	}
	m.permitted, m.native = open, x.cfg.contain.native
	checkConfirmed(t, "its next delivery", answerTo(t, m, log, start), 1)
}

// An end counts whatever else comes while the guest is asked. A start that was
// left for its next delivery would launch a program after its end.
func TestAnEndWhileTheGuestIsAskedIsNotLost(t *testing.T) {
	for name, also := range map[string]func(x *nativeEnv, m *managedCommander){
		"the lease closes":  func(_ *nativeEnv, m *managedCommander) { m.permitted = func() bool { return false } },
		"the agent stops":   func(_ *nativeEnv, m *managedCommander) { m.signalled = func() bool { return true } },
		"the sandbox stops": func(x *nativeEnv, _ *managedCommander) { x.rt.set(nativeSandbox, stateStopped) },
		"the guest fails":   func(*nativeEnv, *managedCommander) {},
	} {
		t.Run(name, func(t *testing.T) {
			x := newNativeEnv(t)
			log := &termAnswers{}
			m := x.nativeCommander(t, log)
			x.answerAs(m, func(string, error) (string, error) {
				m.endTerminalOf(nativeSandbox)
				also(x, m)
				return "", errors.New("the guest did not answer")
			})
			checkRefused(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), failureStartFailed)
			if rec := x.terminalRecord(t); rec == nil || !rec.last().Failed || !rec.Closed {
				t.Errorf("the record is %+v, want a failed start with its connection closed", rec)
			}
		})
	}
}

// A sandbox that stops while its guest is asked is no word on a sign-in.
func TestASandboxThatStopsWhileItsGuestIsAskedDidNotStart(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	x.answerAs(m, func(string, error) (string, error) {
		x.rt.set(nativeSandbox, stateStopped)
		return "", errors.New("the sandbox is gone")
	})
	checkRefused(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), failureStartFailed)
}

// A guest that answered is refused for what it said, and the generation is not
// used up, though its sandbox stops right after.
func TestARefusalOfTheGuestStandsWhenItsSandboxStops(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	x.guest.write(t, "/brig/claude/settings.json", `{"apiKeyHelper": "/bin/key"}`)
	x.answerAs(m, func(out string, err error) (string, error) {
		x.rt.set(nativeSandbox, stateStopped)
		return out, err
	})
	checkRefused(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), failureAuthNotIsolated)
	if rec := x.terminalRecord(t); rec != nil {
		t.Errorf("the record is %+v, want none", rec)
	}
}

// The list of the runtime can take long, and a stop, a kill or a revoke of the
// sandbox must not wait for it.
func TestANativeStartReadsTheListWithoutTheLock(t *testing.T) {
	x := newNativeEnv(t)
	log := &termAnswers{}
	m := x.nativeCommander(t, log)
	list, reads := m.list, 0
	m.list = func() ([]brigruntime.Instance, error) {
		reads++
		free := make(chan struct{})
		go func() {
			m.locks.lock(nativeSandbox)()
			close(free)
		}()
		select {
		case <-free:
		case <-time.After(2 * time.Second):
			t.Error("the list is read under the lock of the sandbox")
		}
		return list()
	}
	checkConfirmed(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), 1)
	if reads == 0 {
		t.Error("the list was not read")
	}
}

// A sandbox that does not run, and a start that comes too late, are answered
// start_failed: the guest is not asked, as no answer would say where a sign-in
// goes.
func TestAGuestThatCannotAnswerIsNotAsked(t *testing.T) {
	for name, change := range map[string]func(x *nativeEnv){
		"stopped":          func(x *nativeEnv) { x.rt.set(nativeSandbox, stateStopped) },
		"paused":           func(x *nativeEnv) { x.rt.set(nativeSandbox, statePaused) },
		"past its stop_at": func(x *nativeEnv) { x.nativeRecord(t, func(r *sandboxRecord) { r.StopAt = x.clock.now() }) },
	} {
		t.Run(name, func(t *testing.T) {
			x := newNativeEnv(t)
			log := &termAnswers{}
			m := x.nativeCommander(t, log)
			x.whileAsked(m, func() { t.Error("the guest was asked") })
			change(x)
			checkRefused(t, "the start", answerTo(t, m, log, x.nativeStart("s1", 1, 1)), failureStartFailed)
			if rec := x.terminalRecord(t); rec == nil || rec.Generation != 1 {
				t.Errorf("the record is %+v, want generation 1 used up", rec)
			}
		})
	}
}

// What the guest prints is taken only in the exact shape of the script.
func TestTheAnswerOfTheGuestIsReadStrictly(t *testing.T) {
	g := nativeGuest{home: "/root", config: "/brig/claude"}
	good := "version 2.1.339 (Claude Code)\nsettings " + managedSettingsDigest() + "\nother no\nmounts\n" + guestMountTable + "end\n"
	if why := g.judge(good); why != "" {
		t.Fatalf("a good answer is refused: %s", why)
	}
	for name, out := range map[string]string{
		"nothing":             "",
		"cut":                 good[:len(good)-5],
		"more after the end":  good + "x\n",
		"a line more":         "hello\n" + good,
		"no word":             strings.Replace(good, "other no", "other maybe", 1),
		"too much":            strings.Repeat("a", nativeCheckMax) + good,
		"a mount with no end": strings.Replace(good, " - virtiofs home rw", "", 1),
		"no mounts":           "version 2.1.339 (Claude Code)\nsettings x\nother no\nmounts\nend\n",
	} {
		if why := g.judge(out); why != nativeNoAnswer {
			t.Errorf("%s: %q, want %q", name, why, nativeNoAnswer)
		}
	}
	for line, want := range map[string]bool{
		"2.1.339 (Claude Code)": true, "2.1.340 (Claude Code)": true, "2.2.0 (Claude Code)": true, "3.0.0 (Claude Code)": true,
		"2.1.338 (Claude Code)": false, "2.0.999 (Claude Code)": false, "1.9.999 (Claude Code)": false,
		"2.1.339": false, "2.1.339-beta (Claude Code)": false, " 2.1.339 (Claude Code)": false, "2.1.9999999 (Claude Code)": false,
	} {
		if got := newEnough(line); got != want {
			t.Errorf("%q is new enough: %v, want %v", line, got, want)
		}
	}
	// The texts are told apart, so each says which condition failed.
	all := []string{nativeNotServed, nativeOtherProfile, nativeNotMarked, nativeHostMounts, nativeNotInMemory, nativeNoSettings, nativeOldProgram, nativeOtherSignIn, nativeNoAnswer}
	slices.Sort(all)
	if !reflect.DeepEqual(slices.Compact(slices.Clone(all)), all) {
		t.Error("two conditions have the same detail")
	}
}
