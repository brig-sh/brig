// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/session"
)

// A native sign-in is the one a person makes in the program itself, inside the
// guest, with their own account. The agent holds no part of it: it checks that
// the sandbox is one where the sign-in stays in guest memory, starts the
// program, and asks the program for one word of state. See signin.go for the
// last.
//
// What the guest answers is the guest's to forge, and a root guest can change
// what it runs after the answer. So the conditions that the host knows by
// itself are taken from the host's records, and the guest is asked only for
// what it alone can show.

// The details of a start refused as auth_not_isolated, one for each condition.
// Each is a fixed text: nothing that the guest answered is in one, and no path
// or value of the host.
const (
	nativeNotServed    = "this host has no isolated sign-in for the program; nothing was started"
	nativeOtherProfile = "the sandbox does not run the claude-code profile; nothing was started"
	nativeNotMarked    = "the sandbox is not marked as one that holds no credential of the host; nothing was started"
	nativeHostMounts   = "the history, the sessions, the projects, the plugins or the settings of the program are not kept from the host for this boot; nothing was started"
	nativeNotInMemory  = "the directory the program keeps its sign-in in is not on guest memory; nothing was started"
	nativeNoSettings   = "the managed settings of the program are not in force; nothing was started"
	nativeOldProgram   = "the program is older than 2.1.339 or did not tell its version; nothing was started"
	nativeOtherSignIn  = "the guest home, or the settings in it or in the workspace, name an apiKeyHelper, an Anthropic profile or a credential variable, or write a letter, a digit or an underscore as a \\u escape, so a start with a sign-in needs a new sandbox; nothing was started"
	nativeEarlier      = "an earlier start of this boot was for a sign-in, so a start without one needs a new sandbox; nothing was started"
	nativeNoAnswer     = "the sandbox did not answer what it was asked before a sign-in; nothing was started"
)

// nativeMinVersion is the first version of the program that a sign-in is
// started with.
var nativeMinVersion = [3]int{2, 1, 339}

const (
	// nativeCheckLimit bounds the check in the guest. The script bounds each
	// step of its own by less.
	nativeCheckLimit = 20 * time.Second
	// nativeCheckMax bounds its answer, most of which is the mount table.
	nativeCheckMax = 512 << 10
)

// isolatedScript is the last step before the program: it takes the variables
// that would sign it in another way out of the environment, whatever put them
// there, the image included, and has the kernel write no core of a process that
// holds a sign-in. It also has the program look for no update: the image holds
// the version the sandbox runs. It runs in the guest since only there is all of
// the environment known. The program does not start when any of it fails.
const isolatedScript = `ulimit -c 0 && unset -v ${!ANTHROPIC_@} ${!CLAUDE_CODE_USE_@} ${!CLAUDE_CODE_OAUTH_@} GH_TOKEN GITHUB_TOKEN && export DISABLE_UPDATES=1 || exit 125
exec "$@"`

// isolated is argv behind isolatedScript. With -p, bash reads no startup file
// and takes no function from the environment.
func isolated(argv []string) []string {
	return append([]string{"bash", "-p", "-c", isolatedScript, "bash"}, argv...)
}

// signsIn reports whether name is a variable that isolatedScript takes out.
func signsIn(name string) bool {
	return name == "GH_TOKEN" || name == "GITHUB_TOKEN" || slices.ContainsFunc(
		[]string{"ANTHROPIC_", "CLAUDE_CODE_USE_", "CLAUDE_CODE_OAUTH_"}, func(p string) bool { return strings.HasPrefix(name, p) })
}

// nativeGuest asks the guest of one sandbox as its program would run there:
// with the same user, directory and environment, behind isolatedScript.
type nativeGuest struct {
	// home and config are the guest home and where the program keeps its
	// state, which the host decided.
	home, config string
	// ask runs script in the guest and returns what it printed. An error can
	// hold words of the guest, so no caller may show it.
	ask func(ctx context.Context, script string, limit time.Duration) (string, error)
}

// nativeGuest resolves the guest of rec, whose guest home on the host is home.
func (o sandboxOps) nativeGuest(rec sandboxRecord, home string) (nativeGuest, error) {
	rt, ok := o.rt.(brigruntime.Runtime)
	if !ok || rt.Kind() != "hull" {
		return nativeGuest{}, errors.New("a sign-in is served on hull alone")
	}
	spec, err := o.terminalSpec(rec, home)
	if err != nil {
		return nativeGuest{}, err
	}
	g := nativeGuest{}
	for i, v := range spec.Env {
		switch v.Name {
		case "HOME":
			g.home = v.Value
		case "CLAUDE_CONFIG_DIR":
			g.config = v.Value
		}
		// As terminalInSandbox does: only the name goes on a command line.
		spec.Env[i].Secret = !brigruntime.ReadsForItself(v.Name)
	}
	if g.home == "" || g.config == "" {
		return nativeGuest{}, errors.New("the profile does not say where the program keeps its state")
	}
	spec.TTY, spec.Counted = false, false
	spec.Env = slices.DeleteFunc(spec.Env, func(v brigruntime.Var) bool { return signsIn(v.Name) })
	g.ask = func(ctx context.Context, script string, limit time.Duration) (string, error) {
		ctx, cancel := context.WithTimeout(ctx, limit)
		defer cancel()
		s := spec
		s.Cmd, s.Ctx, s.Timeout = isolated([]string{"bash", "-p", "-c", script, "bash"}), ctx, limit
		return rt.Output(s)
	}
	return g, nil
}

// nativeProfileReady reports whether the claude-code profile of this host is
// one that a native sign-in can be served on.
func nativeProfileReady() bool {
	p, ok := profile.Lookup(nativeProfile)
	return ok && p.Name == nativeProfile && p.RuntimeBin == "" && signInDir(p) != ""
}

// nativeRefusal is why the sandbox of rec is not one for a native sign-in, by
// the records of this host alone, or "". The caller holds the sandbox's lock.
func (m *managedCommander) nativeRefusal(rec sandboxRecord) string {
	if m.native == nil {
		return nativeNotServed
	}
	ref, err := session.ParseRef(rec.SandboxRef)
	switch {
	case err != nil || ref.Agent != nativeProfile:
		return nativeOtherProfile
	// The record is of a version 1 create, which always asks for a sandbox with
	// no credential of the host. Whether brig still holds it to be one is in
	// brig's own boot record.
	case !rec.interactive() || !m.boot(rec.Sandbox).NoHostCredentials:
		return nativeNotMarked
	case !rec.StateInMemory:
		return nativeHostMounts
	case !rec.ManagedSettings:
		return nativeNoSettings
	}
	return ""
}

// checkGuest asks the guest of rec whether a sign-in stays in it, and returns
// why not, or "". It can take nativeCheckLimit, so the caller holds no lock.
func (m *managedCommander) checkGuest(ctx context.Context, rec sandboxRecord) string {
	g, err := m.native(rec, m.homes.path(rec.Sandbox))
	if err != nil {
		// Of the host's own load: nothing was asked yet.
		m.logf("could not resolve the program of %s for a sign-in: %s", rec.Sandbox, cleanReason(err))
		return nativeNoAnswer
	}
	out, err := g.ask(ctx, nativeCheckScript, nativeCheckLimit)
	if err != nil {
		return nativeNoAnswer
	}
	return g.judge(out)
}

// nativeCheckScript prints what a start with a native sign-in is judged by, one
// fact a line. The files it looks in are those the program takes settings from
// that the guest can write to, and the names it looks for are those that sign
// the program in another way, or put a variable that isolatedScript took out
// back. JSON can write a letter of such a name as \u0041, so an escape of an
// ASCII letter, a digit or an underscore is a hit too. The escape of another
// character is not, as many programs write & and < so, and neither is a u0041
// after an escaped backslash. Without the NULs, UTF-16 reads as ASCII. grep
// exits 1 when there is none, and any other answer, or a file that could not be
// read to its end, counts as a hit.
const nativeCheckScript = `printf 'version %s\n' "$(timeout -k 1 8 claude --version </dev/null 2>/dev/null | head -c 100 | head -n 1)"
printf 'settings %s\n' "$(timeout -k 1 2 sha256sum /etc/claude-code/managed-settings.json 2>/dev/null | head -c 64)"
other=no
for f in "$CLAUDE_CONFIG_DIR/settings.json" "$CLAUDE_CONFIG_DIR/settings.local.json" "$HOME/.claude/settings.json" "$HOME/.claude/settings.local.json" ` + guestWorkspace + `/.claude/settings.json ` + guestWorkspace + `/.claude/settings.local.json; do
	[ -e "$f" ] || [ -L "$f" ] || continue
	timeout -k 1 1 cat "$f" 2>/dev/null | tr -d '\000' | LC_ALL=C grep -aqE 'apiKeyHelper|ANTHROPIC_|CLAUDE_CODE_OAUTH_|CLAUDE_CODE_USE_|GH_TOKEN|GITHUB_TOKEN|(^|[^\\])(\\\\)*\\u00(3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff])'
	[ "${PIPESTATUS[*]}" = '0 0 1' ] || other=yes
done
[ -z "$(timeout -k 1 1 ls -A "$HOME/.config/anthropic" 2>/dev/null | head -c 1)" ] || other=yes
printf 'other %s\n' "$other"
printf 'mounts\n'
head -c 262144 /proc/self/mountinfo
printf 'end\n'`

// judge reads the answer of nativeCheckScript. Every line has to be as the
// script prints it.
func (g nativeGuest) judge(out string) string {
	if len(out) > nativeCheckMax {
		return nativeNoAnswer
	}
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) < 6 || lines[3] != "mounts" || lines[len(lines)-1] != "end" {
		return nativeNoAnswer
	}
	version, ok1 := strings.CutPrefix(lines[0], "version ")
	settings, ok2 := strings.CutPrefix(lines[1], "settings ")
	other, ok3 := strings.CutPrefix(lines[2], "other ")
	mounts, ok4 := parseMounts(lines[4 : len(lines)-1])
	switch {
	case !ok1 || !ok2 || !ok3 || !ok4 || other != "yes" && other != "no":
		return nativeNoAnswer
	// The second one is where the program keeps a sign-in that goes through an
	// Anthropic profile. It is in the home, which is a share of the host.
	case !mounts.inMemory(g.config) || !mounts.inMemory(g.home+"/.config/anthropic"):
		return nativeNotInMemory
	case mounts.below(g.config):
		return nativeHostMounts
	case settings != managedSettingsDigest():
		return nativeNoSettings
	case !newEnough(version):
		return nativeOldProgram
	case other == "yes":
		return nativeOtherSignIn
	}
	return ""
}

// guestMount is one line of the guest's mount table.
type guestMount struct{ point, fstype string }

// guestMounts is the mount table, in its own order: a later mount hides an
// earlier one at the same place or below it.
type guestMounts []guestMount

func parseMounts(lines []string) (guestMounts, bool) {
	var out guestMounts
	for _, l := range lines {
		before, after, ok := strings.Cut(l, " - ")
		f, rest := strings.Fields(before), strings.Fields(after)
		if !ok || len(f) < 6 || len(rest) < 2 || !strings.HasPrefix(f[4], "/") {
			return nil, false
		}
		out = append(out, guestMount{point: f[4], fstype: rest[0]})
	}
	return out, true
}

// inMemory reports whether dir is the place of a tmpfs, with nothing mounted
// over it since.
func (m guestMounts) inMemory(dir string) bool {
	for i := len(m) - 1; i >= 0; i-- {
		if m[i].point == dir {
			return m[i].fstype == "tmpfs"
		}
		if strings.HasPrefix(dir, strings.TrimSuffix(m[i].point, "/")+"/") {
			return false
		}
	}
	return false
}

// below reports whether anything is mounted below dir.
func (m guestMounts) below(dir string) bool {
	return slices.ContainsFunc(m, func(g guestMount) bool { return strings.HasPrefix(g.point, dir+"/") })
}

var programVersion = regexp.MustCompile(`^([0-9]{1,6})\.([0-9]{1,6})\.([0-9]{1,6}) \(Claude Code\)$`)

// newEnough reports whether line, as the program prints it for --version, names
// nativeMinVersion or a later one. A pre-release does not match, and so is not.
func newEnough(line string) bool {
	f := programVersion.FindStringSubmatch(line)
	if f == nil {
		return false
	}
	var v [3]int
	for i := range v {
		v[i], _ = strconv.Atoi(f[i+1])
	}
	return slices.Compare(v[:], nativeMinVersion[:]) >= 0
}

// native reports whether s is a start with a native sign-in.
func (s *terminalStart) native() bool { return s != nil && s.Auth == hoststmt.ManagedAuthNative }
