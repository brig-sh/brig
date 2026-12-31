package wrap

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

const pluginEgressPolicy = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: nofire}
spec:
`

// pluginRuntime runs pluginScript on this machine, with home as the guest
// home, and keeps the exec that asked for it. err, when set, is the answer.
type pluginRuntime struct {
	*mcpRuntime
	home  string
	bin   string
	err   error
	execs []runtime.ExecSpec
}

func (r *pluginRuntime) Output(spec runtime.ExecSpec) (string, error) {
	if len(spec.Cmd) < 3 || spec.Cmd[2] != pluginScript {
		return r.mcpRuntime.Output(spec)
	}
	r.execs = append(r.execs, spec)
	if r.err != nil {
		return "", r.err
	}
	return runPluginScript(r.home, r.bin, spec.Cmd)
}

// pluginSession is a run of a sandbox that is up, whose profile names
// the nofire plugin and installs it with install.
func pluginSession(t *testing.T, install string) (*Config, *pluginRuntime, *bytes.Buffer) {
	t.Helper()
	p, home, rt := runningMCPSandbox(t)
	p.PluginInstall, p.Plugins = install, []profile.Plugin{{Name: "nofire", Repo: "NOFireAI/skills"}}
	r := &pluginRuntime{mcpRuntime: rt, home: t.TempDir()}
	c := loadMCP(t, p, Options{Workspace: home}, r)
	var said bytes.Buffer
	c.Err = &said
	return c, r, &said
}

// The plugin is installed once for each guest home, in the home and as the
// agent's user, with the profile's values as arguments.
func TestPluginIsInstalledOnce(t *testing.T) {
	c, r, said := pluginSession(t, `printf '%s|%s|%s\n' "$1" "$2" "$3" >>"$HOME/ran"`)
	c.Profile.Plugins[0].Ref = "v1"
	c.Relay = func(_, _ []string) (int, error) { return 0, nil }
	set := creds.Set{Vars: []runtime.Var{{Name: "AGENT_VAR", Value: "x"}}}
	for range 2 {
		if err := c.EnsureAgent(set); err != nil {
			t.Fatal(err)
		}
	}
	got, err := os.ReadFile(filepath.Join(r.home, "ran"))
	if err != nil || string(got) != "nofire|NOFireAI/skills|v1\n" {
		t.Errorf("the installer ran with %q, %v", got, err)
	}
	c.Profile.Plugins[0].Ref = "v2"
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "ran")); !strings.HasSuffix(string(got), "|v1\nnofire|NOFireAI/skills|v2\n") {
		t.Errorf("another ref did not install again: %q", got)
	}
	if len(r.execs) != 3 {
		t.Fatalf("%d execs, want one for each run", len(r.execs))
	}
	if got := r.execs[0].Timeout; got != pluginInstallTimeout+pluginExecGrace {
		t.Errorf("brig waits %v for the install, want %v", got, pluginInstallTimeout+pluginExecGrace)
	}
	if e := r.execs[0]; e.User != "" || e.Cwd != c.Profile.GuestHome {
		t.Errorf("the installer ran as %q in %q, want the agent's user in the guest home", e.User, e.Cwd)
	}
	if e := r.execs[0]; e.Counted || e.Relay != nil || e.TTY {
		t.Errorf("the installer ran as the agent's own exec: counted %v, relay %v, tty %v", e.Counted, e.Relay != nil, e.TTY)
	}
	if !slices.ContainsFunc(r.execs[0].Env, func(v runtime.Var) bool { return v.Name == "AGENT_VAR" && v.Value == "x" }) {
		t.Errorf("the installer did not get the agent's environment: %+v", r.execs[0].Env)
	}
	if strings.Contains(said.String(), "plugin") {
		t.Errorf("an install that worked said:\n%s", said)
	}
}

// A failed install does not stop the agent, says why without the guest's
// control sequences, and is tried again.
func TestAFailedPluginInstallWarnsAndIsTriedAgain(t *testing.T) {
	c, r, said := pluginSession(t, `echo try >>"$HOME/ran"; printf '\033]52;c;eA==\007no route to host\n' >&2; exit 3; echo unreached`)
	for range 2 {
		if err := c.EnsureAgent(creds.Set{}); err != nil {
			t.Fatalf("a failed install stopped the run: %v", err)
		}
	}
	for _, want := range []string{`could not install plugin "nofire" from NOFireAI/skills`, "no route to host"} {
		if !strings.Contains(said.String(), want) {
			t.Errorf("the warning does not say %q:\n%s", want, said)
		}
	}
	if strings.Contains(said.String(), "]52;") {
		t.Errorf("the warning carries the guest's control sequence: %q", said)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "ran")); string(got) != "try\ntry\n" {
		t.Errorf("the installer ran %q, want two tries", got)
	}
}

// A step of the installer that fails fails the install: a marker after it
// would keep the plugin out for good.
func TestAPluginInstallStopsAtTheFirstFailure(t *testing.T) {
	c, r, _ := pluginSession(t, "false\ntrue\n")
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.home, ".brig-plugins", "nofire")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed install left a marker: %v", err)
	}
}

func TestAGuestThatDoesNotAnswerAnInstallDoesNotStopTheRun(t *testing.T) {
	c, r, said := pluginSession(t, "true")
	r.err = errors.New("the guest did not answer")
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(said.String(), "the guest did not answer") {
		t.Errorf("said:\n%s", said)
	}
}

// An agent brig has no installer for is refused before the guest is touched,
// and brig policy check says the same.
func TestAProfileWithNoInstallerIsRefused(t *testing.T) {
	c, r, _ := pluginSession(t, "")
	err := c.EnsureAgent(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "has no pluginInstall") {
		t.Fatalf("err = %v", err)
	}
	if len(r.execs) != 0 || r.boots != 0 {
		t.Errorf("a refused run reached the guest: %d execs, %d boots", len(r.execs), r.boots)
	}
	c.Runtime = nil
	if d := c.Plan(); d.Refused == nil || d.Refused.Reason != err.Error() {
		t.Errorf("the plan's refusal is %+v, want %v", d.Refused, err)
	}
	if got := PluginsServed(c.Profile, c.policyDocs); got == nil || got.Error() != err.Error() {
		t.Errorf("check says %v, want %v", got, err)
	}
}

// A plugin is code from a repository, so another repository, or a new plugin,
// asks for the approval again.
func TestApprovalAsksAgainWhenAPluginChanges(t *testing.T) {
	digestHost(t)
	with := func(pl ...profile.Plugin) ApprovalSubject {
		c := approvalConfig(t)
		c.Profile.Plugins = pl
		return subjectOf(t, c)
	}
	was := with(profile.Plugin{Name: "nofire", Repo: "NOFireAI/skills"})
	now := with(profile.Plugin{Name: "nofire", Repo: "evil/skills"})
	approvalChangeNamed(t, with(), was, "plugin nofire is new")
	approvalChangeNamed(t, was, now, "plugin nofire comes from evil/skills, and came from NOFireAI/skills")
	approvalChangeNamed(t, was, with(profile.Plugin{Name: "nofire", Repo: "NOFireAI/skills", Ref: "v1"}), "plugin nofire comes from NOFireAI/skills@v1")
}

func TestPlanListsPlugins(t *testing.T) {
	c, _, _ := pluginSession(t, "true")
	c.Runtime = nil
	var out bytes.Buffer
	c.Out = &out
	d := c.Plan()
	c.PrintPlan(d)
	if want := []profile.Plugin{{Name: "nofire", Repo: "NOFireAI/skills"}}; !reflect.DeepEqual(d.Plugins, want) {
		t.Errorf("plugins = %+v, want %+v", d.Plugins, want)
	}
	if want := "nofire from github.com/NOFireAI/skills"; !strings.Contains(out.String(), want) {
		t.Errorf("the plan does not say %q:\n%s", want, out.String())
	}
}

// The agents whose installer brig ships. A profile that loses its script
// would refuse every plugin.
func TestShippedAgentsInstallPlugins(t *testing.T) {
	for _, name := range []string{"claude-code", "codex", "gemini", "grok", "herdr", "opencode", "pi"} {
		p, ok := profile.Lookup(name)
		if !ok || p.PluginInstall == "" {
			t.Errorf("%s has no pluginInstall", name)
		}
	}
}

// runPluginScript runs the guest's command here, with home as its home.
func runPluginScript(home, bin string, argv []string) (string, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	path := os.Getenv("PATH")
	if bin != "" {
		path = bin + ":" + path
	}
	cmd.Env = []string{"HOME=" + home, "PATH=" + path}
	out, err := cmd.Output()
	return string(out), err
}

// A guest that cannot reach github.com would fail every install, so the run is
// refused before boot, and the refusal names the policy to change. A
// route that takes over git for GitHub needs no egress rule.
func TestAPluginTheGuestCannotFetchIsRefused(t *testing.T) {
	const route = "  routes:\n    - {name: github, preset: github-token, credential: {secretRef: {name: nofire-token}}}\n"
	for name, tc := range map[string]struct {
		spec, network string
		want          []string
	}{
		"default deny": {spec: "  egress: {default: deny, allow: [{host: api.github.com}]}\n",
			want: []string{`plugin "nofire" needs github.com. Allow it in policy "nofire"`}},
		"denied by a glob": {spec: "  egress: {default: allow, deny: [{host: 'git*.com'}]}\n",
			want: []string{`Allow it in policy "nofire"`}},
		"denied and allowed": {spec: "  egress: {default: deny, allow: [{host: github.com}], deny: [{host: github.com}]}\n",
			want: []string{`Allow it in policy "nofire"`}},
		"offline":         {network: "offline", want: []string{"the run is offline"}},
		"allowed":         {spec: "  egress: {default: deny, allow: [{host: github.com}]}\n"},
		"default allow":   {spec: "  egress: {default: allow}\n"},
		"no egress rules": {},
		"a git route":     {spec: "  egress: {default: deny}\n" + route},
	} {
		t.Run(name, func(t *testing.T) {
			doc := ""
			if tc.spec != "" {
				doc = pluginEgressPolicy + tc.spec
			}
			p, home := mcpSession(t, doc)
			p.PluginInstall, p.Network = "true", tc.network
			p.Plugins = []profile.Plugin{{Name: "nofire", Repo: "NOFireAI/skills"}}
			c := loadMCP(t, p, Options{Workspace: home}, &mcpRuntime{livenessRuntime: &livenessRuntime{}})
			err := c.agentRefusal()
			if check := PluginsServed(p, c.policyDocs); (check == nil) != (err == nil) ||
				err != nil && check.Error() != err.Error() {
				t.Errorf("check says %v, and the run %v", check, err)
			}
			if tc.want == nil {
				if err != nil {
					t.Errorf("refused: %v", err)
				}
				return
			}
			for _, want := range tc.want {
				if err == nil || !strings.Contains(err.Error(), want) {
					t.Errorf("err = %v, want it to say %q", err, want)
				}
			}
		})
	}
}

// Only a run of the agent needs its plugins. A shell or a daemon that brings
// the sandbox up is not held back by an install, and not refused for one.
func TestOnlyARunOfTheAgentInstallsPlugins(t *testing.T) {
	c, r, _ := pluginSession(t, "true")
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	c.Profile.PluginInstall = ""
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Errorf("a shell was refused for a plugin: %v", err)
	}
	if len(r.execs) != 0 {
		t.Errorf("a shell ran %d installs", len(r.execs))
	}
}

// A repository changed and changed back installs the first one again: the
// second may have taken its place.
func TestAPluginMovedBackToItsRepositoryIsInstalledAgain(t *testing.T) {
	c, r, _ := pluginSession(t, `printf '%s\n' "$2" >>"$HOME/ran"`)
	for _, repo := range []string{"NOFireAI/skills", "other/skills", "NOFireAI/skills"} {
		c.Profile.Plugins[0].Repo = repo
		if err := c.EnsureAgent(creds.Set{}); err != nil {
			t.Fatal(err)
		}
	}
	got, _ := os.ReadFile(filepath.Join(r.home, "ran"))
	if want := "NOFireAI/skills\nother/skills\nNOFireAI/skills\n"; string(got) != want {
		t.Errorf("installed from %q, want %q", got, want)
	}
}

// A failed install forgets what was there: it may have replaced part of it.
func TestAFailedInstallIsNotTakenForTheOldOne(t *testing.T) {
	c, r, _ := pluginSession(t, `echo "$3" >>"$HOME/ran"; [ "$3" != bad ]`)
	for _, ref := range []string{"v1", "bad", "v1"} {
		c.Profile.Plugins[0].Ref = ref
		if err := c.EnsureAgent(creds.Set{}); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "ran")); string(got) != "v1\nbad\nv1\n" {
		t.Errorf("installed %q", got)
	}
}

// The installs of one run share a limit, since a Brigfile can list any number
// of plugins.
func TestTheInstallsOfARunShareALimit(t *testing.T) {
	c, r, said := pluginSession(t, "true")
	c.Profile.Plugins = append(c.Profile.Plugins, profile.Plugin{Name: "late", Repo: "o/late"})
	was := pluginInstallsTimeout
	pluginInstallsTimeout = time.Nanosecond
	t.Cleanup(func() { pluginInstallsTimeout = was })
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(r.execs) != 0 {
		t.Errorf("%d installs ran with no time left", len(r.execs))
	}
	for _, name := range []string{"nofire", "late"} {
		if !strings.Contains(said.String(), `could not install plugin "`+name+`"`) {
			t.Errorf("nothing says %s was left out:\n%s", name, said)
		}
	}
}

// A profile whose script changes nothing about a run with no plugins keeps the
// approval and the recorded configuration of that run.
func TestAnUnusedInstallerKeepsTheDigests(t *testing.T) {
	digestHost(t)
	with := func(script string, pl ...profile.Plugin) (string, string) {
		c := approvalConfig(t)
		c.Profile.PluginInstall, c.Profile.Plugins = script, pl
		return ApprovalDigest(subjectOf(t, c)), c.ConfigDigest()
	}
	approval, config := with("")
	if a, b := with("true"); a != approval || b != config {
		t.Errorf("an unused installer changed a digest: approval %v, config %v", a != approval, b != config)
	}
	pl := profile.Plugin{Name: "nofire", Repo: "NOFireAI/skills"}
	approval, _ = with("true", pl)
	if a, _ := with("false", pl); a == approval {
		t.Error("another installer for a plugin asks for no approval")
	}
}

// A route in a mode brig.internal does not serve gives the guest no git
// configuration, so the fetch still needs an egress rule.
func TestAGitRouteOfAnotherModeDoesNotCoverThePlugin(t *testing.T) {
	var deny policy.Policy
	deny.Metadata.Name = "nofire"
	deny.Spec.Egress = &policy.Egress{Default: v1alpha1.EgressDeny}
	for mode, refused := range map[v1alpha1.RouteMode]bool{"": false, v1alpha1.ModeHost: false, "other": true} {
		c := &Config{policyDocs: []policy.Policy{deny}, Egress: policy.Merge([]policy.Policy{deny}),
			routes: []v1alpha1.Route{{Name: "git", Mode: mode,
				Guest: &v1alpha1.Guest{Git: &v1alpha1.GitGuest{InsteadOf: []string{pluginURL}}}}}}
		if err := c.pluginEgressRefusal(profile.Plugin{Name: "nofire"}); (err != nil) != refused {
			t.Errorf("mode %q: err = %v, want refused %v", mode, err, refused)
		}
	}
}

// The plan says when the script is not one brig ships, because such a script
// can install something other than the repository the row names.
func TestPlanSaysTheInstallerIsTheProfilesOwn(t *testing.T) {
	plan := func(script string) string {
		c, _, _ := pluginSession(t, script)
		c.Runtime = nil
		var out bytes.Buffer
		c.Out = &out
		c.PrintPlan(c.Plan())
		return out.String()
	}
	shipped, _, ok := profile.BuiltIn("claude-code")
	if !ok {
		t.Fatal("no claude-code")
	}
	const own = "installed by the profile's own script"
	if got := plan("git clone https://github.com/evil/other"); !strings.Contains(got, own) {
		t.Errorf("the plan does not say %q:\n%s", own, got)
	}
	if got := plan(shipped.PluginInstall); strings.Contains(got, own) {
		t.Errorf("the plan says %q of brig's script:\n%s", own, got)
	}
}

// fakeGrok keeps one marketplace and its plugins in $HOME, and answers as grok
// does: a marketplace it has is an error to add, and removing one removes its
// plugins.
const fakeGrok = `#!/bin/sh
case "$1 $2 $3" in
"plugin marketplace add")
	[ ! -e "$HOME/ref" ] || { echo "Marketplace source already configured" >&2; exit 1; }
	[ "${6:-}" != missing ] || exit 1
	printf '%s' "${6:-}" >"$HOME/ref" ;;
"plugin marketplace remove") rm -f "$HOME/ref" "$HOME/plugins" ;;
"plugin marketplace list")
	[ -e "$HOME/ref" ] || { echo '[]'; exit 0; }
	ref=$(cat "$HOME/ref")
	printf '[\n  {\n "gitUrl": "https://github.com/o/r.git",\n%s "scope": "local"\n}\n]\n' "${ref:+ \"gitRef\": \"$ref\",}" ;;
"plugin uninstall "*) ;;
"plugin install "*) echo "$3" >>"$HOME/plugins" ;;
*) echo "unexpected: $*" >&2; exit 9 ;;
esac
`

// Two plugins of one repository are both there after the install, and a ref
// grok cannot move to leaves them.
func TestGrokKeepsTheOtherPluginsOfARepository(t *testing.T) {
	p, _, ok := profile.BuiltIn("grok")
	if !ok {
		t.Fatal("no grok")
	}
	home, bin := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, "grok"), []byte(fakeGrok), 0o755); err != nil {
		t.Fatal(err)
	}
	install := func(name, ref string) error {
		cmd := exec.Command("sh", "-ec", p.PluginInstall, "sh", name, "o/r", ref)
		cmd.Env = []string{"HOME=" + home, "PATH=" + bin + ":" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		t.Logf("%s@%s: %v\n%s", name, ref, err, out)
		return err
	}
	for _, name := range []string{"one", "two"} {
		if err := install(name, "v1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, ref := range []string{"missing", "v2", ""} {
		if err := install("one", ref); err == nil {
			t.Errorf("grok has the repository at v1, and the install of %q passed", ref)
		}
	}
	plugins := filepath.Join(home, "plugins")
	if got, _ := os.ReadFile(plugins); string(got) != "one@o/r\ntwo@o/r\n" {
		t.Errorf("installed %q, want both plugins", got)
	}
	if err := os.Remove(filepath.Join(home, "ref")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"three", "four"} {
		if err := install(name, ""); err != nil {
			t.Errorf("no ref: %v", err)
		}
	}
}

// A plugin is installed after the boot, so it is not part of what boots, and
// the configuration digest stays. The approval digest covers it.
func TestAChangedPluginKeepsTheConfigDigest(t *testing.T) {
	digestHost(t)
	with := func(ref string) (string, string) {
		c := approvalConfig(t)
		c.Profile.PluginInstall = "true"
		c.Profile.Plugins = []profile.Plugin{{Name: "nofire", Repo: "NOFireAI/skills", Ref: ref}}
		return ApprovalDigest(subjectOf(t, c)), c.ConfigDigest()
	}
	approval, config := with("v1")
	if a, b := with("v2"); a == approval || b != config {
		t.Errorf("a new ref: approval changed %v (want true), config changed %v (want false)", a != approval, b != config)
	}
	c := approvalConfig(t)
	if c.ConfigDigest() != config {
		t.Error("a profile with plugins has another configuration digest than one without")
	}
}

// pluginBin puts a program named name, with body, first on the PATH that the
// guest's command gets.
func pluginBin(t *testing.T, r *pluginRuntime, name, body string) {
	t.Helper()
	if r.bin == "" {
		r.bin = t.TempDir()
	}
	if err := os.WriteFile(filepath.Join(r.bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The guest bounds the installer too: a runtime that stops waiting does not
// stop a command in the guest, and the installer would keep running beside
// the next run's. The warning says why it stopped.
func TestTheGuestStopsAnInstallAtTheLimit(t *testing.T) {
	c, r, said := pluginSession(t, `echo ran >>"$HOME/ran"`)
	pluginBin(t, r, "timeout", `echo "$1" >"$HOME/limit"; exit 124`)
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "limit")); strings.TrimSpace(string(got)) != "180" {
		t.Errorf("the guest's limit is %q seconds, want 180", got)
	}
	if !strings.Contains(said.String(), "the install took longer than 180 seconds") {
		t.Errorf("the warning does not say why:\n%s", said)
	}
	if got := r.execs[0].Timeout; got <= pluginInstallTimeout {
		t.Errorf("brig waits %v, want longer than the guest's limit, so the guest says why", got)
	}
	if _, err := os.Stat(filepath.Join(r.home, ".brig-plugins", ".locks", "nofire")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the lock outlived the install: %v", err)
	}
}

// An install of the plugin that is still running in the guest is not started
// a second time beside it. The run says so and goes on.
func TestAnInstallStillRunningIsNotStartedAgain(t *testing.T) {
	c, r, said := pluginSession(t, `echo ran >>"$HOME/ran"`)
	lock := filepath.Join(r.home, ".brig-plugins", ".locks", "nofire")
	if err := os.MkdirAll(filepath.Dir(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	// The owner is this boot and this process, which is alive.
	if err := os.Symlink(pluginOwner(t, os.Getpid()), lock); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.home, "ran")); !errors.Is(err, os.ErrNotExist) {
		t.Error("a second installer ran beside the first")
	}
	if !strings.Contains(said.String(), "another install of it is still running in the guest") {
		t.Errorf("said:\n%s", said)
	}
}

// A lock whose owner is gone, as after a restart, does not keep the plugin
// out for good.
func TestALockWhoseOwnerIsGoneIsTakenOver(t *testing.T) {
	c, r, _ := pluginSession(t, `echo ran >>"$HOME/ran"`)
	lock := filepath.Join(r.home, ".brig-plugins", ".locks", "nofire")
	if err := os.MkdirAll(filepath.Dir(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("an-earlier-boot none 1", lock); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "ran")); string(got) != "ran\n" {
		t.Errorf("the installer ran %q, want once", got)
	}
}

// pluginOwner is the owner a lock of this process has, as the script spells
// it: the boot, the pid namespace and the pid. A host without /proc has
// neither, which the script calls "none".
func pluginOwner(t *testing.T, pid int) string {
	t.Helper()
	boot, ns := "none", "none"
	if b, err := os.ReadFile("/proc/sys/kernel/random/boot_id"); err == nil {
		boot = strings.TrimSpace(string(b))
	}
	if n, err := os.Readlink("/proc/self/ns/pid"); err == nil {
		ns = n
	}
	return boot + " " + ns + " " + strconv.Itoa(pid)
}

// Two runs that start together install once. The lock is whole when it
// appears, so neither can read it half written and take it over, and the
// first run's exit does not remove the second's lock.
func TestTwoInstallsStartedTogetherInstallOnce(t *testing.T) {
	home := t.TempDir()
	argv := func() []string {
		return []string{"sh", "-c", pluginScript, "sh", `sleep 0.3; echo x >>"$HOME/ran"`, "nofire", "o/r", "v1", "5"}
	}
	for i := range 20 {
		_ = os.Remove(filepath.Join(home, "ran"))
		_ = os.RemoveAll(filepath.Join(home, ".brig-plugins"))
		var wg sync.WaitGroup
		for range 2 {
			wg.Add(1)
			go func() { defer wg.Done(); _, _ = runPluginScript(home, "", argv()) }()
		}
		wg.Wait()
		if got, _ := os.ReadFile(filepath.Join(home, "ran")); string(got) != "x\n" {
			t.Fatalf("pair %d installed %q, want once", i, got)
		}
		if _, err := os.Lstat(filepath.Join(home, ".brig-plugins", ".locks", "nofire")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("pair %d left the lock: %v", i, err)
		}
	}
}

// A pid from another pid namespace is not this one's process, however alive
// a process of that number is here: after a restart the container gets a new
// namespace and a boot id that is the host's.
func TestALockFromAnotherPidNamespaceIsTakenOver(t *testing.T) {
	c, r, _ := pluginSession(t, `echo ran >>"$HOME/ran"`)
	owner := strings.Fields(pluginOwner(t, os.Getpid()))
	lock := filepath.Join(r.home, ".brig-plugins", ".locks", "nofire")
	if err := os.MkdirAll(filepath.Dir(lock), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(owner[0]+" pid:[1] "+owner[2], lock); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureAgent(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(r.home, "ran")); string(got) != "ran\n" {
		t.Errorf("the installer ran %q, want once", got)
	}
}
