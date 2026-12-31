package cli

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// seedTargetSession is seedProject with what a boot of this build records
// beside it: the profile's guest home and its name.
func seedTargetSession(t *testing.T, rt *projectRuntime, root, target, session string) wrap.ProjectSession {
	t.Helper()
	ps := seedProject(t, rt, root, target, session)
	ps.GuestHome, ps.Profile = "/home/agent", "claude-code"
	if err := wrap.RecordProject(ps); err != nil {
		t.Fatal(err)
	}
	return ps
}

// envOf is an exec's environment as NAME=value lines, in order.
func envOf(spec runtime.ExecSpec) []string {
	var out []string
	for _, v := range spec.Env {
		out = append(out, v.Name+"="+v.Value)
	}
	return out
}

// sh --target runs the command in the running session of the target, from
// the project root, the target and the session alone: the Brigfile is gone.
// The command runs under the login shell sh always uses, in the project where
// the run mounted it, with BRIG_PROJECT and the HOME the run recorded, and
// nothing else.
func TestShATargetRunsInItsRunningSession(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	fix := seedTargetSession(t, rt, root, "dev", "fix")
	if err := os.Remove(filepath.Join(root, brigfile.FileName)); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Join(root, "sub"))

	if _, _, err := runQuiet(t, "sh", "--target", "dev", "--", "make", "test"); err != nil {
		t.Fatalf("sh --target dev: %v", err)
	}
	if _, _, err := runQuiet(t, "sh", "--target=dev", "--session=fix", "--", "-c", "echo hi"); err != nil {
		t.Fatalf("sh --target dev --session fix: %v", err)
	}
	if len(rt.execs) != 2 {
		t.Fatalf("execs %+v, want two", rt.execs)
	}
	guest := "/work/" + filepath.Base(root)
	got := rt.execs[0]
	if got.Name != dev.Sandbox {
		t.Errorf("exec'd in %s, want %s", got.Name, dev.Sandbox)
	}
	if want := []string{"bash", "-lc", `"$@"`, "bash", "make", "test"}; !slices.Equal(got.Cmd, want) {
		t.Errorf("cmd %q, want %q", got.Cmd, want)
	}
	// No guest terminal: the test's stdin and stdout are not terminals, and a
	// command driven by a script gets plain pipes. --tty asks for one anyway.
	if got.Cwd != guest || got.TTY {
		t.Errorf("cwd %q tty %v, want %q and no terminal", got.Cwd, got.TTY, guest)
	}
	if _, _, err := runQuiet(t, "sh", "--tty", "--target", "dev", "--", "make", "test"); err != nil {
		t.Fatalf("sh --tty --target dev: %v", err)
	}
	if len(rt.execs) != 3 || !rt.execs[2].TTY {
		t.Errorf("sh --tty --target dev ran %+v, want a third exec on a terminal", rt.execs)
	}
	if want := []string{"HOME=/home/agent", "BRIG_PROJECT=" + guest}; !slices.Equal(envOf(got), want) {
		t.Errorf("env %q, want exactly %q", envOf(got), want)
	}
	if rt.execs[1].Name != fix.Sandbox || !slices.Equal(rt.execs[1].Cmd, []string{"bash", "-lc", "echo hi"}) {
		t.Errorf("--session fix ran %q in %s, want bash -lc in %s", rt.execs[1].Cmd, rt.execs[1].Name, fix.Sandbox)
	}
	if len(rt.stopped) != 0 || len(rt.removed) != 0 {
		t.Errorf("sh stopped %q, removed %q", rt.stopped, rt.removed)
	}
}

// The command gets no credential. The target's profile binds the host's
// Anthropic key, and BRIG_FORWARD_ENV names a variable of yours, yet neither
// name nor value reaches the exec: nothing on this path reads the profile
// that binds them.
func TestShATargetForwardsNoCredential(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	seedTargetSession(t, rt, root, "dev", "")
	const secret = "sk-ant-sh-target-must-not-leak"
	t.Setenv("ANTHROPIC_API_KEY", secret)
	t.Setenv("BRIG_SH_TARGET_TOKEN", secret)
	t.Setenv("BRIG_FORWARD_ENV", "BRIG_SH_TARGET_TOKEN")

	for _, verb := range []string{"sh", "exec"} {
		if _, _, err := runQuiet(t, verb, "--target", "dev", "--", "env"); err != nil {
			t.Fatalf("%s --target dev: %v", verb, err)
		}
	}
	if len(rt.execs) != 2 {
		t.Fatalf("execs %+v, want two", rt.execs)
	}
	for _, spec := range rt.execs {
		for _, v := range spec.Env {
			if v.Value == secret || v.Name == "ANTHROPIC_API_KEY" || v.Name == "BRIG_SH_TARGET_TOKEN" ||
				strings.HasPrefix(v.Name, "BRIG_MCP") {
				t.Errorf("%s=%s reached the guest", v.Name, v.Value)
			}
		}
		if slices.ContainsFunc(spec.Cmd, func(a string) bool { return strings.Contains(a, secret) }) {
			t.Errorf("the value is in argv %q", spec.Cmd)
		}
	}
}

// A session that is not running is refused, and nothing boots: a run of a
// target boots only what you approved. The refusal exits 3 and names the run
// that starts it. A session brig has no record of, and the runtime has no
// sandbox for, is refused the same way and gets no home.
func TestShATargetNeverBootsAStoppedSession(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	rt.have[dev.Sandbox] = "stopped"

	for _, args := range [][]string{
		{"sh", "--target", "dev", "--", "true"},
		{"sh", "--target", "dev"},
		{"exec", "--target", "dev", "--", "true"},
		{"sh", "--target", "dev", "--session", "gone", "--", "true"},
		{"sh", "--target", "ci", "--", "true"},
	} {
		_, _, err := runQuiet(t, args...)
		exitOf(t, err, exitNotFound)
		if err == nil || !strings.Contains(err.Error(), "`brig run --target "+args[2]) {
			t.Errorf("%v: %v", args, err)
		}
	}
	if len(rt.execs) != 0 {
		t.Errorf("a refused line exec'd %+v", rt.execs)
	}
	if rt.have[dev.Sandbox] != "stopped" || len(rt.have) != 1 {
		t.Errorf("the runtime now holds %v", rt.have)
	}
	for _, s := range []string{"gone", ""} {
		target := "dev"
		if s == "" {
			target = "ci"
		}
		id := wrap.ProjectIdentity(root, target, s, "")
		if there(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "persist", id.Sandbox)) {
			t.Errorf("a refused line made a home for %s", id.Sandbox)
		}
		if _, ok := wrap.LookupProject(id.Sandbox); ok {
			t.Errorf("a refused line recorded %s", id.Sandbox)
		}
	}
}

// The line of sh and exec with a target: the command goes after --, a flag
// that only shapes a boot is refused, and --session and -f need --target.
// After a ref, --target is the guest command's, as it always was.
func TestTheShellLineOfATarget(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	seedTargetSession(t, rt, root, "dev", "")

	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"sh", "--target", "dev", "claude"}, "goes after --"},
		{[]string{"sh", "--target", "dev", "make", "test"}, "goes after --"},
		{[]string{"sh", "--target", "dev", "--image", "x", "--", "true"}, "--image goes with `brig run --target"},
		{[]string{"sh", "--target", "dev", "--mem", "512", "--", "true"}, "--mem goes with"},
		{[]string{"exec", "--target", "dev", "-d", "--", "true"}, "-d goes with"},
		{[]string{"sh", "--target", "dev", "--approve", "abc", "--", "true"}, "--approve and --recreate"},
		{[]string{"sh", "--target", "dev", "--home", "/tmp/x", "--", "true"}, "`--home` was removed"},
		{[]string{"sh", "--target", "Dev", "--", "true"}, "is not a target name"},
		{[]string{"sh", "--target", "dev", "--session", "Fix", "--", "true"}, "is not usable"},
		{[]string{"sh", "--target", "dev", "--", "-c"}, "needs a script"},
		{[]string{"exec", "--target", "dev"}, "exec needs a command"},
		{[]string{"sh", "-f", "x", "claude"}, "needs --target"},
		{[]string{"info", "--target", "dev", "claude"}, "takes no profile"},
	} {
		_, _, err := runQuiet(t, c.args...)
		exitOf(t, err, exitUsage)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v, want %q", c.args, err, c.want)
		}
	}
	if len(rt.execs) != 0 {
		t.Errorf("a refused line exec'd %+v", rt.execs)
	}

	// exec is deprecated, and completion offers nothing on its line.
	for _, verb := range []string{"sh", "info"} {
		if _, got := complete([]string{verb, "--t"}); !contains(got, "--target") {
			t.Errorf("%s does not offer --target: %v", verb, got)
		}
		if _, got := complete([]string{verb, "--target", ""}); strings.Join(got, " ") != "ci dev" {
			t.Errorf("%s --target completes %v", verb, got)
		}
		if _, got := complete([]string{verb, "--target", "dev", "--"}); contains(got, "--approve") {
			t.Errorf("%s --target offers a flag of run: %v", verb, got)
		}
	}
	if _, got := complete([]string{"sh", "claude", "--t"}); contains(got, "--target") {
		t.Errorf("after the ref, sh offers --target: %v", got)
	}

	opts, name, tail, err := parse("sh", []string{"claude", "--target", "x", "-f", "y"})
	if err != nil {
		t.Fatal(err)
	}
	if name != "claude" || opts.targetGiven || opts.fileGiven || !slices.Equal(tail, []string{"--target", "x", "-f", "y"}) {
		t.Errorf("brig sh claude --target x -f y read %q, target %v, tail %q", name, opts.targetGiven, tail)
	}
}

// Under --json, sh --target runs the command as a child and its Run object
// carries the command's exit status, the session and its sandbox.
func TestShATargetReportsTheCommandsStatus(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}, attachCode: 7}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	defer func() { jsonRun = nil }()

	out, _, err := runQuiet(t, "--json", "sh", "--target", "dev", "--", "sh", "-c", "exit 7")
	if exitCode(err) != 7 {
		t.Fatalf("exit %d (%v), want 7", exitCode(err), err)
	}
	if !strings.Contains(out, `"sandbox":"`+dev.Sandbox+`"`) || !strings.Contains(out, `"ref":"target dev"`) {
		t.Errorf("the Run object is:\n%s", out)
	}
	if len(rt.execs) != 1 || len(envOf(rt.execs[0])) != 2 {
		t.Errorf("execs %+v", rt.execs)
	}
}

// An entry an older build wrote has no guest home. The command then gets no
// HOME from brig, and the runtime's own applies, rather than a guess.
func TestShATargetHasNoHomeFromAnOlderEntry(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	seedProject(t, rt, root, "dev", "")

	if _, _, err := runQuiet(t, "sh", "--target", "dev", "--", "true"); err != nil {
		t.Fatal(err)
	}
	if want := []string{"BRIG_PROJECT=/work/" + filepath.Base(root)}; len(rt.execs) != 1 ||
		!slices.Equal(envOf(rt.execs[0]), want) {
		t.Errorf("execs %+v, want env %q", rt.execs, want)
	}
}

// logs --target reads the log of a session of a target, running or stopped:
// reading a log boots nothing. One that is not there exits 3. --gateway and
// a ref do not go with --target.
func TestLogsOfATarget(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	fix := seedTargetSession(t, rt, root, "dev", "fix")
	rt.have[fix.Sandbox] = "stopped"

	if _, _, err := runQuiet(t, "logs", "--target", "dev", "--tail", "5"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := runQuiet(t, "logs", "--session=fix", "--target=dev"); err != nil {
		t.Fatal(err)
	}
	if len(rt.logs) != 2 || rt.logs[0].Name != dev.Sandbox || rt.logs[0].Tail != 5 || rt.logs[1].Name != fix.Sandbox {
		t.Errorf("logs %+v", rt.logs)
	}

	_, _, err := runQuiet(t, "logs", "--target", "ci")
	exitOf(t, err, exitNotFound)
	for _, args := range [][]string{
		{"logs", "--target", "dev", "--gateway"},
		{"logs", "claude", "--target", "dev"},
		{"logs", "-f", "x"},
		{"logs", "--target"},
	} {
		_, _, err := runQuiet(t, args...)
		exitOf(t, err, exitUsage)
	}
	if len(rt.logs) != 2 || len(rt.execs) != 0 {
		t.Errorf("a refused line read %+v, exec'd %+v", rt.logs, rt.execs)
	}
}

// info --target reports a session of a target from what brig recorded and
// what the runtime says, with its Brigfile gone. --json is the TargetSession
// kind, and it names no credential. A stopped session is reported, and one
// that is not there exits 3 and names the run that starts it.
func TestInfoOfATarget(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	if err := os.Remove(filepath.Join(root, brigfile.FileName)); err != nil {
		t.Fatal(err)
	}
	guest := "/work/" + filepath.Base(root)

	out, _, err := runQuiet(t, "info", "--target", "dev")
	if err != nil {
		t.Fatal(err)
	}
	// The columns are padded to the widest label, so the words are compared.
	flat := strings.Join(strings.Fields(out), " ")
	for _, want := range []string{"TARGET dev", "SANDBOX " + dev.Sandbox, "STATE running",
		root + " (mounted at " + guest + ")", "HOME /home/agent (in the sandbox)", "KEPT " + dev.Home, "PROFILE claude-code",
		"`brig plan --target dev`", "`brig sh --target dev` runs a command in it, and hands it no credential"} {
		if !strings.Contains(flat, want) {
			t.Errorf("info --target dev does not say %q:\n%s", want, out)
		}
	}

	rt.have[dev.Sandbox] = "stopped"
	out, _, err = runQuiet(t, "info", "--target", "dev", "--json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Kind string         `json:"kind"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("%v:\n%s", err, out)
	}
	if doc.Kind != "TargetSession" || doc.Data["state"] != "stopped" || doc.Data["sandbox"] != dev.Sandbox ||
		doc.Data["target"] != "dev" {
		t.Errorf("info --target --json is:\n%s", out)
	}
	if _, ok := doc.Data["credentials"]; ok {
		t.Errorf("the document has credentials:\n%s", out)
	}

	_, _, err = runQuiet(t, "info", "--target", "dev", "--session", "gone")
	exitOf(t, err, exitNotFound)
	if err == nil || !strings.Contains(err.Error(), "`brig run --target dev --session gone`") {
		t.Errorf("info of a missing session: %v", err)
	}
	if len(rt.execs) != 0 || rt.have[dev.Sandbox] != "stopped" {
		t.Errorf("info exec'd %+v or changed %v", rt.execs, rt.have)
	}
}

// A build's policy source is asked before the command runs, as `brig sh
// <ref>` asks it, with the target and its sandbox. A refusal there, such as an
// enterprise host whose lease is refused, stops the command before anything
// reaches the runtime.
func TestShATargetAsksThePolicySource(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	dev := seedTargetSession(t, rt, root, "dev", "")
	var asked []wrap.PolicyRun
	refuse := true
	swap(t, &policySourceHook, func(_ context.Context, run wrap.PolicyRun) (*wrap.PolicySet, error) {
		asked = append(asked, run)
		if refuse {
			return nil, &wrap.PolicyRefusal{Message: "this host's lease was refused"}
		}
		return &wrap.PolicySet{}, nil
	})

	_, _, err := runQuiet(t, "sh", "--target", "dev", "--", "true")
	if err == nil || !strings.Contains(err.Error(), "lease was refused") {
		t.Errorf("sh with a refused lease: %v", err)
	}
	if len(rt.execs) != 0 {
		t.Errorf("a refused line exec'd %+v", rt.execs)
	}
	refuse = false
	if _, _, err := runQuiet(t, "sh", "--target", "dev", "--", "true"); err != nil {
		t.Fatal(err)
	}
	if len(rt.execs) != 1 || len(envOf(rt.execs[0])) != 2 {
		t.Errorf("a supplied policy changed the exec: %+v", rt.execs)
	}
	if len(asked) != 2 || asked[0].Target != "dev" || asked[0].Sandbox != dev.Sandbox ||
		asked[0].Profile != "claude-code" || asked[0].Project != root {
		t.Errorf("the source was asked %+v", asked)
	}
}
