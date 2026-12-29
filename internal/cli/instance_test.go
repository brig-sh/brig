package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

const (
	thisBoot  = "00000000000000aa"
	otherBoot = "00000000000000bb"
)

// mountedRuntime is targetRuntime whose guest answers that it mounts the guest
// home, so a second command uses the sandbox and does not restart it.
type mountedRuntime struct{ targetRuntime }

func (r *mountedRuntime) Output(spec runtime.ExecSpec) (string, error) {
	const marker = ".brig-workspace"
	if !strings.HasSuffix(spec.Cmd[len(spec.Cmd)-1], "/"+marker) {
		return "", nil
	}
	blob, err := os.ReadFile(filepath.Join(os.Getenv("BRIG_WORKSPACE"), marker))
	return string(blob), err
}

// recordInstance records thisBoot as the boot of each sandbox.
func recordInstance(t *testing.T, sandboxes ...string) {
	t.Helper()
	all := map[string]wrap.BootRecord{}
	for _, name := range sandboxes {
		all[name] = wrap.BootRecord{Instance: thisBoot, Policies: []wrap.BootPolicy{}}
	}
	blob, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "boots.json"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
}

// An unset variable in a script gives an empty ID. It must not read as a line
// with no condition, which removes whatever is there.
func TestAnEmptyOrMalformedInstanceIsAUsageError(t *testing.T) {
	for _, verb := range []string{"sh", "exec", "stop", "rm"} {
		for _, flag := range [][]string{{"--instance", ""}, {"--instance="}, {"--instance", "latest"}, {"--instance"}} {
			rt := twoSandboxes()
			removeHost(t, rt)
			args := append(append([]string{verb}, "faker"), flag...)
			_, _, err := runQuiet(t, args...)
			if err == nil || !strings.Contains(err.Error(), "--instance") {
				t.Errorf("brig %q: %v, want a refusal that names --instance", args, err)
			}
			var usage *usageError
			if len(flag) == 2 && !errors.As(err, &usage) {
				t.Errorf("brig %q: %v, want a usage error", args, err)
			}
			if len(rt.removed) != 0 {
				t.Errorf("brig %q removed %v", args, rt.removed)
			}
		}
	}
}

// A verb that ignored --instance would act on any boot.
func TestInstanceBelongsToTheVerbsThatActOnASandbox(t *testing.T) {
	for _, args := range [][]string{
		{"run", "--instance", thisBoot, "faker"},
		{"info", "--instance", thisBoot, "faker"},
		{"plan", "--instance", thisBoot, "faker"},
		{"run", "--instance", thisBoot, "--target", "dev"},
		{"info", "--instance", thisBoot, "--target", "dev"},
		{"rm", "--all", "-y", "--instance", thisBoot},
		{"rm", "--forget", "--instance", thisBoot, "faker"},
		{"rm", "--forget", "--instance", thisBoot, "--target", "dev"},
	} {
		rt := twoSandboxes()
		removeHost(t, rt)
		_, _, err := runQuiet(t, args...)
		var usage *usageError
		if !errors.As(err, &usage) || !strings.Contains(err.Error(), "--instance") {
			t.Errorf("brig %s: %v, want a usage error that names --instance", strings.Join(args, " "), err)
		}
		if len(rt.removed) != 0 {
			t.Errorf("brig %s removed %v", strings.Join(args, " "), rt.removed)
		}
	}
	for verb, want := range map[string]bool{"sh": true, "exec": true, "stop": true, "rm": true,
		"run": false, "info": false, "plan": false} {
		if got := slices.Contains(flagSpellings(posRun, verb), "--instance"); got != want {
			t.Errorf("completion offers --instance on %s = %v, want %v", verb, got, want)
		}
	}
}

// rm of another boot removes nothing, says so with 9 on --dry-run too, and
// rm of this one removes it. The same for a session whose profile is gone.
func TestRemoveOneInstance(t *testing.T) {
	for ref, sandbox := range map[string]string{"faker": "brig-faker", "mytool@a": "brig-mytool-a"} {
		rt := unloadedHost(t, "hull")
		revoked := 0
		swap(t, &revokeRoutes, func(string) error { revoked++; return nil })
		recordInstance(t, sandbox)
		for _, line := range [][]string{{"rm", "--instance", otherBoot, ref},
			{"rm", "--dry-run", "--instance", otherBoot, ref}} {
			_, _, err := runQuiet(t, line...)
			exitOf(t, err, 9)
		}
		if len(rt.removed) != 0 || revoked != 0 {
			t.Errorf("%s: removed %v, revoked %d times for another boot", ref, rt.removed, revoked)
		}
		if _, ok := wrap.BootRecords()[sandbox]; !ok {
			t.Errorf("%s: the refused rm dropped the boot record", ref)
		}
		if _, stderr, err := runQuiet(t, "rm", "--instance", thisBoot, ref); err != nil {
			t.Errorf("rm of this boot: %v\n%s", err, stderr)
		}
		if !slices.Equal(rt.removed, []string{sandbox}) {
			t.Errorf("%s: removed %v, want %s", ref, rt.removed, sandbox)
		}
	}
}

// A sandbox that is gone is 3, as it is without the flag.
func TestAnInstanceOfASandboxThatIsGone(t *testing.T) {
	rt := &targetRuntime{have: map[string]bool{}}
	jsonRunHost(t, rt)
	for _, verb := range []string{"sh", "stop", "rm"} {
		_, _, err := runQuiet(t, verb, "--instance", thisBoot, "faker")
		exitOf(t, err, 3)
	}
	if len(rt.runs) != 0 {
		t.Errorf("booted %d times", len(rt.runs))
	}
}

// The ID that run --json prints is the one ls --json prints and sh takes. A
// refused sh hands over nothing, and its Run object carries the 9.
func TestTheInstanceOfARunReachesTheOtherVerbs(t *testing.T) {
	rt := &mountedRuntime{targetRuntime{have: map[string]bool{}}}
	jsonRunHost(t, rt)
	withRuntime(t, rt)
	out, stderr, err := runQuiet(t, "--json", "run", "-d", "faker")
	if err != nil {
		t.Fatalf("run: %v\n%s", err, stderr)
	}
	id, _ := lastJSONLine(t, out)["data"].(map[string]any)["instance"].(string)
	if !wrap.ValidInstance(id) {
		t.Fatalf("the Run object has instance %q:\n%s", id, out)
	}
	if out, _, err := runQuiet(t, "--json", "ls"); err != nil || !strings.Contains(out, `"instance": "`+id+`"`) {
		t.Errorf("ls --json does not print instance %s (%v):\n%s", id, err, out)
	}
	if _, stderr, err := runQuiet(t, "sh", "--instance", id, "faker", "true"); err != nil || rt.replaced != 1 {
		t.Errorf("sh: %v, handed over %d\n%s", err, rt.replaced, stderr)
	}
	_, _, err = runQuiet(t, "sh", "--instance", otherBoot, "faker", "true")
	exitOf(t, err, 9)
	_, _, err = runQuiet(t, "--json", "sh", "--instance", otherBoot, "faker", "true")
	exitOf(t, err, 9)
	if rt.replaced != 1 || rt.attached != 0 || len(rt.runs) != 1 {
		t.Errorf("handed over %d and %d, booted %d", rt.replaced, rt.attached, len(rt.runs))
	}
	// The plain output of a detached run is the sandbox name and no more.
	if out, _, err := runQuiet(t, "run", "-d", "faker"); err != nil || out != "brig-faker\n" {
		t.Errorf("run -d printed %q (%v)", out, err)
	}
}

// A line that names another boot writes nothing: BuildEnv would write git
// settings to the guest home before the sandbox lock.
func TestAShForAnotherInstanceWritesNothing(t *testing.T) {
	rt := &targetRuntime{have: map[string]bool{"brig-faker": true}}
	jsonRunHost(t, rt)
	home := t.TempDir()
	t.Setenv("BRIG_WORKSPACE", home)
	t.Setenv("BRIG_GIT_CONFIG", "1")
	recordInstance(t, "brig-faker")
	_, _, err := runQuiet(t, "sh", "--instance", otherBoot, "faker", "true")
	exitOf(t, err, 9)
	left, err := os.ReadDir(home)
	if err != nil || len(left) != 0 {
		t.Errorf("the guest home holds %v (%v)", left, err)
	}
}

// The same flag on a session of a Brigfile target.
func TestAnInstanceOfATarget(t *testing.T) {
	rt := &projectRuntime{have: map[string]string{}}
	root := projectsHost(t, rt)
	ps := seedTargetSession(t, rt, root, "dev", "")
	recordInstance(t, ps.Sandbox)
	t.Chdir(root)
	for _, line := range [][]string{
		{"sh", "--instance", otherBoot, "--target", "dev", "--", "id"},
		{"stop", "--instance", otherBoot, "--target", "dev"},
		{"rm", "--instance", otherBoot, "--target", "dev"},
		{"rm", "--dry-run", "--instance", otherBoot, "--target", "dev"},
	} {
		_, _, err := runQuiet(t, line...)
		exitOf(t, err, 9)
	}
	if len(rt.execs) != 0 || len(rt.stopped) != 0 || len(rt.removed) != 0 || !there(ps.Home) {
		t.Fatalf("another boot was touched: %d commands, stopped %v, removed %v", len(rt.execs), rt.stopped, rt.removed)
	}
	out, _, err := runQuiet(t, "--json", "sh", "--instance", thisBoot, "--target", "dev", "--", "id")
	if exitCode(err) != 0 || !strings.Contains(out, `"instance":"`+thisBoot+`"`) {
		t.Errorf("sh --json: %v\n%s", err, out)
	}
	for _, line := range [][]string{
		{"stop", "--instance", thisBoot, "--target", "dev"}, {"rm", "--instance", thisBoot, "--target", "dev"},
	} {
		if _, stderr, err := runQuiet(t, line...); err != nil {
			t.Errorf("brig %v: %v\n%s", line, err, stderr)
		}
	}
	if len(rt.removed) == 0 || there(ps.Home) {
		t.Errorf("rm of this boot removed %v and left the home %v", rt.removed, there(ps.Home))
	}
}

func TestExitCodeOfASandboxThatIsGone(t *testing.T) {
	if got := exitCode(&wrap.NoSandboxError{Err: errors.New("gone")}); got != 3 {
		t.Errorf("exitCode = %d, want 3", got)
	}
}
