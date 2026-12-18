package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/runtime"
)

// tmpdirHull is the macOS hull stub, whose inspect record puts the instance
// in a directory with a home and a tmp, and whose exec logs its arguments
// and the CLAUDE_CODE_TMPDIR it was handed. It returns the runtime, the log
// and the instance's tmp.
func tmpdirHull(t *testing.T) (runtime.Runtime, string, string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	inst := filepath.Join(dir, "inst")
	for _, d := range []string{"home", "tmp"} {
		if err := os.MkdirAll(filepath.Join(inst, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" \"" + claudeTmpdirVar + "=${" + claudeTmpdirVar +
		"-<unset>}\" >> '" + log + "'\n"
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte(hullstub.MacOSProcess(script)), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	t.Setenv("STUB_INSTANCE_DIR", inst)
	rt, err := runtime.Detect()
	if err != nil {
		t.Fatal(err)
	}
	return rt, log, filepath.Join(inst, "tmp")
}

// An exec into a process sandbox on macOS hands hull CLAUDE_CODE_TMPDIR as a
// bare --env, with the instance's tmp as its value in hull's environment. A
// value the run's environment already carries is kept.
func TestAMacOSProcessExecGetsTheInstanceTmpAsClaudeCodeTmpdir(t *testing.T) {
	rt, log, tmp := tmpdirHull(t)
	c := processRoutedConfig(t, claudeAndGitHub, rt)
	if err := c.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	mine := filepath.Join(c.Workspace, "mine")
	for _, s := range []struct {
		name string
		set  creds.Set
		want string
	}{
		{"brig's", creds.Set{}, tmp},
		{"the user's", creds.Set{Vars: []runtime.Var{{Name: claudeTmpdirVar, Value: mine}}}, mine},
	} {
		if err := os.Truncate(log, 0); err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		if _, err := c.Runtime.Output(c.execSpec(s.set, []string{"true"}, false)); err != nil {
			t.Fatalf("%s: %v", s.name, err)
		}
		calls, err := os.ReadFile(log)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.TrimSpace(string(calls)), "\n")
		if len(lines) != 2 || !strings.HasPrefix(lines[0], "exec ") {
			t.Fatalf("%s: hull was called with %q", s.name, lines)
		}
		args := strings.Fields(lines[0])
		bare := 0
		for i, a := range args {
			if a == "--env" && i+1 < len(args) && strings.HasPrefix(args[i+1], claudeTmpdirVar) {
				if args[i+1] != claudeTmpdirVar {
					t.Errorf("%s: the value is on hull's command line: %s", s.name, args[i+1])
				}
				bare++
			}
		}
		if bare != 1 {
			t.Errorf("%s: hull exec names %s %d times: %s", s.name, claudeTmpdirVar, bare, lines[0])
		}
		if got := strings.TrimPrefix(lines[1], claudeTmpdirVar+"="); got != s.want {
			t.Errorf("%s: hull was handed %s=%s, want %s", s.name, claudeTmpdirVar, got, s.want)
		}
	}
}

// Before brig has read the instance's tmp there is nothing to name. A process
// sandbox on Linux and a microVM are handed no CLAUDE_CODE_TMPDIR.
func TestClaudeCodeTmpdirIsOnlyForAMacOSProcessExec(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	c := mustLoadProcess(t, claudeShaped(t), Options{Isolation: IsolationProcess}, rt)
	if _, ok := valuesOf(c.execSpec(creds.Set{}, []string{"claude"}, false).Env)[claudeTmpdirVar]; ok {
		t.Errorf("an exec before the instance tmp was read was handed %s", claudeTmpdirVar)
	}
	if err := c.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	if got := valuesOf(c.execSpec(creds.Set{}, []string{"claude"}, false).Env)[claudeTmpdirVar]; got != rt.tmp {
		t.Errorf("macOS: %s=%q, want the instance tmp %s", claudeTmpdirVar, got, rt.tmp)
	}

	lrt := newProcessRuntime(t)
	onLinux(t, lrt)
	l := mustLoadProcess(t, claudeShaped(t), Options{Isolation: IsolationProcess}, lrt)
	l.instanceTmp = lrt.tmp
	if v, ok := valuesOf(l.execSpec(creds.Set{}, []string{"claude"}, false).Env)[claudeTmpdirVar]; ok {
		t.Errorf("Linux: an exec was handed %s=%s", claudeTmpdirVar, v)
	}

	vm := mustLoadProcess(t, claudeShaped(t), Options{}, newProcessRuntime(t))
	if vm.processIsolation() {
		t.Fatal("claude-code with no isolation asked for loaded as a process sandbox")
	}
	vm.instanceTmp = rt.tmp
	if v, ok := valuesOf(vm.execSpec(creds.Set{}, []string{"claude"}, false).Env)[claudeTmpdirVar]; ok {
		t.Errorf("a microVM: an exec was handed %s=%s", claudeTmpdirVar, v)
	}
}
