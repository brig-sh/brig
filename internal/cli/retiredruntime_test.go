package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// retiredRuntimeLines are the verbs that detect a runtime before they do
// anything, in text and in JSON.
var retiredRuntimeLines = [][]string{
	{"ls"}, {"--json", "ls"},
	{"info", "claude-code"}, {"--json", "info", "claude-code"},
	{"run", "claude-code"}, {"--json", "run", "claude-code"},
	{"plan", "claude-code"}, {"--json", "plan", "claude-code"},
}

// Negative: BRIG_RUNTIME=nerdctl is refused with exit 4 on every verb that
// detects a runtime, in text and in JSON, and says how to get past it. ls and
// info degrade over a runtime that is not installed, and must not over this:
// it is a setting to change, not a missing install.
func TestTheRemovedRuntimeExits4(t *testing.T) {
	for _, args := range retiredRuntimeLines {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			scratchHost(t)
			t.Setenv("BRIG_RUNTIME", "nerdctl")
			out, err := captureStdout(t, func() error { return run(args) })
			if got := exitCode(err); got != exitRuntime {
				t.Fatalf("exit %d, want %d: %v", got, exitRuntime, err)
			}
			for _, want := range []string{"BRIG_RUNTIME=nerdctl was removed", "Unset BRIG_RUNTIME", "runtime bundle"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%q does not say %q", err, want)
				}
			}
			// --json run reports every run as a Run object, a refused one too,
			// with the exit and the error in it. Nothing else prints a report.
			if args[0] == "--json" && args[1] == "run" {
				if !strings.Contains(out, `"exit":4`) || !strings.Contains(out, "BRIG_RUNTIME=nerdctl was removed") {
					t.Errorf("the Run object does not carry the refusal:\n%s", out)
				}
			} else if out != "" {
				t.Errorf("a refused line printed a report:\n%s", out)
			}
		})
	}
}

// docker was never a value of BRIG_RUNTIME, and stays an unknown one: exit 4,
// with the one value brig takes named.
func TestDockerIsAnUnknownRuntime(t *testing.T) {
	for _, args := range [][]string{{"ls"}, {"info", "claude-code"}} {
		scratchHost(t)
		t.Setenv("BRIG_RUNTIME", "docker")
		_, err := captureStdout(t, func() error { return run(args) })
		if got := exitCode(err); got != exitRuntime {
			t.Fatalf("brig %s: exit %d, want %d: %v", strings.Join(args, " "), got, exitRuntime, err)
		}
		if want := `unknown BRIG_RUNTIME "docker" (want hull)`; !strings.Contains(err.Error(), want) {
			t.Errorf("brig %s: %v, want it to say %q", strings.Join(args, " "), err, want)
		}
	}
}

// Negative: a BRIG_CONTAINERD_RUNTIME that names another shim than urunc's is
// refused before any verb that boots or lists, with exit 4 as BRIG_RUNTIME is:
// hull boots on urunc whatever it names. --json run still prints its Run
// object. Empty is unset, and it and urunc's shim are not refused.
func TestTheRemovedContainerdRuntimeIsRefused(t *testing.T) {
	for _, args := range retiredRuntimeLines {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			scratchHost(t)
			t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.kata.v2")
			out, err := captureStdout(t, func() error { return run(args) })
			if err == nil || !strings.Contains(err.Error(), "BRIG_CONTAINERD_RUNTIME was removed") {
				t.Fatalf("%v, want the removed setting refused", err)
			}
			if got := exitCode(err); got != exitRuntime {
				t.Errorf("exit %d, want %d", got, exitRuntime)
			}
			if args[0] == "--json" && args[1] == "run" {
				if !strings.Contains(out, `"exit":4`) || !strings.Contains(out, "BRIG_CONTAINERD_RUNTIME was removed") {
					t.Errorf("the Run object does not carry the refusal:\n%s", out)
				}
			} else if out != "" {
				t.Errorf("a refused line printed a report:\n%s", out)
			}
		})
	}
	for _, v := range []string{"", "io.containerd.urunc.v2"} {
		scratchHost(t)
		t.Setenv("BRIG_CONTAINERD_RUNTIME", v)
		if _, err := captureStdout(t, func() error { return run([]string{"ls"}) }); err != nil {
			t.Errorf("BRIG_CONTAINERD_RUNTIME=%q was refused: %v", v, err)
		}
	}
}

// Negative: BRIG_RUNTIME_BIN naming a nerdctl or a docker is refused with exit
// 4, and the binary is never started.
func TestARuntimeBinNamedForTheRemovedRuntimeExits4(t *testing.T) {
	for _, name := range []string{"nerdctl", "docker"} {
		t.Run(name, func(t *testing.T) {
			scratchHost(t)
			dir := t.TempDir()
			called := filepath.Join(dir, "called")
			bin := filepath.Join(dir, name)
			if err := os.WriteFile(bin, []byte("#!/bin/sh\necho started >> '"+called+"'\n"), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("BRIG_RUNTIME_BIN", bin)
			_, err := captureStdout(t, func() error { return run([]string{"info", "claude-code"}) })
			if got := exitCode(err); got != exitRuntime || !strings.Contains(err.Error(), "which is "+name) {
				t.Fatalf("exit %d: %v, want exit %d naming %s", got, err, exitRuntime, name)
			}
			if out, err := os.ReadFile(called); err == nil {
				t.Errorf("the binary named %s was started: %s", name, out)
			}
		})
	}
}
