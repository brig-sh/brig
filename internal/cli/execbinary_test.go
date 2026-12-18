package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/brig-sh/brig/internal/hullstub"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/wrap"
)

func TestTheExecArgvStartsWithExecHostOnAMacOSProcessRun(t *testing.T) {
	if runtime.GOOS == "linux" {
		t.Skip("a process run on Linux execs the profile's binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "hull")
	if err := os.WriteFile(bin, []byte(hullstub.MacOSProcess("#!/bin/sh\nexit 0\n")), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_PROFILE_DIR", t.TempDir())
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	t.Setenv("BRIG_WORKSPACE", filepath.Join(dir, "ws"))
	t.Setenv("BRIG_RUNTIME", "hull")
	t.Setenv("BRIG_RUNTIME_BIN", bin)
	t.Setenv("BRIG_ISOLATION", "")
	rt, err := detectRuntime()
	if err != nil {
		t.Fatal(err)
	}

	withHost, err := profile.Parse([]byte("name: x\nimage: example.test/x:latest\nguestHome: /home/x\nbinary: x\nmem: 1\ncpus: 1\n" +
		"isolation: process\nprocess:\n  execHost: /usr/local/bin/x-host\n"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := wrap.Load(withHost, wrap.Options{Isolation: wrap.IsolationProcess}, rt)
	if err != nil {
		t.Fatal(err)
	}
	if argv := agentArgv(cfg, withHost, nil); argv[0] != "/usr/local/bin/x-host" {
		t.Errorf("argv = %v, want it to start with the profile's process.execHost", argv)
	}

	plain := fakeProfile
	cfg, err = wrap.Load(plain, wrap.Options{}, rt)
	if err != nil {
		t.Fatal(err)
	}
	if argv := agentArgv(cfg, plain, nil); argv[0] != "x" {
		t.Errorf("argv = %v, want it to start with the profile's binary", argv)
	}
}
