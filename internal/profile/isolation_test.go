package profile

import (
	"strings"
	"testing"
)

// A profile may choose process isolation by name, from a file as well as in
// Go, and a clone does not share its process block.
func TestValidateAcceptsProcessIsolation(t *testing.T) {
	p := backendBase()
	p.Isolation = IsolationProcess
	if err := p.Validate(); err != nil {
		t.Fatalf("isolation: process was refused: %v", err)
	}
	p.Process = &ProcessSpec{ExecHost: "/usr/local/bin/codex"}
	if err := p.Validate(); err != nil {
		t.Fatalf("isolation: process with an absolute execHost was refused: %v", err)
	}
	c := p.clone()
	c.Process.ExecHost = "/elsewhere"
	if p.Process.ExecHost != "/usr/local/bin/codex" {
		t.Error("a clone shares the process block of the profile it was cloned from")
	}

	got, err := Parse([]byte("name: p\nimage: img\nguestHome: /root\nbinary: sh\nmem: 1\ncpus: 1\n" +
		"isolation: process\nprocess:\n  execHost: /usr/local/bin/codex\n"))
	if err != nil {
		t.Fatalf("a file with isolation: process did not parse: %v", err)
	}
	if got.Isolation != IsolationProcess || got.Process == nil || got.Process.ExecHost != "/usr/local/bin/codex" {
		t.Errorf("parsed isolation %q, process %+v", got.Isolation, got.Process)
	}
}

// The microvm requirement is the command line's alone: a profile that names
// it, or any other value, is refused with the reason.
func TestValidateRefusesMicroVMInAProfile(t *testing.T) {
	for _, v := range []string{"microvm", "container", "Process"} {
		p := backendBase()
		p.Isolation = v
		err := p.Validate()
		if err == nil {
			t.Errorf("isolation: %s was accepted", v)
			continue
		}
		if !strings.Contains(err.Error(), "--isolation microvm") || !strings.Contains(err.Error(), v) {
			t.Errorf("isolation: %s refused without naming the value and the flag: %v", v, err)
		}
	}
}

// execHost is a host path brig execs and pins, so a relative or empty one is
// refused rather than looked up somewhere.
func TestValidateRequiresAnAbsoluteExecHost(t *testing.T) {
	for _, host := range []string{"", "codex", "bin/codex", "./codex"} {
		p := backendBase()
		p.Isolation = IsolationProcess
		p.Process = &ProcessSpec{ExecHost: host}
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), "process.execHost must be an absolute host path") {
			t.Errorf("execHost %q: %v", host, err)
		}
	}
}

// A process: block applies to a process sandbox alone, so one on a profile
// that asks for a microVM is refused rather than ignored.
func TestProcessBlockNeedsProcessIsolation(t *testing.T) {
	p := backendBase()
	p.Process = &ProcessSpec{ExecHost: "/usr/local/bin/codex"}
	err := p.Validate()
	if err == nil || !strings.Contains(err.Error(), "process.execHost needs isolation: process") {
		t.Errorf("a process: block without isolation: process: %v", err)
	}
}

// execHostDir is the directory a process sandbox on Linux shares in place of
// the binary's own, so it names nothing without execHost. Whether it holds
// execHost is the run's to check, resolved as hull resolves it
// (runtime.CheckLinuxExecHost): execHost may be a link from outside the
// directory, so a directory that does not hold it as written still loads.
func TestExecHostDirNeedsExecHost(t *testing.T) {
	p := backendBase()
	p.Isolation = IsolationProcess
	p.Process = &ProcessSpec{ExecHostDir: "/opt/tools"}
	if err := p.Validate(); err == nil ||
		!strings.Contains(err.Error(), "process.execHostDir /opt/tools needs process.execHost") {
		t.Errorf("execHostDir without execHost: %v", err)
	}
	for _, dir := range []string{"/opt/tools", "/opt/tools/", "/opt", "/", "/opt/agent-1.2"} {
		p := backendBase()
		p.Isolation = IsolationProcess
		p.Process = &ProcessSpec{ExecHost: "/opt/tools/codex", ExecHostDir: dir}
		if err := p.Validate(); err != nil {
			t.Errorf("execHostDir %q with execHost /opt/tools/codex: %v", dir, err)
		}
	}
	got, err := Parse([]byte("name: p\nimage: img\nguestHome: /root\nbinary: sh\nmem: 1\ncpus: 1\n" +
		"isolation: process\nprocess:\n  execHost: /opt/tools/codex\n  execHostDir: /opt/tools\n"))
	if err != nil || got.Process == nil || got.Process.ExecHostDir != "/opt/tools" {
		t.Fatalf("a file with execHostDir: %+v, %v", got.Process, err)
	}
	if c := got.clone(); c.Process.ExecHostDir != "/opt/tools" {
		t.Errorf("a clone lost execHostDir: %+v", c.Process)
	}
	p = backendBase()
	p.Process = &ProcessSpec{ExecHost: "/opt/tools/codex", ExecHostDir: "/opt/tools"}
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "process.execHostDir") {
		t.Errorf("execHostDir without isolation: process: %v", err)
	}
}

// execHostDir is a host directory, so a relative one is refused rather than
// looked up somewhere.
func TestExecHostDirMustBeAbsolute(t *testing.T) {
	for _, dir := range []string{"tools", "./tools", "opt/tools"} {
		p := backendBase()
		p.Isolation = IsolationProcess
		p.Process = &ProcessSpec{ExecHost: "/opt/tools/codex", ExecHostDir: dir}
		err := p.Validate()
		if err == nil || !strings.Contains(err.Error(), "process.execHostDir must be an absolute host path") {
			t.Errorf("execHostDir %q: %v", dir, err)
		}
	}
}
