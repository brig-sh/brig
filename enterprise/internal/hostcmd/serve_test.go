// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/internal/cli"
)

// stubServe replaces the agent with one that returns err, and records the
// deployment it was given.
func stubServe(t *testing.T, err error) *string {
	t.Helper()
	got := new(string)
	old := serve
	serve = func(_ io.Writer, deployment string) error {
		*got = deployment
		return err
	}
	t.Cleanup(func() { serve = old })
	return got
}

// brig host serve exits 78 for an end the agent says no restart can fix, so
// systemd stops restarting it, 1 for any other failure, so systemd restarts
// it, and 0 when a signal stopped it.
func TestServeExitStatus(t *testing.T) {
	for _, c := range []struct {
		name string
		err  error
		want int
	}{
		{"signal", nil, 0},
		{"no restart", fmt.Errorf("revoked: %w", hostagent.ErrNoRestart), 78},
		{"transient", errors.New("the store did not answer"), 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := stubServe(t, c.err)
			err := hostCmd(io.Discard, []string{"serve", "https://Example.NOFire.ai/"})
			if code := cli.ExitCode(err); code != c.want {
				t.Fatalf("exit %d (%v), want %d", code, err, c.want)
			}
			if *got != "https://example.nofire.ai" {
				t.Errorf("the agent was given %q", *got)
			}
			if err != nil && !strings.HasPrefix(err.Error(), "brig host serve stopped: ") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// serve takes exactly one deployment URL; without one nothing starts. The unit
// holds the command line, so a mistake in it exits 78, which systemd does not
// restart, and not the 2 or 1 of the other verbs.
func TestServeNeedsAURL(t *testing.T) {
	got := stubServe(t, nil)
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no URL", []string{"serve"}, "usage: brig host serve URL"},
		{"an extra argument", []string{"serve", "https://a.example", "https://b.example"}, "brig host serve takes at most one deployment URL"},
		{"a URL that does not parse", []string{"serve", "https://user@a.example"}, "has a user name or password"},
		{"an unknown flag", []string{"serve", "--bogus", "https://a.example"}, "brig host serve: flag provided but not defined"},
		{"a flag that holds the token prefix", []string{"serve", "--token-file=/etc/brig/crenr_x", "https://a.example"}, "Brig did not print it"},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := hostCmd(io.Discard, c.args)
			if code := cli.ExitCode(err); code != 78 {
				t.Errorf("exit %d (%v), want 78", code, err)
			}
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want one with %q", err, c.want)
			}
		})
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"serve", "--help"}); err != nil || !strings.Contains(out.String(), "brig host serve URL") {
		t.Errorf("serve --help: %v", err)
	}
	if *got != "" {
		t.Errorf("the agent started for %q", *got)
	}
}

// The exec supervisor is reachable as a subcommand and shown nowhere: not in
// the usage, the synopsis, the completion or the unknown-command error.
func TestExecSupervisorIsHidden(t *testing.T) {
	checkHidden(t, hostagent.ExecSupervisorCommand, "exec supervisor takes")
}

// brig host terminal-supervisor is dispatched and hidden the same way.
func TestTerminalSupervisorIsHidden(t *testing.T) {
	checkHidden(t, hostagent.TerminalSupervisorCommand, "terminal supervisor takes")
}

func checkHidden(t *testing.T, name, takes string) {
	t.Helper()
	if err := hostCmd(io.Discard, []string{name}); err == nil || !strings.Contains(err.Error(), takes) {
		t.Errorf("brig host %s was not dispatched: %v", name, err)
	}
	shown := hostUsage + Commands()[0].Synopsis + strings.Join(completeHost(nil, ""), " ") +
		hostCmd(io.Discard, []string{"nothing"}).Error()
	if strings.Contains(shown, name) {
		t.Errorf("brig host %s is shown", name)
	}
}
