// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"encoding/json"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// Status shows the answer at login and that nothing is installed or granted,
// asks no server and prints no key.
func TestIntrospectionStatus(t *testing.T) {
	r := rec(canon(t, signedIn), true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"introspection", "status"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{"consent:    accepted", "granted:    false", "installed:  none", "reports:    none"} {
		if !strings.Contains(got, want) {
			t.Fatalf("status lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, secretKey) || strings.Contains(got, secretReportKey) {
		t.Fatalf("status printed a key:\n%s", got)
	}

	out.Reset()
	if err := hostCmd(&out, []string{"introspection", "status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var env struct {
		Kind string              `json:"kind"`
		Data IntrospectionFields `json:"data"`
	}
	if err := json.Unmarshal(out.Bytes(), &env); err != nil || env.Kind != "HostIntrospection" || env.Data.Consent != "accepted" {
		t.Fatalf("json %q: %v", out.String(), err)
	}
}

func TestIntrospectionUsage(t *testing.T) {
	setup(t, true)
	if err := hostCmd(&bytes.Buffer{}, []string{"introspection"}); err == nil {
		t.Fatal("no subcommand was accepted")
	}
	if got := strings.Join(completeHost([]string{"introspection"}, ""), " "); got != "status enable disable" {
		t.Fatalf("completion %q", got)
	}
}

// A running agent read the host record before enable or disable changed it,
// so it is stopped and started again, and the stop marker does not stay to
// refuse the next run.
func TestRestartAgentStopsTheRunningAgentAndStartsAnother(t *testing.T) {
	stateDir, d := t.TempDir(), "https://nofire.example"
	unlock, ok, err := hostlease.TryLock(stateDir, d)
	if err != nil || !ok {
		t.Fatalf("lock: %v %v", ok, err)
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
				unlock()
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	var started []string
	StartAgent = func(dep string) { started = append(started, dep) }
	t.Cleanup(func() { StartAgent = nil })
	var out bytes.Buffer
	restartAgent(&out, stateDir, d)
	<-stopped
	if len(started) != 1 || started[0] != d {
		t.Fatalf("started %v", started)
	}
	if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
		t.Fatal("the stop marker stayed")
	}
	if out.Len() != 0 {
		t.Fatalf("output: %s", out.String())
	}
}

// With no agent running, nothing is stopped or started: the next run starts
// one, and no marker is written that could refuse it.
func TestRestartAgentWithNoAgentDoesNothing(t *testing.T) {
	stateDir, d := t.TempDir(), "https://nofire.example"
	var started []string
	StartAgent = func(dep string) { started = append(started, dep) }
	t.Cleanup(func() { StartAgent = nil })
	restartAgent(io.Discard, stateDir, d)
	if len(started) != 0 {
		t.Fatalf("started %v", started)
	}
	if _, ok := hostlease.ReadStopMarker(stateDir, d); ok {
		t.Fatal("a stop marker was written")
	}
}
