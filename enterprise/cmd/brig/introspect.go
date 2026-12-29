// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/introspection"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/session"
	"github.com/brig-sh/brig/internal/wrap"
)

// On a Mac where brig host introspection enable installed the package for the
// deployment a run reports to, the run boots on the package's hull with
// introspection on. The core picks its runtime, hypervisor and boot assets
// from BRIG_RUNTIME, BRIG_RUNTIME_BIN and BRIG_BOOT_ASSETS, and hands hull its
// own environment, so the settings go into this process's environment before
// the core reads any of it: the core is not changed, and every verb, brig ls
// and brig doctor among them, sees the runtime the runs use and hull's one
// store.

// bootVerbs are the verbs that boot or join a sandbox, the ones whose person
// is told when a run that would be introspected is not.
var bootVerbs = map[string]bool{"run": true, "sh": true, "exec": true}

// introspect applies introspection.Activate for this invocation.
func introspect() {
	stateDir, err := wrap.StateDir()
	if err != nil {
		return
	}
	// The agent's settings are named after its resolved profile, so the
	// registry is loaded before the core loads it again, as doctor and report
	// do. A profile that does not load is the core's to report.
	_ = profile.Load(profile.Dir())
	applyIntrospection(stateDir, resolveDeployment(), runtime.GOOS+"/"+runtime.GOARCH, os.Args[1:], os.Getenv, os.Setenv, os.Stderr)
}

// applyIntrospection sets the environment that makes the runs of deployment
// introspected, or, on a verb that boots, prints the one line that says why
// this run is not.
func applyIntrospection(stateDir, deployment, platform string, args []string,
	getenv func(string) string, setenv func(string, string) error, stderr io.Writer,
) {
	if deployment == "" {
		return
	}
	act := introspection.Activate(stateDir, deployment, platform, getenv, agentNames(args)...)
	for _, kv := range act.Env {
		k, v, _ := strings.Cut(kv, "=")
		if err := setenv(k, v); err != nil {
			fmt.Fprintf(stderr, "brig: this run is not introspected: cannot set %s: %v\n", k, err)
			return
		}
	}
	if act.Notice != "" && bootVerbs[verb(args)] {
		fmt.Fprintln(stderr, act.Notice)
	}
}

// notEnabledNotice is the line for a run whose lease grants introspection
// and whose person accepted it, on a Mac with no runtime record for the
// deployment, or "" for any other run. Such a run boots on the stock runtime,
// and Activate cannot say so: it decides before the host record and the lease
// are read, and with no runtime record it knows of nothing to miss. contain is
// the decision's consent, dec.Contain().
//
// The record is missing when enable was never run, after a disable, which
// leaves the package installed, and when the last enable was for another
// deployment, since there is one record. The line is true of all three: it
// says introspection is not enabled, never that the package is not installed.
//
// With a runtime record for the deployment it says nothing, whatever state the
// package is in, because Activate has already spoken for an override and a
// broken package, and a run gets one such line at most.
func notEnabledNotice(stateDir, platform string, args []string, dec hostlease.Decision, contain string) string {
	if platform != introspection.PlatformDarwinARM64 {
		return ""
	}
	// The core asks the policy source for exec too, and a PolicyRun does not
	// name its verb.
	v := verb(args)
	if v != "run" && v != "sh" {
		return ""
	}
	// sh --target never boots: it enters a session of a target that is
	// already there, or refuses one that is not running, and asks the policy
	// source before it knows which. The line would describe a boot that does
	// not happen. run --target boots, so it is told.
	if v == "sh" && shReachesTarget(args) {
		return ""
	}
	if dec.Outcome != hostlease.Current && dec.Outcome != hostlease.Cached {
		return ""
	}
	if dec.Lease == nil || !dec.Lease.Grants(hostlease.CapabilityIntrospect) || contain != hostlease.ContainAccepted {
		return ""
	}
	if r, ok := introspection.ReadRuntimeRecord(stateDir); ok && r.Deployment == dec.Deployment {
		return ""
	}
	return "brig: this run is not introspected: " + dec.Deployment +
		" grants introspection and you accepted it, and it is not enabled on this host." +
		" brig host introspection enable turns it on"
}

// shReachesTarget reports whether args are a sh that reaches a session of a
// target. The core reads the words after the verb with its own flag table, so
// a --target after the ref stays the guest command's: `brig sh claude cargo
// build --target x` boots, and is told.
func shReachesTarget(args []string) bool {
	for i, a := range args {
		if !strings.HasPrefix(a, "-") {
			return cli.ShReachesTarget(args[i+1:])
		}
	}
	return false
}

// sayNotEnabled prints notEnabledNotice for this invocation.
func sayNotEnabled(dec hostlease.Decision) {
	stateDir, err := wrap.StateDir()
	if err != nil {
		return
	}
	if line := notEnabledNotice(stateDir, runtime.GOOS+"/"+runtime.GOARCH, os.Args[1:], dec, dec.Contain()); line != "" {
		fmt.Fprintln(os.Stderr, line)
	}
}

// operands are the words after the verb that are not flags. One of them names
// the agent a run boots; the others are flag values or the agent's own
// arguments. The agent's settings are looked up under each of them, so a flag
// value is only a name no setting uses.
func operands(args []string) []string {
	var out []string
	seen := false
	for _, a := range args {
		switch {
		case a == "--":
			return out
		case strings.HasPrefix(a, "-"):
		case !seen:
			seen = true
		default:
			out = append(out, a)
		}
	}
	return out
}

// verb is the verb of args: the first word that is not one of brig's global
// flags, which take no value, or run when that word is a run with no verb,
// as `brig claude` and `brig claude@refactor` are.
func verb(args []string) string {
	w := firstWord(args)
	if !bootVerbs[w] && isRunRef(w) {
		return "run"
	}
	return w
}

// firstWord is the first word of args that is not a flag.
func firstWord(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}

// isRunRef reports whether w is a ref to an agent brig has, the word the core
// turns into a run when it matches no verb. The core tries the verbs first; a
// profile named like a verb is not one this check can tell apart, and the cost
// is only a notice on that verb.
func isRunRef(w string) bool {
	ref, err := session.ParseRef(w)
	if err != nil {
		return false
	}
	_, ok := profile.Lookup(ref.Agent)
	return ok
}

// agentNames are the names a run's agent settings are looked up under: each
// operand, and the verbless run's ref, resolved as the core resolves them.
// An alias becomes its profile's name and a ref its agent, so
// BRIG_CLAUDE_CODE_HYPERVISOR counts for `brig run claude` and for
// `brig claude@refactor`.
func agentNames(args []string) []string {
	words := operands(args)
	if w := firstWord(args); !bootVerbs[w] && isRunRef(w) {
		words = append([]string{w}, words...)
	}
	names := make([]string, 0, len(words))
	for _, w := range words {
		name := w
		if ref, err := session.ParseRef(w); err == nil {
			name = ref.Agent
		}
		if p, ok := profile.Lookup(name); ok {
			name = p.Name
		}
		names = append(names, name)
	}
	return names
}
