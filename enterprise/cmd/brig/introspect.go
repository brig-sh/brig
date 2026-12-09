// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"

	"github.com/brig-sh/brig/enterprise/internal/introspection"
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
	act := introspection.Activate(stateDir, deployment, platform, getenv, operands(args)...)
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

// verb is the first word of args that is not one of brig's global flags,
// which take no value.
func verb(args []string) string {
	for _, a := range args {
		if !strings.HasPrefix(a, "-") {
			return a
		}
	}
	return ""
}
