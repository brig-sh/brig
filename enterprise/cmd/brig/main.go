// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Command brig is Brig Enterprise: the brig command line of internal/cli,
// with the commands only this edition has.
package main

import (
	"slices"

	"github.com/brig-sh/brig/enterprise/internal/hostcmd"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/mcplogin"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/recordings"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
)

func main() {
	host := &hostlease.Runner{
		Deps: hostlease.Deps{Version: buildinfo.Read().Version},
		Token: func(d nofireauth.Deployment) hostlease.TokenResult {
			tok, unaccepted, timedOut, expired := recordings.LeaseToken(d)
			return hostlease.TokenResult{Token: tok, Unaccepted: unaccepted, TimedOut: timedOut, Expired: expired}
		},
	}
	cli.Main(cli.Options{
		Edition:  "enterprise",
		Commands: slices.Concat(login.Commands(), hostcmd.Commands(), recordings.Commands(), mcplogin.Commands()),
		Attach: func(run cli.AttachedRun) func(argv, env []string) (int, error) {
			// The run has booted and is about to attach: the earliest point
			// at which this build knows a run started.
			host.RecordRun(hostlease.RunInfo{Sandbox: run.Sandbox, Ref: run.Ref})
			return recordings.Attach(run)
		},
		PolicySource:  host.PolicySource,
		MCPCredential: mcplogin.Credential,
	})
}
