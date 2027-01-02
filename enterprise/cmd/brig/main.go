// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Command brig is Brig Enterprise: the brig command line of internal/cli,
// with the commands only this edition has.
package main

import (
	"context"
	"os"
	"slices"

	"github.com/brig-sh/brig/enterprise/internal/hostcmd"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/login"
	"github.com/brig-sh/brig/enterprise/internal/mcplogin"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/enterprise/internal/recordings"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/cli"
	"github.com/brig-sh/brig/internal/wrap"
)

func main() {
	// On a Mac with the introspection package enabled, the runs boot on its
	// hull. First, so nothing of the core has read the environment yet.
	introspect()
	// enable and disable restart a running reporting agent, so it reads the
	// host record they changed.
	hostcmd.StartAgent = startAgent
	host := &hostlease.Runner{
		Deps: hostlease.Deps{Version: buildinfo.Read().Version},
		Token: func(d nofireauth.Deployment) hostlease.TokenResult {
			tok, unaccepted, timedOut, expired, err := recordings.LeaseToken(d)
			return hostlease.TokenResult{Token: tok, Unaccepted: unaccepted, TimedOut: timedOut, Expired: expired, Err: err}
		},
	}
	cli.Main(cli.Options{
		Edition: "enterprise",
		// hostcmd.PolicyCommands adds brig policy relax, and hands every other
		// brig policy subcommand to the core.
		Commands: slices.Concat(login.Commands(), hostcmd.Commands(), hostcmd.PolicyCommands(), recordings.Commands(), mcplogin.Commands()),
		// Each boot binds its sandbox to the deployment of the run's lease
		// decision, on every runtime and whether or not the run attaches.
		Booted: host.RecordBoot,
		Attach: func(run cli.AttachedRun) func(argv, env []string) (int, error) {
			// The run is about to attach. One that booted its sandbox has its
			// line from Booted; one that found it up gets a line that binds no
			// boot.
			host.RecordRun(hostlease.RunInfo{Sandbox: run.Sandbox, Ref: run.Ref})
			// The attach probes the lock and, if no agent runs, starts one for
			// the deployment it would resolve. A run, sh or exec that decided
			// the host is enrolled already started one from PolicySource; the
			// lock probe makes this a no-op for it.
			ensureAgent(resolveDeployment(), false, os.Stderr)
			// The lease decision already read the host record, and names the
			// enrolled host the recording carries.
			return recordings.AttachFor(run, host.Decision())
		},
		PolicySource: func(ctx context.Context, run wrap.PolicyRun) (*wrap.PolicySet, error) {
			ps, err := host.PolicySource(ctx, run)
			// A run that decided the host is enrolled makes sure an agent runs for
			// its deployment. One that decided not enrolled, or was refused,
			// starts nothing.
			if dec := host.Decision(); dec != nil {
				switch dec.Outcome {
				case hostlease.NotEnrolled, hostlease.Refused:
				default:
					ensureAgent(dec.Deployment, true, os.Stderr)
				}
				// The lease and the host record are first known here, long after
				// introspect ran.
				sayNotEnabled(*dec)
			}
			return ps, err
		},
		// A server the lease handed the run signs in at the deployment of the
		// host record that lease was verified against, which the decision
		// holds, and nowhere else.
		MCPCredential: mcplogin.CredentialFor(host.MCPDeployment),
	})
}
