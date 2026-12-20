// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/wrap"
)

// A run makes sure one reporting agent runs for its deployment, the same way
// the core starts the telemetry uploader: it starts brig host report
// <deployment> through a middle process, so the agent is twice removed from the
// run and in a session of its own, outliving the handover into the runtime. The
// agent inherits only an allow-list of variables, never the host key or the
// signing key, which live in the keychain and never in argv or the environment.

// allowedEnv are the only variables a started reporting agent inherits. Nothing
// else is forwarded, so a secret in the run's environment never reaches it.
var allowedEnv = append([]string{
	"HOME", "PATH", "TMPDIR",
	"BRIG_STATE_DIR", "BRIG_GATEWAY_DIR", "BRIG_GATEWAY_SOCK",
	"SSL_CERT_FILE", "SSL_CERT_DIR",
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY",
	"http_proxy", "https_proxy", "no_proxy",
	"ALL_PROXY", "all_proxy",
	"BRIG_NOFIRE_URL",
	// A containment kill drives the runtime from the agent. It must find the
	// runtime the runs use, or it would stop nothing, or another runtime's
	// sandbox of the same name; and a telemetry opt-out holds there too.
	"BRIG_RUNTIME", "BRIG_RUNTIME_BIN", "BRIG_CONTAINERD_RUNTIME",
	"DO_NOT_TRACK", "HULL_TELEMETRY_DISABLED",
	// The Linux bundle's launcher sets these for the runtime, which reads them
	// itself. Without the namespace the agent listed the default containerd
	// namespace, saw none of the host's sandboxes, reported nothing and could
	// contain nothing.
	"CONTAINERD_NAMESPACE", "CONTAINERD_ADDRESS", "CONTAINERD_SNAPSHOTTER", "CNI_PATH",
	// On Linux the host record and the reporting key are in the Secret
	// Service, reached over the session bus. A bus address names a socket,
	// not a secret.
	"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR",
},
	// The settings that select the secret store, which holds the host record
	// the agent reads and markRevoked writes. Without them the agent opened
	// the system keyring on a host that chose another store: on a server with
	// no keyring it could not read the host record and never reported or
	// contained anything, and with one it read and wrote the wrong store.
	// They are the store's own list, so a setting added there reaches the
	// agent too. They hold no credential.
	secret.SettingEnvNames()...)

// agentEnv is the allow-list of the agent's environment, built from getenv.
func agentEnv(getenv func(string) string) []string {
	var env []string
	for _, k := range allowedEnv {
		if v := getenv(k); v != "" {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// agentCommand is the command a run starts to make sure the agent runs: the
// middle process brig host report --detach <deployment>, which forks the agent
// into its own session and exits. Its environment is the allow-list and nothing
// else; its argv names the deployment and no secret.
func agentCommand(exe, deployment string, getenv func(string) string) *exec.Cmd {
	cmd := exec.Command(exe, "host", "report", "--detach", deployment)
	cmd.Dir = "/"
	cmd.Env = agentEnv(getenv)
	return cmd
}

// startAgent runs the middle process and waits for it, which it does at once:
// it forks the agent and returns. Every error is swallowed, so starting the
// agent never delays or fails the run beyond the fork.
func startAgent(deployment string) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	_ = agentCommand(exe, deployment, os.Getenv).Run()
}

// ensureAgent starts the reporting agent for a deployment unless one already
// runs or a refusal stands. announce shows the one-time notice when the first
// agent since an enrollment starts. It never fails or delays a run: every error
// is swallowed.
func ensureAgent(deployment string, announce bool, stderr io.Writer) {
	if deployment == "" {
		return
	}
	stateDir, err := wrap.StateDir()
	if err != nil {
		return
	}
	if _, stopped := hostlease.ReadStopMarker(stateDir, deployment); stopped {
		// A refusal stands: no run starts an agent until brig login clears it.
		return
	}
	if hostlease.LockHeld(stateDir, deployment) {
		// An agent already runs for this deployment.
		return
	}
	if announce && !hostlease.Announced(stateDir, deployment) {
		fmt.Fprintf(stderr, "brig: this host reports its sandbox events to %s\n", deployment)
		_ = hostlease.MarkAnnounced(stateDir, deployment, time.Now())
	}
	// Take the baseline before the agent starts and before this run writes
	// anything, so the lines the run writes are the agent's to send.
	_ = hostagent.Baseline(deployment)
	startAgent(deployment)
}

// resolveDeployment is the deployment a run with no lease decision reports to,
// the one brig login would resolve now. An error means no agent is started.
func resolveDeployment() string {
	d, _, err := nofireauth.ResolveDeployment("", os.Getenv(nofireauth.EnvURL))
	if err != nil {
		return ""
	}
	return d.String()
}
