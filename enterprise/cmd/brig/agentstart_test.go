// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package main

import (
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/secret"
)

const (
	secretHostKey = "CONTROL_ROOM_BRIG_AGENT_KEY-SECRET"
	secretSignKey = "composite-private-key-SECRET"
)

// The command a run starts names the deployment and no secret: the host key and
// the signing key live in the keychain, never in argv.
func TestAgentArgvHoldsNoSecret(t *testing.T) {
	cmd := agentCommand("/path/to/brig", "https://my.nofire.ai", func(string) string { return "" })
	want := []string{"/path/to/brig", "host", "report", "--detach", "https://my.nofire.ai"}
	if len(cmd.Args) != len(want) {
		t.Fatalf("argv = %v, want %v", cmd.Args, want)
	}
	for i, a := range cmd.Args {
		if a != want[i] {
			t.Errorf("argv[%d] = %q, want %q", i, a, want[i])
		}
		if strings.Contains(a, secretHostKey) || strings.Contains(a, secretSignKey) || strings.Contains(a, "SECRET") {
			t.Errorf("argv holds a secret: %q", a)
		}
	}
}

// The agent inherits only the allow-list, so a secret in the run's environment,
// including the agent-key variable, never reaches it.
func TestAgentEnvIsAnAllowList(t *testing.T) {
	env := map[string]string{
		"HOME":                        "/home/dev",
		"PATH":                        "/usr/bin",
		"BRIG_STATE_DIR":              "/state",
		"BRIG_GATEWAY_DIR":            "/gw",
		"SSL_CERT_FILE":               "/etc/ssl/accepted.pem",
		"HTTPS_PROXY":                 "http://proxy:8080",
		"BRIG_NOFIRE_URL":             "https://my.nofire.ai",
		"BRIG_RUNTIME":                "hull",
		"BRIG_RUNTIME_BIN":            "/opt/hull/bin/hull",
		"DO_NOT_TRACK":                "1",
		"CONTAINERD_NAMESPACE":        "brig",
		"CONTAINERD_SNAPSHOTTER":      "overlayfs",
		"CNI_PATH":                    "/opt/brig/libexec/cni",
		"DBUS_SESSION_BUS_ADDRESS":    "unix:path=/run/user/1000/bus",
		"XDG_RUNTIME_DIR":             "/run/user/1000",
		"CONTROL_ROOM_BRIG_AGENT_KEY": secretHostKey,
		"BRIG_REPORTING_PRIVATE_KEY":  secretSignKey,
		"AWS_SECRET_ACCESS_KEY":       "SECRET",
		"GITHUB_TOKEN":                "SECRET",
	}
	got := agentEnv(func(k string) string { return env[k] })

	forwarded := map[string]string{}
	for _, kv := range got {
		k, v, _ := strings.Cut(kv, "=")
		forwarded[k] = v
		for _, secret := range []string{secretHostKey, secretSignKey} {
			if strings.Contains(v, secret) {
				t.Errorf("the agent environment holds a secret: %s", kv)
			}
		}
	}
	// The allow-listed variables are forwarded.
	for _, k := range []string{"HOME", "PATH", "BRIG_STATE_DIR", "BRIG_GATEWAY_DIR", "SSL_CERT_FILE", "HTTPS_PROXY", "BRIG_NOFIRE_URL",
		"BRIG_RUNTIME", "BRIG_RUNTIME_BIN", "DO_NOT_TRACK",
		// The Linux bundle's launcher sets these for the runtime: without the
		// namespace the agent saw none of the host's sandboxes.
		"CONTAINERD_NAMESPACE", "CONTAINERD_SNAPSHOTTER", "CNI_PATH",
		// On Linux the keychain is the Secret Service, over the session bus.
		"DBUS_SESSION_BUS_ADDRESS", "XDG_RUNTIME_DIR"} {
		if forwarded[k] != env[k] {
			t.Errorf("allow-listed %s was not forwarded: %q", k, forwarded[k])
		}
	}
	// Nothing else is.
	for _, k := range []string{"CONTROL_ROOM_BRIG_AGENT_KEY", "BRIG_REPORTING_PRIVATE_KEY", "AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN"} {
		if _, ok := forwarded[k]; ok {
			t.Errorf("a variable off the allow-list was forwarded: %s", k)
		}
	}
}

// The agent is started with every setting that selects the secret store, so
// it opens the store the run opened: the host record it reads, and that
// markRevoked writes, is there. The names come from the store's own list, so
// this fails when a setting is added there and the agent is not given it.
func TestTheAgentIsStartedWithEverySecretStoreSetting(t *testing.T) {
	names := secret.SettingEnvNames()
	if len(names) == 0 {
		t.Fatal("the secret store has no settings")
	}
	env := map[string]string{}
	for i, name := range names {
		env[name] = "value" + strconv.Itoa(i)
	}
	cmd := agentCommand("/path/to/brig", "https://my.nofire.ai", func(k string) string { return env[k] })
	for _, name := range names {
		if !slices.Contains(cmd.Env, name+"="+env[name]) {
			t.Errorf("the agent's environment %q lacks the store setting %s", cmd.Env, name)
		}
	}
}
