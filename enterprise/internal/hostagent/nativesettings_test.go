// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/creds"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// The logins and tokens of the host in the tests below, each in a place a run
// of claude-code can take it from. They hold one word, so that a search finds
// each of them.
const (
	hostMark      = "held-by-this-host"
	hostLogin     = `{"claudeAiOauth":{"accessToken":"login-` + hostMark + `","expiresAt":4102444800000}}`
	nativeSandbox = "brig-claude-code-build-1"
)

// signedInHost is a host whose person is signed in to Claude Code, has keys and
// tokens in the environment of the agent, and stored secrets.
func signedInHost(t *testing.T) (state string, store func() (creds.SecretReader, error)) {
	t.Helper()
	state = fakerProfile(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, ".claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".claude", ".credentials.json"), []byte(hostLogin), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE", "CLAUDE_CODE_OAUTH_TOKEN",
		"CLAUDE_CODE_USE_BEDROCK", "GH_TOKEN", "GITHUB_TOKEN"} {
		t.Setenv(name, name+"-"+hostMark)
	}
	return state, func() (creds.SecretReader, error) {
		return heldSecrets{"claude-credentials": hostLogin, "gh-token": "gh-" + hostMark}, nil
	}
}

// filesWith are the files under dir that hold marker.
func filesWith(t *testing.T, dir, marker string) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		b, err := os.ReadFile(path)
		if strings.Contains(string(b), marker) {
			found = append(found, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// loadClaude is the real load of a create of claude-code@build-1, on g.
func loadClaude(t *testing.T, state string, store func() (creds.SecretReader, error), g brigruntime.Runtime, without bool) (*loadedSandbox, error) {
	t.Helper()
	homes := newSandboxHomes(state, managedConnector)
	if err := homes.fresh(nativeSandbox); err != nil {
		t.Fatal(err)
	}
	return sandboxOps{rt: g.(sandboxRuntime), logf: t.Logf, openStore: store}.load(createRequest{Profile: nativeProfile, Name: "build-1",
		Home: homes.path(nativeSandbox), CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}, NoHostCredentials: without})
}

// The create that a native sign-in builds on, on a host that holds every kind
// of login: none of them is in what the runtime is told, in what the guest is
// handed or in its home. The home is the one directory it can write to, and the
// settings are beside it, read-only.
func TestTheCreateForANativeSignInHoldsNothingOfTheHost(t *testing.T) {
	state, store := signedInHost(t)
	g := &sourcesGuest{}
	l, err := loadClaude(t, state, store, g, true)
	if err != nil {
		t.Fatal(err)
	}
	if !l.StateInMemory || !l.ManagedSettings {
		t.Errorf("the load says state in memory %v, managed settings %v; want both", l.StateInMemory, l.ManagedSettings)
	}
	if err := l.start(); err != nil {
		t.Fatal(err)
	}
	g.spec.Progress, g.spec.Notice, g.spec.Setup = nil, nil, nil
	spec := fmt.Sprintf("%+v", g.spec)
	if strings.Contains(spec, hostMark) || strings.Contains(g.handed.String(), hostMark) {
		t.Errorf("the sandbox was handed a login of the host:\n%s\n%s", spec, g.handed.String())
	}
	home := newSandboxHomes(state, managedConnector).path(nativeSandbox)
	if found := filesWith(t, home, hostMark); len(found) != 0 {
		t.Errorf("the guest home holds a login of the host in %q", found)
	}
	// The search does find one.
	planted := filepath.Join(home, "planted")
	if err := os.WriteFile(planted, []byte("x "+hostMark), 0o600); err != nil {
		t.Fatal(err)
	}
	if found := filesWith(t, home, hostMark); len(found) != 1 || found[0] != planted {
		t.Errorf("the search finds %q, want the planted file", found)
	}

	want := []brigruntime.Share{{Host: home, Guest: "/root"},
		{Host: filepath.Join(filepath.Dir(filepath.Dir(home)), "claude-settings"), Guest: "/etc/claude-code", ReadOnly: true}}
	if len(g.spec.Shares) != 2 || g.spec.Shares[0] != want[0] || g.spec.Shares[1] != want[1] {
		t.Errorf("the sandbox shares %+v, want %+v", g.spec.Shares, want)
	}
	b, err := os.ReadFile(filepath.Join(want[1].Host, "managed-settings.json"))
	if err != nil {
		t.Fatal(err)
	}
	checkManagedSettings(t, b)
}

// checkManagedSettings fails unless b holds the settings of a native sign-in and
// no other. They are written out here, so that one that is dropped or flipped in
// the program's own copy does not pass.
func checkManagedSettings(t *testing.T, b []byte) {
	t.Helper()
	want := map[string]any{
		"disableClaudeAiConnectors": true,
		"disableRemoteControl":      true,
		"enableArtifact":            false,
		"syncClaudeAiSkills":        false,
		"syncClaudeAiPlugins":       false,
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil || !maps.Equal(got, want) {
		t.Errorf("the managed settings are %s (%v), want %v", b, err, want)
	}
}

// The directory outlives the agent that wrote it, so an agent that is updated
// finds the settings of the earlier one there, which held fewer keys.
func TestTheSettingsOfAnEarlierAgentAreReplaced(t *testing.T) {
	home := filepath.Join(t.TempDir(), "homes", nativeSandbox)
	dir := filepath.Join(filepath.Dir(filepath.Dir(home)), "claude-settings")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "managed-settings.json")
	earlier := "{\n  \"disableClaudeAiConnectors\": true,\n  \"disableRemoteControl\": true\n}\n"
	if err := os.WriteFile(file, []byte(earlier), 0o600); err != nil {
		t.Fatal(err)
	}
	share, err := showManagedSettings(home)
	if err != nil || share.Host != dir {
		t.Fatalf("the settings are shown from %q (%v), want %q", share.Host, err, dir)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	checkManagedSettings(t, b)
}

// A create of another profile, and a version 0 one of this profile, is shown no
// settings, and its record says so.
func TestOnlyTheCreateForASignInGetsTheSettings(t *testing.T) {
	state, store := signedInHost(t)
	l, err := loadClaude(t, state, store, &sourcesGuest{}, false)
	if err != nil {
		t.Fatal(err)
	}
	if l.StateInMemory || l.ManagedSettings {
		t.Error("a version 0 create is taken for one that a sign-in can build on")
	}
	homes := newSandboxHomes(state, managedConnector)
	if err := homes.fresh("brig-faker-build-1"); err != nil {
		t.Fatal(err)
	}
	g := &sourcesGuest{}
	l, err = sandboxOps{rt: g, logf: t.Logf}.load(createRequest{Profile: "faker", Name: "build-1", Home: homes.path("brig-faker-build-1"),
		CPUs: 1, MemMB: 512, Policies: &wrap.PolicySet{}, NoHostCredentials: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.start(); err != nil {
		t.Fatal(err)
	}
	if l.StateInMemory || l.ManagedSettings || len(g.spec.Shares) != 1 {
		t.Errorf("another profile: %+v, shares %+v; want its home alone", l, g.spec.Shares)
	}
	if _, err := os.Stat(filepath.Join(filepath.Dir(homes.dir), "claude-settings")); !os.IsNotExist(err) {
		t.Errorf("the settings were written for a create that is not shown them: %v", err)
	}
}

// The agent owns the settings: it puts back a file that was changed, and does
// not write through a link. A create that cannot be shown them starts nothing.
func TestTheManagedSettingsAreTheAgentsOwn(t *testing.T) {
	home := filepath.Join(t.TempDir(), "homes", nativeSandbox)
	share, err := showManagedSettings(home)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(share.Host, managedSettingsFile)
	if err := os.WriteFile(file, []byte(`{"disableRemoteControl": false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := showManagedSettings(home); err != nil {
		t.Fatal(err)
	}
	if b, err := hoststmt.ReadFile(share.Host, managedSettingsFile, 1<<10); err != nil || string(b) != string(managedSettings) {
		t.Errorf("the settings are %q (%v), want them put back", b, err)
	}

	state, store := signedInHost(t)
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("a person's"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(newSandboxHomes(state, managedConnector).dir), "claude-settings")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, managedSettingsFile)); err != nil {
		t.Fatal(err)
	}
	if _, err := loadClaude(t, state, store, &sourcesGuest{}, true); err == nil {
		t.Error("a create goes on without its managed settings")
	}
	if b, _ := os.ReadFile(outside); string(b) != "a person's" {
		t.Errorf("the file outside is now %q", b)
	}
}

// What the load held to is in the record of the boot, which is what a start
// goes by, and a load that held to neither leaves a record that says so.
func TestTheRecordSaysWhatTheCreateHeldTo(t *testing.T) {
	for _, held := range []bool{true, false} {
		v := newV1CreateEnv(t)
		v.altered(func(l *loadedSandbox) { l.StateInMemory, l.ManagedSettings = held, held })
		cmd, _ := v.v1Create(cid("c1"), webSpec, v.clock.now().Add(testStopAfter))
		v.deliver(cmd)
		v.runUntil(t, func() bool { return len(v.results()) == 1 })
		if rec, ok, err := v.record(); err != nil || !ok || rec.StateInMemory != held || rec.ManagedSettings != held {
			t.Errorf("held = %v: the record is %+v, %v, %v", held, rec, ok, err)
		}
	}
}
