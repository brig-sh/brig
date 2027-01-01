// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"path/filepath"
	"slices"

	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
	"github.com/brig-sh/brig/internal/profile"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

const (
	// nativeProfile is the profile whose program a person may sign in to
	// inside a managed sandbox.
	nativeProfile = "claude-code"
	// managedSettingsDir and managedSettingsFile are where that program reads
	// the settings of its administrator, over which no other settings file
	// wins.
	managedSettingsDir  = "/etc/claude-code"
	managedSettingsFile = "managed-settings.json"
)

// managedSettings is what the program is held to in such a sandbox: nothing of
// the person's account but the sign-in itself, so no connector, artifact, skill
// or plugin of it, and nobody drives the session from elsewhere. Each of these
// is on by default for a person who signs in with a claude.ai account.
// withSettings drops all white space, so no string here may hold any.
var managedSettings = []byte(`{
  "disableClaudeAiConnectors": true,
  "disableRemoteControl": true,
  "enableArtifact": false,
  "syncClaudeAiSkills": false,
  "syncClaudeAiPlugins": false
}
`)

// withSettings is argv, whose first word is the program, with managedSettings on
// its command line too. The program takes managed settings from one source, so
// those that the organization of the person who signs in serves can stand in for
// the file. The command line carries the same keys as the file. Remote Control
// is off when any settings turn it off.
func withSettings(argv []string) []string {
	line := string(bytes.Join(bytes.Fields(managedSettings), nil))
	return append([]string{argv[0], "--settings", line}, argv[1:]...)
}

// managedSettingsDigest is the SHA-256 of managedSettings, in hex.
func managedSettingsDigest() string {
	sum := sha256.Sum256(managedSettings)
	return hex.EncodeToString(sum[:])
}

// showManagedSettings writes the settings in a directory of the agent's own,
// beside the guest homes that home is one of, and returns the share that shows
// it to the guest. The guest of a sandbox is never given a way to write there:
// one directory serves every sandbox of the connector. A file that is right
// already is left alone, since the guests that are up see it too.
func showManagedSettings(home string) (brigruntime.Share, error) {
	dir := filepath.Join(filepath.Dir(filepath.Dir(home)), "claude-settings")
	if b, err := hoststmt.ReadFile(dir, managedSettingsFile, int64(len(managedSettings))); err != nil || !bytes.Equal(b, managedSettings) {
		if err := hoststmt.WriteFile(dir, managedSettingsFile, managedSettings); err != nil {
			return brigruntime.Share{}, err
		}
	}
	return brigruntime.Share{Host: dir, Guest: managedSettingsDir, ReadOnly: true}, nil
}

// signInDir is where the program of p keeps a sign-in, when that is guest
// memory: the place of the tmpfs that the profile's own CLAUDE_CONFIG_DIR
// names. It is empty for a profile that keeps it elsewhere.
func signInDir(p profile.Profile) string {
	for _, b := range p.Env {
		if b.Name == "CLAUDE_CONFIG_DIR" && b.Value != "" && len(b.RefList()) == 0 &&
			slices.ContainsFunc(p.Tmpfs(), func(v profile.Volume) bool { return v.At == b.Value }) {
			return b.Value
		}
	}
	return ""
}
