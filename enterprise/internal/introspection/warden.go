// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"errors"
	"os"
	"path"
	"slices"
	"strings"
)

// The warden's files, relative to the bundle's state tree
// (~/.local/share/brig/agent on a user install). brig-warden-start reads the
// env file through the unit's EnvironmentFile, and an install keeps both.
const (
	wardenDir     = "warden"
	wardenEnvFile = "warden/control-room.env"
	wardenKeyFile = "warden/control-room.key"
	// wardenSigningKeyFile is the warden connector's batchsign.KeyFile: the
	// connector and machine its batches name and the composite private key
	// that signs them. The warden takes it with --control-room-signing-key and
	// keeps its chain head beside it.
	wardenSigningKeyFile = "warden/control-room-signing.key"
)

// WardenConfig is what the warden reports and where.
type WardenConfig struct {
	// URL is the Control Room the warden reports to. Empty turns reporting off.
	URL string
	// Kinds are the record kinds to report, a subset of the known kinds.
	Kinds []string
	// BrokerAudit are the brig-broker audit logs the route and MCP kinds read.
	BrokerAudit []string
	// Key is the warden connector's API key, its credential. SigningKey is
	// the bytes of the warden's batchsign.KeyFile, which signs its batches.
	// Each is written to its own 0600 file and named by path in the env file,
	// never put in the env file, an argument or an environment.
	Key        string
	SigningKey []byte
}

// ErrBadSetting is a value that would break the env file's line format.
var ErrBadSetting = errors.New("a Control Room setting holds a character the env file cannot carry")

// writeWardenConfig writes the warden's Control Room settings under agentRoot,
// the bundle's state tree. With an empty URL it turns reporting off and removes
// the key file.
func writeWardenConfig(agentRoot *os.Root, agentDir string, cfg WardenConfig) error {
	values := append([]string{cfg.URL, cfg.Key}, cfg.BrokerAudit...)
	for _, v := range values {
		if strings.ContainsAny(v, "\n\r\"'\\$`") {
			return ErrBadSetting
		}
	}
	if err := ensureDirs(agentRoot, wardenDir); err != nil {
		return err
	}
	on := func(k string) string {
		if cfg.URL != "" && slices.Contains(cfg.Kinds, k) {
			return "true"
		}
		return "false"
	}
	keyPath := path.Join(agentDir, wardenKeyFile)
	signingPath := path.Join(agentDir, wardenSigningKeyFile)
	audit := ""
	if cfg.URL != "" && (slices.Contains(cfg.Kinds, KindBrokerRoute) || slices.Contains(cfg.Kinds, KindMCPCall)) {
		audit = strings.Join(cfg.BrokerAudit, ",")
	}
	env := "# Written by brig host introspection. brig host introspection disable\n" +
		"# turns reporting off; an edit here is replaced by the next enable.\n" +
		"CONTROL_ROOM_URL=" + cfg.URL + "\n" +
		"CONTROL_ROOM_KEY_FILE=" + keyPath + "\n" +
		"CONTROL_ROOM_SIGNING_KEY_FILE=" + signingPath + "\n" +
		"CONTROL_ROOM_FINDINGS=" + on(KindWardenFinding) + "\n" +
		"CONTROL_ROOM_TOOL_CALLS=" + on(KindModelToolCall) + "\n" +
		"CONTROL_ROOM_MODEL_CALLS=" + on(KindModelCall) + "\n" +
		"CONTROL_ROOM_BROKER_ROUTES=" + on(KindBrokerRoute) + "\n" +
		"CONTROL_ROOM_MCP_CALLS=" + on(KindMCPCall) + "\n" +
		"CONTROL_ROOM_BROKER_AUDIT=" + audit + "\n"
	if cfg.URL == "" || cfg.Key == "" || len(cfg.SigningKey) == 0 {
		// Keyed connectors always sign: with no signing key there is no key
		// either, and nothing reports.
		for _, f := range []string{wardenKeyFile, wardenSigningKeyFile} {
			if err := removeFile(agentRoot, f); err != nil {
				return err
			}
		}
	} else {
		if err := writeFile(agentRoot, wardenKeyFile, []byte(cfg.Key+"\n"), 0o600); err != nil {
			return err
		}
		if err := writeFile(agentRoot, wardenSigningKeyFile, cfg.SigningKey, 0o600); err != nil {
			return err
		}
	}
	return writeFile(agentRoot, wardenEnvFile, []byte(env), 0o600)
}
