package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A cold boot through the daemon reaches the runtime's gateway directory: the
// boot stops any isolated gateway left under the sandbox's name, and the
// session and network records go under ~/.brig too. None of these tests set a
// directory, so without this they wrote into the real ~/.brig of whoever runs
// them and could stop a real gateway of the same name.
func TestMain(m *testing.M) {
	// Directly under /tmp: hull's agent socket is under HOME, and with the long
	// TMPDIR of macOS its path is over the limit that brig checks before a boot.
	home, err := os.MkdirTemp("/tmp", "brigd-home-")
	if err != nil {
		panic(err)
	}
	for name, value := range map[string]string{
		"HOME":              home,
		"BRIG_GATEWAY_DIR":  filepath.Join(home, ".brig"),
		"BRIG_GATEWAY_SOCK": "",
		"BRIG_STATE_DIR":    "",
	} {
		if err := os.Setenv(name, value); err != nil {
			panic(err)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(home)
	os.Exit(code)
}

// The daemon refuses BRIG_TEMPLATE_DIR as the CLI does. Otherwise a daemon
// started with it in its service environment serves the built-ins in place
// of the profiles it named.
func TestLoadProfilesRefusesTheRemovedTemplateDir(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("BRIG_PROFILE_DIR", "")
	t.Setenv("BRIG_TEMPLATE_DIR", t.TempDir())
	if err := loadProfiles(); err == nil || !strings.Contains(err.Error(), "BRIG_TEMPLATE_DIR") {
		t.Errorf("loadProfiles must refuse BRIG_TEMPLATE_DIR by name: %v", err)
	}
	t.Setenv("BRIG_PROFILE_DIR", t.TempDir())
	if err := loadProfiles(); err != nil {
		t.Errorf("beside BRIG_PROFILE_DIR it decides nothing: %v", err)
	}
}

// The daemon refuses a BRIG_CONTAINERD_RUNTIME that is set, as the CLI does.
// hull boots on urunc whatever it names, so a daemon started with it in its
// service environment would boot a run that is not the one it set up. Empty
// is unset, and is not refused.
func TestLoadProfilesRefusesTheRemovedContainerdRuntime(t *testing.T) {
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("BRIG_PROFILE_DIR", t.TempDir())
	t.Setenv("BRIG_TEMPLATE_DIR", "")
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "io.containerd.kata.v2")
	if err := loadProfiles(); err == nil || !strings.Contains(err.Error(), "BRIG_CONTAINERD_RUNTIME was removed") {
		t.Errorf("loadProfiles must refuse BRIG_CONTAINERD_RUNTIME by name: %v", err)
	}
	t.Setenv("BRIG_CONTAINERD_RUNTIME", "")
	if err := loadProfiles(); err != nil {
		t.Errorf("an empty BRIG_CONTAINERD_RUNTIME was refused: %v", err)
	}
}
