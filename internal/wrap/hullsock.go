package wrap

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/brig-sh/brig/internal/brigsock"
	"github.com/brig-sh/brig/internal/runtime"
)

// hullAgentSocket is the longest socket hull binds inside an instance's store
// directory: <store>/instances/<name>/agent.sock. hull binds its QMP socket
// beside it as qmp.sock, two bytes shorter, and checks both before a boot.
const hullAgentSocket = "agent.sock"

// hullSocketPath returns the path hull binds the sandbox's agent socket to
// under home, and how many bytes the sandbox name may have so that every
// socket hull binds for it fits in a unix socket path.
//
// hull keeps its store at $HOME/.hull/store, and takes the home from the
// environment, so the instance directory is known before hull runs. brig
// passes no --store-dir and hull reads no variable for one.
func hullSocketPath(home, sandbox string) (path string, nameMax int) {
	dir := filepath.Join(home, ".hull", "store", "instances")
	path = filepath.Join(dir, sandbox, hullAgentSocket)
	// The path is dir + separator + sandbox + separator + hullAgentSocket.
	nameMax = brigsock.MaxPath - len(dir) - 1 - len(hullAgentSocket) - 1
	return path, nameMax
}

// hullSocketRefusal refuses a run whose sandbox name would put hull's agent
// socket over the kernel's limit for a unix socket path, or nil.
//
// A long HOME and a long label together push the path past the limit. hull
// catches it inside its run, after the gateway has started, so the user meets
// it as a failed boot (#476). Refusing here, before anything starts, lets the
// refusal say how long a label fits under this HOME. It runs for plan and run
// alike, through backendRefusal.
//
// Only the macOS hull has a store: hull on Linux keeps its instances in
// containerd. A runtime that is not the macOS hull has no instance sockets of
// its own.
func (c *Config) hullSocketRefusal() error {
	if !runtime.IsMacHull(c.Runtime) {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return nil
	}
	path, nameMax := hullSocketPath(home, c.VMName)
	if len(path) <= brigsock.MaxPath {
		return nil
	}
	msg := fmt.Sprintf("hull's agent socket for sandbox %q is %s, %d bytes, and a unix socket path on this OS can be at most %d bytes",
		c.VMName, path, len(path), brigsock.MaxPath)

	// The label is the part of the name that gives way. What surrounds it
	// differs with where the name came from: a profile run puts the slug
	// after "brig-<profile>-", a Brigfile target puts the target name and
	// optionally a session slug before its id, and a BRIG_NAME is the
	// user's own string with the slug appended when one was given.
	switch {
	case c.identity != nil:
		id := strings.TrimPrefix(c.identity.Key, projectKeyPrefix)
		labelMax := nameMax - len(projectPrefix) - 1 - len(id)
		if c.target != nil && c.target.Session == "" {
			return hullLabelRefusal(msg, "target name", labelMax)
		}
		if c.target != nil {
			return hullLabelRefusal(msg, "label", labelMax-len(c.target.Name)-1)
		}
		return hullLabelRefusal(msg, "label", labelMax)
	case c.Slug != "":
		return hullLabelRefusal(msg, "label", nameMax-(len(c.VMName)-len(c.Slug)))
	}
	if nameMax < len(NamePrefix) {
		return fmt.Errorf("%s; under this HOME no sandbox name fits: use a shorter HOME", msg)
	}
	return fmt.Errorf("%s; under this HOME a sandbox name can be at most %d characters: use a shorter name or a shorter HOME", msg, nameMax)
}

// hullLabelRefusal is the refusal for a name that carries a label (or, for a
// Brigfile target with no session, a target name), given the longest such
// part that fits under this HOME.
func hullLabelRefusal(msg, what string, labelMax int) error {
	if labelMax <= 0 {
		return fmt.Errorf("%s; under this HOME no %s fits: use a shorter HOME", msg, what)
	}
	return fmt.Errorf("%s; under this HOME a %s can be at most %d characters: shorten the %s or use a shorter HOME", msg, what, labelMax, what)
}
