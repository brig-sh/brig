package stack

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/runtime"
)

// startTimeout bounds the wait for a relay to answer. It only binds a socket,
// but the first run of a new binary on macOS can wait on a security scan.
const startTimeout = 10 * time.Second

// StartRelay returns the socket of the relay of n, starting one when none
// answers. The session's gateway diverts to it: see runtime.StackNet.Routes.
//
// One that answers is always the right one. It is in the directory of the
// stack's gateway, and StartStack empties that whenever it starts a gateway,
// as it does for a stack that changed.
func StartRelay(n *runtime.StackNet) (string, error) { return startRelay(n.Dir(), n.Services) }

func startRelay(dir string, services []runtime.ServiceAddr) (string, error) {
	socket := filepath.Join(dir, "relay.sock")
	if answers(socket) {
		return socket, nil
	}
	// Left by a relay that was killed. A relay binds and never removes, so
	// that it cannot take the path from one that is running.
	if err := os.Remove(socket); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("could not clear the socket of the stack relay: %w", err)
	}
	self, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("could not find the brig executable to run the stack relay: %w", err)
	}
	logPath := filepath.Join(dir, "relay.log")
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return "", fmt.Errorf("could not open the log of the stack relay: %w", err)
	}
	defer func() { _ = logFile.Close() }()

	cmd := exec.Command(self, relayArgs(socket, services)...)
	cmd.Stdout, cmd.Stderr = logFile, logFile
	// brig's environment can hold the credentials a run forwards, and the
	// relay reads none of it.
	cmd.Env = []string{}
	cmd.Dir = "/"
	// The relay serves the session after this brig exits.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return "", fmt.Errorf("could not start the stack relay: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	deadline := time.After(startTimeout)
	for !answers(socket) {
		select {
		case <-exited:
			said, _ := os.ReadFile(logPath)
			return "", fmt.Errorf("the stack relay exited: %s", strings.TrimSpace(string(said)))
		case <-deadline:
			_ = cmd.Process.Kill()
			return "", fmt.Errorf("the stack relay did not answer within %s; see %s", startTimeout, logPath)
		case <-time.After(20 * time.Millisecond):
		}
	}
	return socket, nil
}

func answers(socket string) bool {
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func relayArgs(socket string, services []runtime.ServiceAddr) []string {
	args := []string{Verb, "--socket", socket}
	for _, s := range services {
		var ports []int
		for port := range s.Sockets {
			ports = append(ports, port)
		}
		slices.Sort(ports)
		for _, port := range ports {
			args = append(args, "--to", netip.AddrPortFrom(s.Addr, uint16(port)).String()+"="+s.Sockets[port])
		}
	}
	return args
}
