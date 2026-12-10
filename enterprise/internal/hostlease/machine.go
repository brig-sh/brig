// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package hostlease enrolls this host with the NOFire AI deployment the person
// signed in to, and keeps the record of that enrollment.
//
// Enrollment sends the host name and the OS machine id with the sign-in's
// access token. The deployment answers with a host key, which is a secret and
// goes to the keychain, and the public key that it signs with, which the host
// pins.
//
// At the start of a run the host asks for a lease: a statement signed with that
// key, which names the host and may carry the policy it is bound to. Runner
// checks the lease (VerifyLease), decides what the run does when the server
// answers, is silent or refuses (Decide), binds the lease's policy through
// wrap.PolicySource, and appends the run to a journal. The last lease, the
// head_seq floors and the journal are plain files under the host directory of
// brig's state directory (LeaseStore, AppendJournal). A refusal stops a run; an
// outage never does.
package hostlease

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const (
	// ioregPath is absolute so that a PATH entry cannot stand in for it.
	ioregPath = "/usr/sbin/ioreg"
	// ioregWait and ioregMax bound the one command this package runs.
	ioregWait = 5 * time.Second
	ioregMax  = 1 << 20
	// machineIDMax bounds a machine id file. A real one is 33 bytes.
	machineIDMax = 4096
)

// ErrUnsupported is returned for an operating system with no known machine id.
var ErrUnsupported = errors.New("this operating system has no supported machine id")

// MachineID is the OS machine id of this host: IOPlatformUUID on macOS, and
// /etc/machine-id or /var/lib/dbus/machine-id on Linux. It is an identifier of
// the machine, so it is never logged.
func MachineID() (string, error) {
	return machineID(runtime.GOOS, runIoreg, readLimited)
}

// HardwareSerial is the hardware serial number on macOS, and "" elsewhere or
// when the host does not report one. The serial is optional for enrollment, so
// a failure to read it is not an error.
func HardwareSerial() string {
	if runtime.GOOS != "darwin" {
		return ""
	}
	out, err := runIoreg()
	if err != nil {
		return ""
	}
	return ParseIORegValue(out, "IOPlatformSerialNumber")
}

// machineID is MachineID with the OS, the command and the file read supplied,
// so every system is testable on any host.
func machineID(goos string, ioreg func() ([]byte, error), read func(path string) ([]byte, error)) (string, error) {
	switch goos {
	case "darwin":
		out, err := ioreg()
		if err != nil {
			return "", fmt.Errorf("cannot read the machine id: %w", err)
		}
		id := ParseIORegValue(out, "IOPlatformUUID")
		if id == "" {
			return "", errors.New("cannot read the machine id: ioreg did not report IOPlatformUUID")
		}
		return id, nil
	case "linux":
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			b, err := read(p)
			if err != nil {
				continue
			}
			if id := ParseMachineIDFile(b); id != "" {
				return id, nil
			}
		}
		return "", errors.New("cannot read the machine id: /etc/machine-id and /var/lib/dbus/machine-id are missing or empty")
	}
	return "", fmt.Errorf("%w: %s", ErrUnsupported, goos)
}

// ioregValue matches one `"Key" = "value"` line of ioreg -r output.
var ioregValue = regexp.MustCompile(`^\s*"([A-Za-z0-9_]+)"\s*=\s*"([^"]*)"\s*$`)

// ParseIORegValue returns the value of the string property key in the output of
// `ioreg -rd1 -c IOPlatformExpertDevice`, or "" when the key is missing, empty
// or not a plausible identifier. It reads text only and runs nothing.
func ParseIORegValue(out []byte, key string) string {
	for _, line := range strings.Split(string(out), "\n") {
		m := ioregValue.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil || m[1] != key {
			continue
		}
		if validID(m[2]) {
			return m[2]
		}
		return ""
	}
	return ""
}

// ParseMachineIDFile returns the machine id in the content of a machine-id
// file: one line, with a trailing newline. It returns "" for an empty file or
// content that is not an identifier.
func ParseMachineIDFile(b []byte) string {
	s := strings.TrimSpace(string(b))
	if validID(s) {
		return s
	}
	return ""
}

// validID reports whether s is a plausible machine identifier: 1 to 64
// letters, digits and hyphens.
func validID(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= '0' && r <= '9', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r == '-':
		default:
			return false
		}
	}
	return true
}

// runIoreg runs ioreg with its arguments passed directly, with no shell, and
// returns at most ioregMax bytes of its output within ioregWait.
func runIoreg() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ioregWait)
	defer cancel()
	cmd := exec.CommandContext(ctx, ioregPath, "-rd1", "-c", "IOPlatformExpertDevice")
	cmd.Stdin = nil
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	out, rerr := io.ReadAll(io.LimitReader(pipe, ioregMax))
	// A command that wrote more than the cap is stopped rather than waited for.
	cancel()
	_ = cmd.Wait()
	if rerr != nil {
		return nil, rerr
	}
	return out, nil
}

// readLimited reads at most machineIDMax bytes of the file at path.
func readLimited(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, machineIDMax))
}
