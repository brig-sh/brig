// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// CommandsJournalName is the command journal under the host directory: one
// JSON line per containment command the agent took or refused.
const CommandsJournalName = "commands.jsonl"

// KindCommandRefused is the event kind of a refused command, sent with the
// journal line as its line.
const KindCommandRefused = "command_refused"

// The outcomes a command journal line records.
const (
	// OutcomeConfirmed is a command that ran and whose read-back shows it took.
	OutcomeConfirmed = "confirmed"
	// OutcomeUnconfirmed is a command that ran, or tried to, and whose
	// read-back does not show it took.
	OutcomeUnconfirmed = "unconfirmed"
	// OutcomeRefused is a command that was not run.
	OutcomeRefused = "refused"
)

// CommandEntry is one line of the command journal. Op, Sandbox and IssuedBy of
// a refused command are what its statement claimed, which no signature may
// back; State is the read-back of a command that ran.
type CommandEntry struct {
	Time       time.Time `json:"time"`
	Deployment string    `json:"deployment"`
	ID         string    `json:"id"`
	Op         string    `json:"op"`
	Sandbox    string    `json:"sandbox"`
	IssuedBy   string    `json:"issued_by"`
	Outcome    string    `json:"outcome"`
	Reason     string    `json:"reason"`
	State      string    `json:"state,omitempty"`
	Detail     string    `json:"detail,omitempty"`
}

// appendCommand appends e as one line to the command journal under stateDir,
// one write to a file opened for append, 0600, in a 0700 directory, as the run
// journal is written.
func appendCommand(stateDir string, e CommandEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	dir := filepath.Join(stateDir, hostlease.HostDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(dir, CommandsJournalName), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(line, '\n')); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// LastCommand is the last line of the command journal for deployment, for brig
// host status. ok is false when there is none.
func LastCommand(stateDir, deployment string) (e CommandEntry, ok bool) {
	f, err := os.Open(filepath.Join(stateDir, hostlease.HostDirName, CommandsJournalName))
	if err != nil {
		return CommandEntry{}, false
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		var line CommandEntry
		if json.Unmarshal(sc.Bytes(), &line) == nil && line.Deployment == deployment {
			e, ok = line, true
		}
	}
	return e, ok
}

// commandSource sends each refused line of the command journal that is for
// deployment as one command_refused event, the line as written. The deployment
// field, not the run journal, decides: a refused command may name a sandbox
// this deployment does not own, and the deployment must still hear of it. A
// line that names no valid sandbox is not sent as an event, since the Control
// Room files every event under one; its result still says it was refused.
func commandSource(stateDir, deployment string) controlroom.Source {
	return controlroom.Source{
		Kind: KindCommandRefused, Root: stateDir, Dir: hostlease.HostDirName,
		Match: func(name string) (string, bool) { return "", name == CommandsJournalName },
		Parse: func(line, _, _ string) (controlroom.Event, bool) {
			var e CommandEntry
			if json.Unmarshal([]byte(line), &e) != nil || e.Deployment != deployment || e.Outcome != OutcomeRefused {
				return controlroom.Event{}, false
			}
			sandbox := ""
			if controlroom.ValidName(e.Sandbox) {
				sandbox = e.Sandbox
			}
			return controlroom.Event{Kind: KindCommandRefused, Sandbox: sandbox, Line: line}, true
		},
	}
}
