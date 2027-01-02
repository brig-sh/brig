// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"path/filepath"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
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
	// BootID and Nonce are the command's, so the line holds the whole result
	// and a redelivery is answered from it. Any nonce the deployment delivered
	// for the command answers it, so the first is kept.
	BootID string `json:"boot_id,omitempty"`
	Nonce  string `json:"nonce,omitempty"`
	// CommandIssuedAt is when the control plane first issued the command, as
	// its statement says, or zero for a line that holds none. On a refused
	// line it is a claim, as Op is.
	CommandIssuedAt time.Time `json:"command_issued_at,omitzero"`
}

// appendCommand appends e as one line to the command journal under stateDir,
// as the run journal is written.
func appendCommand(stateDir string, e CommandEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return hostlease.AppendLine(commandsJournal(stateDir), line)
}

func commandsJournal(stateDir string) string {
	return filepath.Join(stateDir, hostlease.HostDirName, CommandsJournalName)
}

// lineScan reads the lines of a journal: hostlease.ScanLines, but for a test
// of a read that fails.
type lineScan func(path string, from int64, fn func(line []byte) bool) (int64, error)

// LastCommand is the last line of the command journal for deployment taken at
// or after since, for brig host status. ok is false when there is none. A
// journal that cannot be read to its end is an error: the last line read
// before the failure need not be the last command.
func LastCommand(stateDir, deployment string, since time.Time) (e CommandEntry, ok bool, err error) {
	return lastCommandIn(hostlease.ScanLines, stateDir, func(line CommandEntry) bool {
		return line.Deployment == deployment && !line.Time.Before(since)
	})
}

// findCommand is the last line of the command journal under stateDir for
// command id of deployment. ok is false when the agent has not handled it. A
// journal that cannot be read to its end is an error, not an absence: taken as
// absent, a command already done would be decided again.
//
// The last line for the id wins: a command refused for a reason that can pass
// is decided again, and the later line is its answer.
func findCommand(scan lineScan, stateDir, deployment, id string) (e CommandEntry, ok bool, err error) {
	return lastCommandIn(scan, stateDir, func(line CommandEntry) bool {
		return line.Deployment == deployment && line.ID == id
	})
}

// lastCommandIn is the last line of the command journal that match takes.
func lastCommandIn(scan lineScan, stateDir string, match func(CommandEntry) bool) (e CommandEntry, ok bool, err error) {
	_, err = scan(commandsJournal(stateDir), 0, func(b []byte) bool {
		var line CommandEntry
		if json.Unmarshal(b, &line) == nil && match(line) {
			e, ok = line, true
		}
		return true
	})
	if err != nil {
		return CommandEntry{}, false, err
	}
	return e, ok, nil
}

// containedSince reports whether the command journal under stateDir holds a
// kill or a credential revoke of sandbox for deployment that was run at or
// after since, whether or not its read-back confirmed it. A refused one was
// not run, and what its line names is only what its statement claimed.
//
// One refused as of an unknown sandbox at or after accepted, when the create it
// is asked for was journaled as accepted, counts too. Its statement verified,
// and it found no sandbox because the create was left unanswered and waited for
// its next delivery, with nothing in progress for the kill to end. An older
// line does not say when the command was first issued, and this does not use
// the time of a line that does, so a late one for an earlier sandbox of the
// name counts as well: the create then fails, and can be asked
// for again, where a kill that is passed over cannot be made good.
//
// A journal that cannot be read is an error, not an absence: taken as absent, a
// sandbox that was killed would be booted again.
func containedSince(stateDir, deployment, sandbox string, since, accepted time.Time) (bool, error) {
	found := false
	_, err := hostlease.ScanLines(commandsJournal(stateDir), 0, func(b []byte) bool {
		var line CommandEntry
		if json.Unmarshal(b, &line) != nil || line.Deployment != deployment || line.Sandbox != sandbox ||
			(line.Op != hoststmt.OpKill && line.Op != hoststmt.OpRevokeCredentials) {
			return true
		}
		if line.Outcome == OutcomeRefused {
			found = line.Reason == reasonUnknownSandbox && !line.Time.Before(accepted)
		} else {
			found = !line.Time.Before(since)
		}
		return !found
	})
	return found, err
}

// latestCommandIssuedAt is the latest command_issued_at among the commands for
// sandbox of deployment that the command journal under stateDir holds as run,
// whose op is in ops. It is zero when there is none. A refused command is
// passed over: it was not run, and its time is only what its statement claimed,
// which may be any time at all.
//
// A journal that cannot be read is an error, not an absence.
func latestCommandIssuedAt(stateDir, deployment, sandbox string, ops map[string]bool) (time.Time, error) {
	var latest time.Time
	_, err := hostlease.ScanLines(commandsJournal(stateDir), 0, func(b []byte) bool {
		var line CommandEntry
		if json.Unmarshal(b, &line) == nil && line.Deployment == deployment && line.Sandbox == sandbox &&
			ops[line.Op] && line.Outcome != OutcomeRefused && line.CommandIssuedAt.After(latest) {
			latest = line.CommandIssuedAt
		}
		return true
	})
	if err != nil {
		return time.Time{}, err
	}
	return latest, nil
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
