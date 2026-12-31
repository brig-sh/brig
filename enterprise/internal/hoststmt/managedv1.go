// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/json"
	"math"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// ManagedCommandV1Type is the value of the type field of version 1 of the
// managed host command. It is a type of its own beside ManagedCommandType:
// CheckManaged refuses it, and CheckManagedV1 refuses version 0.
const ManagedCommandV1Type = "brig.managed-host-command/v1"

// The kinds of a version 1 command, beside ManagedCreate, which both versions
// have. An exec, a stop and a remove are version 0 only.
const (
	ManagedWorkspacePrepare = "workspace_prepare"
	ManagedTerminalStart    = "terminal_start"
	ManagedTerminalEnd      = "terminal_end"
)

// The bounds of the version 1 args. The least value of each number is 1.
const (
	// ManagedMaxStopAfter bounds stop_at minus issued_at.
	ManagedMaxStopAfter = 12 * time.Hour
	// ManagedMaxBundleBytes bounds bundle_bytes: 500 MiB.
	ManagedMaxBundleBytes = 500 << 20
	// ManagedMaxGeneration bounds generation.
	ManagedMaxGeneration = math.MaxInt32
	// ManagedMaxTerminalSize bounds cols and rows, each on its own.
	ManagedMaxTerminalSize = 1000
)

// The words a version 1 arg may hold.
const (
	// ManagedHostCredentialsNone is the only value of host_credentials.
	ManagedHostCredentialsNone = "none"
	// ManagedWorkspaceEmpty is the workspace of a terminal that starts on no
	// commit.
	ManagedWorkspaceEmpty = "empty"
	// ManagedAuthNone and ManagedAuthNative are the values of auth.
	ManagedAuthNone   = "none"
	ManagedAuthNative = "native"
)

// ManagedCommandV1 is a verified version 1 command. CheckManagedV1 returns it
// with every field set, and with exactly one of the four args set: the one
// Kind names.
type ManagedCommandV1 struct {
	Command    string
	Connector  string
	Invocation string
	Kind       string
	// Sandbox and SandboxRef always agree, but SandboxRef alone identifies
	// the sandbox. See ManagedCommand.
	Sandbox    string
	SandboxRef string
	Nonce      string
	IssuedAt   time.Time
	NotAfter   time.Time

	Create           *ManagedCreateArgsV1
	WorkspacePrepare *ManagedWorkspacePrepareArgs
	TerminalStart    *ManagedTerminalStartArgs
	TerminalEnd      *ManagedTerminalEndArgs
}

// ManagedCreateArgsV1 are the arguments of a version 1 create.
type ManagedCreateArgsV1 struct {
	Name    string
	Profile string
	CPUs    int64
	MemMB   int64
	// Policy is a value and not a pointer: version 1 has no create without
	// a policy.
	Policy ManagedPolicy
	// HostCredentials is always ManagedHostCredentialsNone.
	HostCredentials string
	// StopAt is after IssuedAt, by ManagedMaxStopAfter at most.
	StopAt time.Time
}

// ManagedWorkspacePrepareArgs are the arguments of a workspace_prepare.
type ManagedWorkspacePrepareArgs struct {
	BootID       string // 32 lower-case hex characters
	Commit       string // 40 or 64 lower-case hex characters
	BundleSHA256 string // 64 lower-case hex characters
	BundleBytes  int64  // 1 to ManagedMaxBundleBytes
}

// ManagedTerminalStartArgs are the arguments of a terminal_start.
type ManagedTerminalStartArgs struct {
	BootID     string // 32 lower-case hex characters
	Session    string // a UUID
	Start      string // a UUID
	Generation int64  // 1 to ManagedMaxGeneration
	Cols       int64  // 1 to ManagedMaxTerminalSize
	Rows       int64  // 1 to ManagedMaxTerminalSize
	Workspace  string // ManagedWorkspaceEmpty or a commit
	Auth       string // ManagedAuthNone or ManagedAuthNative
}

// ManagedTerminalEndArgs are the arguments of a terminal_end.
type ManagedTerminalEndArgs struct {
	BootID     string // 32 lower-case hex characters
	Session    string // a UUID
	Generation int64  // 1 to ManagedMaxGeneration
}

// Expired reports whether now is at or after not_after. CheckManagedV1 does
// not judge expiry itself; see its comment for why.
func (c ManagedCommandV1) Expired(now time.Time) bool { return !now.Before(c.NotAfter) }

// Managed is c in the form of a version 0 command, for a host that takes both
// versions through one path. A create keeps its own args in Create.V1, which is
// what tells it from a version 0 create. The args of a workspace_prepare are left
// out, as no host runs one yet.
func (c ManagedCommandV1) Managed() ManagedCommand {
	out := ManagedCommand{
		Command: c.Command, Connector: c.Connector, Invocation: c.Invocation, Kind: c.Kind,
		Sandbox: c.Sandbox, SandboxRef: c.SandboxRef, Nonce: c.Nonce,
		IssuedAt: c.IssuedAt, NotAfter: c.NotAfter,
		TerminalStart: c.TerminalStart, TerminalEnd: c.TerminalEnd,
	}
	if a := c.Create; a != nil {
		policy := a.Policy
		out.Create = &ManagedCreateArgs{Name: a.Name, Profile: a.Profile, CPUs: a.CPUs, MemMB: a.MemMB, Policy: &policy, V1: a}
	}
	return out
}

// The args of each kind. Every key is required, so a kind has one key set.
var (
	createV1Keys = map[string]bool{
		"cpus": true, "host_credentials": true, "mem_mb": true, "name": true,
		"policy": true, "policy_digest": true, "policy_revision": true,
		"profile": true, "stop_at": true,
	}
	workspacePrepareKeys = map[string]bool{
		"boot_id": true, "bundle_bytes": true, "bundle_sha256": true, "commit": true,
	}
	terminalStartKeys = map[string]bool{
		"auth": true, "boot_id": true, "cols": true, "generation": true,
		"rows": true, "session": true, "start": true, "workspace": true,
	}
	terminalEndKeys = map[string]bool{"boot_id": true, "generation": true, "session": true}
)

// CheckManagedV1 verifies a version 1 managed host command the Control Room
// signed with the key this host pinned at enrollment, and returns it. It makes
// the checks of CheckManaged, in the same order and with the same
// RefusalErrors:
//
//	bad_signature   the signature over the bytes as received
//	wrong_type      the type is version 1 of the managed host command
//	malformed       one canonical, strict object, every field present and
//	                shaped, and the args the exact key set of the kind
//	wrong_connector the connector is this host's
//	not_yet_valid   issued_at is no later than now plus CommandSkew
//	bad_lifetime    not_after is after issued_at
//
// Like CheckManaged, it does not refuse a command whose not_after has passed
// and it keeps no nonce. The Control Room sends the same bytes again when an
// answer is lost, and a refusal here would leave the host unable to answer for
// a command it already ran. The caller looks the command up in its own record
// first, and judges only a command it has no record of by Expired. The same
// holds for a stop_at that has passed: it is held to issued_at, never to now.
// The statement is never re-encoded before the signature is checked.
func CheckManagedV1(statement, signature []byte, pub *compsig.PublicKey, expect ManagedExpect, now time.Time) (ManagedCommandV1, error) {
	if err := verifyManaged(statement, signature, pub, ManagedCommandV1Type); err != nil {
		return ManagedCommandV1{}, err
	}
	head, args, ok := parseManagedHead(statement)
	if !ok {
		return ManagedCommandV1{}, ErrManagedMalformed
	}
	cmd, ok := parseManagedV1(head, args)
	if !ok {
		return ManagedCommandV1{}, ErrManagedMalformed
	}
	if err := head.checkExpect(expect, now); err != nil {
		return ManagedCommandV1{}, err
	}
	return cmd, nil
}

// parseManagedV1 reads the args of the kind head names and checks every shape
// rule on them.
func parseManagedV1(head ManagedCommand, args json.RawMessage) (ManagedCommandV1, bool) {
	c := ManagedCommandV1{
		Command:    head.Command,
		Connector:  head.Connector,
		Invocation: head.Invocation,
		Kind:       head.Kind,
		Sandbox:    head.Sandbox,
		SandboxRef: head.SandboxRef,
		Nonce:      head.Nonce,
		IssuedAt:   head.IssuedAt,
		NotAfter:   head.NotAfter,
	}
	var ok bool
	switch c.Kind {
	case ManagedCreate:
		c.Create, ok = parseCreateArgsV1(args, c.IssuedAt)
		ok = ok && c.SandboxRef == c.Create.Profile+"@"+c.Create.Name
	case ManagedWorkspacePrepare:
		c.WorkspacePrepare, ok = parseWorkspacePrepareArgs(args)
	case ManagedTerminalStart:
		c.TerminalStart, ok = parseTerminalStartArgs(args)
	case ManagedTerminalEnd:
		c.TerminalEnd, ok = parseTerminalEndArgs(args)
	}
	return c, ok
}

// exactArgs decodes args that must hold every key of keys and no other.
func exactArgs(raw json.RawMessage, keys map[string]bool) (map[string]json.RawMessage, bool) {
	m, err := strictObject(raw, keys)
	return m, err == nil && len(m) == len(keys)
}

// parseCreateArgsV1 reads the nine keys of a version 1 create.
func parseCreateArgsV1(raw json.RawMessage, issuedAt time.Time) (*ManagedCreateArgsV1, bool) {
	m, ok := exactArgs(raw, createV1Keys)
	if !ok {
		return nil, false
	}
	size, ok1 := parseCreateSize(m)
	policy, ok2 := parsePolicy(m)
	credentials, ok3 := jsonString(m["host_credentials"])
	stop, ok4 := jsonString(m["stop_at"])
	stopAt, ok5 := parseWholeSecondUTC(stop)
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || credentials != ManagedHostCredentialsNone ||
		!stopAt.After(issuedAt) || stopAt.Sub(issuedAt) > ManagedMaxStopAfter {
		return nil, false
	}
	return &ManagedCreateArgsV1{
		Name:            size.Name,
		Profile:         size.Profile,
		CPUs:            size.CPUs,
		MemMB:           size.MemMB,
		Policy:          *policy,
		HostCredentials: credentials,
		StopAt:          stopAt,
	}, true
}

// parseWorkspacePrepareArgs reads the four keys of a workspace_prepare.
func parseWorkspacePrepareArgs(raw json.RawMessage) (*ManagedWorkspacePrepareArgs, bool) {
	m, ok := exactArgs(raw, workspacePrepareKeys)
	boot, ok1 := jsonString(m["boot_id"])
	commit, ok2 := jsonString(m["commit"])
	digest, ok3 := jsonString(m["bundle_sha256"])
	size, ok4 := intUpTo(m["bundle_bytes"], ManagedMaxBundleBytes)
	if !ok || !ok1 || !ok2 || !ok3 || !ok4 || !validBootID(boot) || !validCommit(commit) ||
		len(digest) != 64 || !isHex(digest) {
		return nil, false
	}
	return &ManagedWorkspacePrepareArgs{BootID: boot, Commit: commit, BundleSHA256: digest, BundleBytes: size}, true
}

// parseTerminalStartArgs reads the eight keys of a terminal_start.
func parseTerminalStartArgs(raw json.RawMessage) (*ManagedTerminalStartArgs, bool) {
	m, ok := exactArgs(raw, terminalStartKeys)
	boot, ok1 := jsonString(m["boot_id"])
	session, ok2 := jsonString(m["session"])
	start, ok3 := jsonString(m["start"])
	generation, ok4 := intUpTo(m["generation"], ManagedMaxGeneration)
	cols, ok5 := intUpTo(m["cols"], ManagedMaxTerminalSize)
	rows, ok6 := intUpTo(m["rows"], ManagedMaxTerminalSize)
	workspace, ok7 := jsonString(m["workspace"])
	auth, ok8 := jsonString(m["auth"])
	if !ok || !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 ||
		!validBootID(boot) || !validUUID(session) || !validUUID(start) ||
		(workspace != ManagedWorkspaceEmpty && !validCommit(workspace)) ||
		(auth != ManagedAuthNone && auth != ManagedAuthNative) {
		return nil, false
	}
	return &ManagedTerminalStartArgs{
		BootID:     boot,
		Session:    session,
		Start:      start,
		Generation: generation,
		Cols:       cols,
		Rows:       rows,
		Workspace:  workspace,
		Auth:       auth,
	}, true
}

// parseTerminalEndArgs reads the three keys of a terminal_end.
func parseTerminalEndArgs(raw json.RawMessage) (*ManagedTerminalEndArgs, bool) {
	m, ok := exactArgs(raw, terminalEndKeys)
	boot, ok1 := jsonString(m["boot_id"])
	session, ok2 := jsonString(m["session"])
	generation, ok3 := intUpTo(m["generation"], ManagedMaxGeneration)
	if !ok || !ok1 || !ok2 || !ok3 || !validBootID(boot) || !validUUID(session) {
		return nil, false
	}
	return &ManagedTerminalEndArgs{BootID: boot, Session: session, Generation: generation}, true
}

// intUpTo reads a JSON integer from 1 to limit, as strictly as positiveInt.
func intUpTo(raw json.RawMessage, limit int64) (int64, bool) {
	n, ok := positiveInt(raw)
	return n, ok && n <= limit
}

// validBootID reports whether s is 32 lower-case hex characters.
func validBootID(s string) bool { return len(s) == 32 && isHex(s) }

// validCommit reports whether s is a full commit id, SHA-1 or SHA-256, in
// lower-case hex. An abbreviated id could come to name a second commit.
func validCommit(s string) bool { return (len(s) == 40 || len(s) == 64) && isHex(s) }
