// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// CommandType is the value of the type field of a command statement.
const CommandType = "brig.host-command/v0"

const (
	// OpKill ends a sandbox.
	OpKill = "kill"
	// OpRevokeCredentials withdraws a sandbox's credentials.
	OpRevokeCredentials = "revoke_credentials"
)

// The command's clock rules. A command is for the near term: it may be issued a
// little ahead of this host's clock, and it may not live long.
const (
	// CommandSkew is how far ahead of this host's clock a command may be issued.
	CommandSkew = 60 * time.Second
	// CommandMaxLifetime bounds expires_at minus issued_at. A command that could
	// be acted on long after it was issued is a replay waiting to happen.
	CommandMaxLifetime = 5 * time.Minute
)

// The refusals of Check, in the order Check makes them.
var (
	ErrCmdBadSignature    = refusal("bad_signature", "the command signature does not verify")
	ErrCmdMalformed       = refusal("malformed", "the command statement is malformed")
	ErrCmdWrongType       = refusal("wrong_type", "the statement is not a host command")
	ErrCmdWrongConn       = refusal("wrong_connector", "the command is for another connector")
	ErrCmdWrongMachine    = refusal("wrong_machine", "the command is for another machine")
	ErrCmdUnknownOp       = refusal("unknown_op", "the command op is not one this host runs")
	ErrCmdNotYetValid     = refusal("not_yet_valid", "the command was issued too far ahead of this clock")
	ErrCmdExpired         = refusal("expired", "the command has expired")
	ErrCmdLifetimeTooLong = refusal("lifetime_too_long", "the command may be acted on for too long")
	ErrCmdBadNonce        = refusal("bad_nonce", "the command nonce is not well formed")
	ErrCmdReplayed        = refusal("replayed", "the command nonce was already acted on")
)

// Command is a verified command statement. Check returns it with every field
// set but BootID, which is empty when the deployment does not know the boot.
type Command struct {
	Connector string
	MachineID string
	Sandbox   string
	BootID    string
	Op        string
	IssuedBy  string
	IssuedAt  time.Time
	ExpiresAt time.Time
	Nonce     string
	// CommandIssuedAt is when the command was first issued. A deployment that
	// delivers a command again signs it afresh, with a new issued_at, nonce
	// and expiry, but this stays the same, so it alone says how old the
	// command is.
	CommandIssuedAt time.Time
}

// commandStatement is the signed JSON. The keys are exactly these; strictObject
// refuses any other.
type commandStatement struct {
	Type      string `json:"type"`
	Connector string `json:"connector"`
	MachineID string `json:"machine_id"`
	Sandbox   string `json:"sandbox"`
	BootID    string `json:"boot_id"`
	Op        string `json:"op"`
	IssuedBy  string `json:"issued_by"`
	IssuedAt  string `json:"issued_at"`
	ExpiresAt string `json:"expires_at"`
	Nonce     string `json:"nonce"`
	// CommandIssuedAt is RFC 3339 UTC to the whole second.
	CommandIssuedAt string `json:"command_issued_at"`
}

var commandKeys = map[string]bool{
	"type": true, "connector": true, "machine_id": true, "sandbox": true,
	"boot_id": true, "op": true, "issued_by": true, "issued_at": true,
	"expires_at": true, "nonce": true, "command_issued_at": true,
}

// CommandExpect is what the host knows a command must match: its connector and
// its machine.
type CommandExpect struct {
	Connector string
	MachineID string
}

// Check verifies a command statement the deployment signed with the key this
// host pinned at enrollment, and returns it. It checks, in this order, each
// failure its own RefusalError:
//
//	bad_signature     the signature over the bytes as received
//	wrong_type        the type is a command
//	malformed         one strict command object, every field present and shaped,
//	                  and command_issued_at no later than issued_at
//	wrong_connector   the connector is this host's
//	wrong_machine     the machine is this host's
//	unknown_op        the op is kill or revoke_credentials
//	not_yet_valid     issued_at is no later than now plus the skew
//	expired           expires_at is after now
//	lifetime_too_long expires_at minus issued_at is no more than the max
//	bad_nonce         the nonce is 16 to 64 of [A-Za-z0-9_-]
//	replayed          the nonce was not acted on before
//
// On success it records the nonce in seen until expires_at, so a later replay
// is refused. The statement is never re-encoded before the signature is
// checked.
func Check(statement, signature []byte, pub *compsig.PublicKey, expect CommandExpect, now time.Time, seen NonceStore) (Command, error) {
	if pub == nil || !pub.Verify(statement, signature) {
		return Command{}, ErrCmdBadSignature
	}
	// The type is read before the strict decode, so a batch statement offered as
	// a command is refused by its type, not by its differing key set.
	switch typ, ok := peekType(statement); {
	case !ok:
		return Command{}, ErrCmdMalformed
	case typ != CommandType:
		return Command{}, ErrCmdWrongType
	}

	var st commandStatement
	if !decodeStrict(statement, commandKeys, &st) {
		return Command{}, ErrCmdMalformed
	}
	issuedAt, ok1 := parseRFC3339(st.IssuedAt)
	expiresAt, ok2 := parseRFC3339(st.ExpiresAt)
	// boot_id may be empty: the deployment knows a boot only when the host
	// reported one, and Brig records none, so it sends "" for every command.
	// Refusing it refused every real command. The agent's boot check compares
	// times instead.
	if !ok1 || !ok2 || st.Sandbox == "" || st.IssuedBy == "" ||
		st.Connector == "" || st.MachineID == "" {
		return Command{}, ErrCmdMalformed
	}
	// A command is first issued before any signing of it, so a
	// command_issued_at after issued_at is a statement no deployment makes.
	commandIssuedAt, ok := parseWholeSecondUTC(st.CommandIssuedAt)
	if !ok || commandIssuedAt.After(issuedAt) {
		return Command{}, ErrCmdMalformed
	}

	switch {
	case st.Connector != expect.Connector:
		return Command{}, ErrCmdWrongConn
	case st.MachineID != expect.MachineID:
		return Command{}, ErrCmdWrongMachine
	case st.Op != OpKill && st.Op != OpRevokeCredentials:
		return Command{}, ErrCmdUnknownOp
	case issuedAt.After(now.Add(CommandSkew)):
		return Command{}, ErrCmdNotYetValid
	case !expiresAt.After(now):
		return Command{}, ErrCmdExpired
	case expiresAt.Sub(issuedAt) > CommandMaxLifetime:
		return Command{}, ErrCmdLifetimeTooLong
	case !validNonce(st.Nonce):
		return Command{}, ErrCmdBadNonce
	case seen != nil && seen.Seen(st.Nonce):
		return Command{}, ErrCmdReplayed
	}
	if seen != nil {
		if err := seen.Remember(st.Nonce, expiresAt); err != nil {
			return Command{}, err
		}
	}
	return Command{
		Connector: st.Connector,
		MachineID: st.MachineID,
		Sandbox:   st.Sandbox,
		BootID:    st.BootID,
		Op:        st.Op,
		IssuedBy:  st.IssuedBy,
		IssuedAt:  issuedAt.UTC(),
		ExpiresAt: expiresAt.UTC(),
		Nonce:     st.Nonce,

		CommandIssuedAt: commandIssuedAt,
	}, nil
}

// validNonce reports whether s is 16 to 64 characters of the unreserved
// URL-safe alphabet, the shape a deployment's nonce takes.
func validNonce(s string) bool {
	if len(s) < 16 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '-':
		default:
			return false
		}
	}
	return true
}

// parseRFC3339 parses an RFC 3339 time, refusing an empty or invalid string.
// It is the one time parser of the statements; parseWholeSecondUTC narrows it.
func parseRFC3339(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}
