// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// ManagedCommandType is the value of the type field of a managed host command,
// the statement the Control Room hands a host enrolled with a one-time token.
const ManagedCommandType = "brig.managed-host-command/v0"

// The kinds of a managed host command. A kill or revoke_credentials for the
// same host is not one of them: it still arrives as a CommandType statement
// and goes through Check.
const (
	ManagedCreate = "create"
	ManagedExec   = "exec"
	ManagedStop   = "stop"
	ManagedRemove = "remove"
)

// The refusals of CheckManaged, in the order CheckManaged makes them.
var (
	ErrManagedBadSignature = refusal("bad_signature", "the managed command signature does not verify")
	ErrManagedWrongType    = refusal("wrong_type", "the statement is not a managed host command")
	ErrManagedMalformed    = refusal("malformed", "the managed command statement is malformed")
	ErrManagedWrongConn    = refusal("wrong_connector", "the managed command is for another connector")
	ErrManagedNotYetValid  = refusal("not_yet_valid", "the managed command was issued too far ahead of this clock")
	ErrManagedBadLifetime  = refusal("bad_lifetime", "the managed command ends before it is issued")
)

// ManagedExpect is what the host knows a managed command must match.
type ManagedExpect struct {
	Connector string
}

// ManagedCommand is a verified managed host command. CheckManaged returns it
// with every field set. Create is set only for a create and Exec only for an
// exec; a stop or a remove carries no argument beyond SandboxRef, so both are
// nil for them.
type ManagedCommand struct {
	Command    string
	Connector  string
	Invocation string
	Kind       string
	// Sandbox and SandboxRef always agree, but SandboxRef alone identifies
	// the sandbox: profiles hold dashes, so a@b-c and a-b@c are both
	// brig-a-b-c. A caller compares SandboxRef with the one it recorded at
	// the create before it acts on an existing sandbox.
	Sandbox    string
	SandboxRef string
	Nonce      string
	IssuedAt   time.Time
	NotAfter   time.Time

	Create *ManagedCreateArgs
	Exec   *ManagedExecArgs
}

// ManagedCreateArgs are the arguments of a create.
type ManagedCreateArgs struct {
	Name    string
	Profile string
	CPUs    int64
	MemMB   int64
	// Policy is nil when the sandbox is created without a policy.
	Policy *ManagedPolicy
}

// ManagedPolicy is the policy a create names: all three parts, or none.
type ManagedPolicy struct {
	Ref      string // "policy:" and a slug
	Digest   string // 64 lower-case hex characters
	Revision int64  // 1 to math.MaxInt32
}

// ManagedExecArgs are the arguments of an exec. Exactly one of Argv and
// Script is set, each already decoded from base64.
type ManagedExecArgs struct {
	TimeoutSeconds int64
	Argv           []string
	Script         []byte
}

// Expired reports whether now is at or after not_after. CheckManaged does not
// judge expiry itself; see its comment for why.
func (c ManagedCommand) Expired(now time.Time) bool { return !now.Before(c.NotAfter) }

var managedKeys = map[string]bool{
	"args": true, "command": true, "connector": true, "invocation": true,
	"issued_at": true, "kind": true, "nonce": true, "not_after": true,
	"sandbox": true, "sandbox_ref": true, "type": true,
}

var (
	createKeys = map[string]bool{
		"cpus": true, "mem_mb": true, "name": true, "profile": true,
		"policy": true, "policy_digest": true, "policy_revision": true,
	}
	// An exec that carries environment digests is a later addition with a key
	// set of its own; today those keys are unknown here and so refused.
	execKeys = map[string]bool{"timeout_s": true, "argv_b64": true, "script_b64": true}
	refKeys  = map[string]bool{"ref": true}
)

// CheckManaged verifies a managed host command the Control Room signed with the
// key this host pinned at enrollment, and returns it. It checks, in this
// order, each failure its own RefusalError:
//
//	bad_signature   the signature over the bytes as received
//	wrong_type      the type is a managed host command
//	malformed       one canonical, strict object, every field present and
//	                shaped, and the args the exact key set of the kind
//	wrong_connector the connector is this host's
//	not_yet_valid   issued_at is no later than now plus CommandSkew
//	bad_lifetime    not_after is after issued_at
//
// It does not refuse a command whose not_after has passed and it keeps no
// nonce. When an answer is lost, the Control Room sends the same statement
// bytes again on a later poll, so a refusal here would leave the host unable to
// answer for a command it already ran. The caller looks the command up in its
// own record first, and that record is the replay guard; only a command it has
// no record of is judged by Expired. The statement names no machine and has no
// lifetime cap, unlike a CommandType statement: the connector, enrolled once
// with a one-time token, is what binds it to this host. The statement is never
// re-encoded before the signature is checked.
func CheckManaged(statement, signature []byte, pub *compsig.PublicKey, expect ManagedExpect, now time.Time) (ManagedCommand, error) {
	if pub == nil || !pub.Verify(statement, signature) {
		return ManagedCommand{}, ErrManagedBadSignature
	}
	// The type is read before the strict decode, so a host command offered as a
	// managed one is refused by its type, not by its differing key set.
	switch typ, ok := peekType(statement); {
	case !ok:
		return ManagedCommand{}, ErrManagedMalformed
	case typ != ManagedCommandType:
		return ManagedCommand{}, ErrManagedWrongType
	}
	cmd, ok := parseManaged(statement)
	switch {
	case !ok:
		return ManagedCommand{}, ErrManagedMalformed
	case cmd.Connector != expect.Connector:
		return ManagedCommand{}, ErrManagedWrongConn
	case cmd.IssuedAt.After(now.Add(CommandSkew)):
		return ManagedCommand{}, ErrManagedNotYetValid
	case !cmd.NotAfter.After(cmd.IssuedAt):
		return ManagedCommand{}, ErrManagedBadLifetime
	}
	return cmd, nil
}

// parseManaged decodes a managed command and checks every shape rule.
func parseManaged(statement []byte) (ManagedCommand, bool) {
	m, err := strictObject(statement, managedKeys)
	if err != nil || len(m) != len(managedKeys) || !canonicalJSON(statement) {
		return ManagedCommand{}, false
	}
	ok := true
	str := func(key string) string {
		s, good := jsonString(m[key])
		ok = ok && good
		return s
	}
	c := ManagedCommand{
		Command:    str("command"),
		Connector:  str("connector"),
		Invocation: str("invocation"),
		Kind:       str("kind"),
		Sandbox:    str("sandbox"),
		SandboxRef: str("sandbox_ref"),
		Nonce:      str("nonce"),
	}
	issuedAt, ok1 := parseWholeSecondUTC(str("issued_at"))
	notAfter, ok2 := parseWholeSecondUTC(str("not_after"))
	if !ok || !ok1 || !ok2 || !validUUID(c.Command) || !validUUID(c.Connector) ||
		!validUUID(c.Invocation) || len(c.Nonce) != 32 || !validNonce(c.Nonce) ||
		c.Sandbox == "" || c.SandboxRef == "" {
		return ManagedCommand{}, false
	}
	c.IssuedAt, c.NotAfter = issuedAt, notAfter
	switch c.Kind {
	case ManagedCreate:
		c.Create, ok = parseCreateArgs(m["args"])
		ok = ok && c.SandboxRef == c.Create.Profile+"@"+c.Create.Name
	case ManagedExec:
		c.Exec, ok = parseExecArgs(m["args"])
	case ManagedStop, ManagedRemove:
		ok = validRefArgs(m["args"], c.SandboxRef)
	default:
		ok = false
	}
	// The statement names the sandbox twice. Names that disagreed would have
	// the host act on one sandbox and answer for another.
	profile, name, _ := strings.Cut(c.SandboxRef, "@")
	// Neither rule takes a second @, a slash or a NUL: the host names a VM and a
	// directory after the two halves.
	return c, ok && isProfileName(profile) && isSlug(name) &&
		c.Sandbox == "brig-"+profile+"-"+name
}

// isProfileName reports whether s is a name brig loads a profile under:
// lower-case letters and digits, and after the first character dots, dashes
// and underscores. This rule and isSlug are written out because this package
// imports only the standard library and compsig.
func isProfileName(s string) bool {
	return isLabelChars(s) && !strings.ContainsRune("._-", rune(s[0]))
}

// isSlug reports whether s is its own session.Slug, the rule brig run holds a
// session label to: no two dashes together, and no dash or dot at either end.
func isSlug(s string) bool {
	return isLabelChars(s) && !strings.Contains(s, "--") && strings.Trim(s, "-.") == s
}

// isLabelChars reports whether s holds only lower-case letters, digits, dots,
// dashes and underscores, and at least one of them.
func isLabelChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return s != ""
}

// parseCreateArgs reads the four keys of a create, and the policy triple when
// any part of it is there: a create names a whole policy or none.
func parseCreateArgs(raw json.RawMessage) (*ManagedCreateArgs, bool) {
	m, err := strictObject(raw, createKeys)
	name, ok1 := jsonString(m["name"])
	profile, ok2 := jsonString(m["profile"])
	cpus, ok3 := positiveInt(m["cpus"])
	mem, ok4 := positiveInt(m["mem_mb"])
	if err != nil || !ok1 || !ok2 || !ok3 || !ok4 || name == "" || profile == "" {
		return nil, false
	}
	a := &ManagedCreateArgs{Name: name, Profile: profile, CPUs: cpus, MemMB: mem}
	switch len(m) {
	case 4:
		return a, true
	case len(createKeys):
		ref, ok1 := jsonString(m["policy"])
		digest, ok2 := jsonString(m["policy_digest"])
		rev, ok3 := positiveInt(m["policy_revision"])
		slug, ok4 := strings.CutPrefix(ref, "policy:")
		if !ok1 || !ok2 || !ok3 || !ok4 || !validSlug(slug) || len(digest) != 64 ||
			!isHex(digest) {
			return nil, false
		}
		a.Policy = &ManagedPolicy{Ref: ref, Digest: digest, Revision: rev}
		return a, true
	}
	return nil, false
}

// parseExecArgs reads timeout_s and exactly one of argv_b64 and script_b64.
func parseExecArgs(raw json.RawMessage) (*ManagedExecArgs, bool) {
	m, err := strictObject(raw, execKeys)
	timeout, ok := positiveInt(m["timeout_s"])
	if err != nil || !ok || len(m) != 2 {
		return nil, false
	}
	a := &ManagedExecArgs{TimeoutSeconds: timeout}
	if argv, has := m["argv_b64"]; has {
		var elems []json.RawMessage
		if !bytes.HasPrefix(argv, []byte("[")) || json.Unmarshal(argv, &elems) != nil || len(elems) == 0 {
			return nil, false
		}
		for _, e := range elems {
			s, ok := jsonString(e)
			b, err := base64.StdEncoding.Strict().DecodeString(s)
			if !ok || err != nil {
				return nil, false
			}
			a.Argv = append(a.Argv, string(b))
		}
		// No process can be started with either, so the refusal comes here
		// and not from the runtime.
		if a.Argv[0] == "" || slices.ContainsFunc(a.Argv, func(w string) bool { return strings.ContainsRune(w, 0) }) {
			return nil, false
		}
		return a, true
	}
	s, ok := jsonString(m["script_b64"])
	script, err := base64.StdEncoding.Strict().DecodeString(s)
	if !ok || err != nil || len(script) == 0 {
		return nil, false
	}
	a.Script = script
	return a, true
}

// validRefArgs reports whether the args of a stop or a remove are ref alone,
// naming the sandbox the statement names.
func validRefArgs(raw json.RawMessage, sandboxRef string) bool {
	m, err := strictObject(raw, refKeys)
	ref, ok := jsonString(m["ref"])
	return err == nil && ok && ref == sandboxRef
}

// canonicalJSON reports whether data is the one spelling the Control Room
// signs: printable ASCII, keys sorted, no insignificant whitespace and no
// escape a character does not need. It re-encodes only to compare, after the
// signature was checked over data as received, so two spellings of one
// statement cannot both verify.
func canonicalJSON(data []byte) bool {
	for _, c := range data {
		if c < 0x20 || c > 0x7e {
			return false
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var v any
	if dec.Decode(&v) != nil {
		return false
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if enc.Encode(v) != nil {
		return false
	}
	return bytes.Equal(bytes.TrimSuffix(buf.Bytes(), []byte("\n")), data)
}

// jsonString reads a JSON string value. Unlike json.Unmarshal into a string,
// it refuses null, which would otherwise read as "".
func jsonString(raw json.RawMessage) (string, bool) {
	var s string
	if !bytes.HasPrefix(raw, []byte(`"`)) || json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	return s, true
}

// positiveInt reads a JSON integer from 1 to math.MaxInt32, written with no
// sign, fraction or exponent. The bound keeps a caller that turns timeout_s
// into a time.Duration, or mem_mb into bytes, from overflowing.
func positiveInt(raw json.RawMessage) (int64, bool) {
	if len(raw) == 0 || raw[0] < '1' || raw[0] > '9' {
		return 0, false
	}
	n, err := strconv.ParseInt(string(raw), 10, 64)
	return n, err == nil && n <= math.MaxInt32
}

// validUUID reports whether s is a UUID in canonical lower-case text and not
// the nil UUID.
func validUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if !isHex(s[i : i+1]) {
			return false
		}
	}
	return true
}

// validSlug reports whether s is non-empty lower-case letters, digits and
// hyphens.
func validSlug(s string) bool {
	for i := 0; i < len(s); i++ {
		if c := s[i]; c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9') {
			return false
		}
	}
	return s != ""
}
