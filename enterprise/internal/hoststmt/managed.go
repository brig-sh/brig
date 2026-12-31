// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	// WorkspacePrepare, TerminalStart and TerminalEnd are the args of three kinds
	// that only version 1 has. See ManagedCommandV1.Managed.
	WorkspacePrepare *ManagedWorkspacePrepareArgs
	TerminalStart    *ManagedTerminalStartArgs
	TerminalEnd      *ManagedTerminalEndArgs
}

// ManagedCreateArgs are the arguments of a create.
type ManagedCreateArgs struct {
	Name    string
	Profile string
	CPUs    int64
	MemMB   int64
	// Policy is nil when the sandbox is created without a policy.
	Policy *ManagedPolicy
	// V1 is the args of a version 1 create, and nil for a version 0 one. See
	// ManagedCommandV1.Managed.
	V1 *ManagedCreateArgsV1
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
	// Env and EnvSalt are set together, and only for an Argv exec that hands
	// the command environment values; both are nil otherwise. Env is in
	// statement order, which is sorted by name. EnvSalt is decoded.
	Env     []ManagedEnvVar
	EnvSalt []byte
}

// ManagedEnvVar is one environment value an exec names. The statement never
// carries the value itself, only its digest: the HMAC-SHA-256 of the value's
// bytes keyed by EnvSalt. The salt is in the same statement, so whoever holds
// the statement can test guesses at a value offline: the digest hides only a
// value too random to guess, such as a token, and not one like a region name.
// The salt stops precomputed tables and stops one value being matched across
// statements. Keep a statement with env as private as the values.
type ManagedEnvVar struct {
	Name   string
	Digest string // 64 lower-case hex characters
}

// CheckEnv reports whether values are exactly the environment the exec
// signed: the same names, none missing and none extra, and each value's
// HMAC-SHA-256 under EnvSalt equal to the signed digest. An exec with no Env
// accepts only no values. An error may name a variable but never holds a
// value, so it is safe to log.
func (a ManagedExecArgs) CheckEnv(values map[string]string) error {
	for _, v := range a.Env {
		value, ok := values[v.Name]
		if !ok {
			return fmt.Errorf("the environment variable %q the exec signed is missing", v.Name)
		}
		want, err := hex.DecodeString(v.Digest)
		mac := hmac.New(sha256.New, a.EnvSalt)
		mac.Write([]byte(value))
		if err != nil || !hmac.Equal(mac.Sum(nil), want) {
			return fmt.Errorf("the environment variable %q does not match the value the exec signed", v.Name)
		}
	}
	if len(values) == len(a.Env) {
		return nil
	}
	// Every signed name is present, so some name is extra. The first in
	// sorted order is named, so the error is the same on every call.
	var extra []string
	for name := range values {
		if !slices.ContainsFunc(a.Env, func(v ManagedEnvVar) bool { return v.Name == name }) {
			extra = append(extra, name)
		}
	}
	slices.Sort(extra)
	return fmt.Errorf("the environment variable %q is not one the exec signed", extra[0])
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
	// An exec signs timeout_s and one of argv_b64 and script_b64. An argv_b64
	// exec that hands the command environment values also signs env and
	// env_salt, both or neither; a script_b64 exec never does.
	execKeys = map[string]bool{
		"timeout_s": true, "argv_b64": true, "script_b64": true,
		"env": true, "env_salt": true,
	}
	envEntryKeys = map[string]bool{"digest": true, "name": true}
	refKeys      = map[string]bool{"ref": true}
)

// The bounds of an exec's env. The salt is a fixed 16 bytes, the length the
// Control Room makes it, so a short salt cannot weaken the digests.
const (
	maxManagedEnv   = 32
	managedSaltSize = 16
	maxEnvNameLen   = 128
)

// CheckManaged verifies a managed host command the Control Room signed with the
// key this host pinned at enrollment, and returns it. It checks, in this
// order, each failure its own RefusalError:
//
//	bad_signature   the signature over the bytes as received
//	wrong_type      the type is a managed host command
//	malformed       one canonical, strict object, every field present and
//	                shaped, and the args the exact key set of the kind; an
//	                exec's env and env_salt come together, on argv_b64 only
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
	if err := verifyManaged(statement, signature, pub, ManagedCommandType); err != nil {
		return ManagedCommand{}, err
	}
	cmd, ok := parseManaged(statement)
	if !ok {
		return ManagedCommand{}, ErrManagedMalformed
	}
	if err := cmd.checkExpect(expect, now); err != nil {
		return ManagedCommand{}, err
	}
	return cmd, nil
}

// verifyManaged makes the checks that come before the strict decode: the
// signature over the bytes as received, then the type.
func verifyManaged(statement, signature []byte, pub *compsig.PublicKey, want string) error {
	if pub == nil || !pub.Verify(statement, signature) {
		return ErrManagedBadSignature
	}
	// The type is read before the strict decode, so a host command offered as a
	// managed one is refused by its type, not by its differing key set.
	switch typ, ok := peekType(statement); {
	case !ok:
		return ErrManagedMalformed
	case typ != want:
		return ErrManagedWrongType
	}
	return nil
}

// checkExpect makes the checks that come after the strict decode: the
// connector, then the two times.
func (c ManagedCommand) checkExpect(expect ManagedExpect, now time.Time) error {
	switch {
	case c.Connector != expect.Connector:
		return ErrManagedWrongConn
	case c.IssuedAt.After(now.Add(CommandSkew)):
		return ErrManagedNotYetValid
	case !c.NotAfter.After(c.IssuedAt):
		return ErrManagedBadLifetime
	}
	return nil
}

// parseManaged decodes a managed command and checks every shape rule.
func parseManaged(statement []byte) (ManagedCommand, bool) {
	c, args, ok := parseManagedHead(statement)
	if !ok {
		return ManagedCommand{}, false
	}
	switch c.Kind {
	case ManagedCreate:
		c.Create, ok = parseCreateArgs(args)
		ok = ok && c.SandboxRef == c.Create.Profile+"@"+c.Create.Name
	case ManagedExec:
		c.Exec, ok = parseExecArgs(args)
	case ManagedStop, ManagedRemove:
		ok = validRefArgs(args, c.SandboxRef)
	default:
		ok = false
	}
	return c, ok
}

// parseManagedHead decodes the keys every managed command has, whatever its
// version, and checks their shape. It returns the args undecoded and does not
// judge the kind: both are for the version to read.
func parseManagedHead(statement []byte) (ManagedCommand, json.RawMessage, bool) {
	m, err := strictObject(statement, managedKeys)
	if err != nil || len(m) != len(managedKeys) || !canonicalJSON(statement) {
		return ManagedCommand{}, nil, false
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
		return ManagedCommand{}, nil, false
	}
	c.IssuedAt, c.NotAfter = issuedAt, notAfter
	// The statement names the sandbox twice. Names that disagreed would have
	// the host act on one sandbox and answer for another.
	profile, name, _ := strings.Cut(c.SandboxRef, "@")
	// Neither rule takes a second @, a slash or a NUL: the host names a VM and a
	// directory after the two halves.
	return c, m["args"], isProfileName(profile) && isSlug(name) &&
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
	if err != nil {
		return nil, false
	}
	a, ok := parseCreateSize(m)
	if !ok {
		return nil, false
	}
	switch len(m) {
	case 4:
		return a, true
	case len(createKeys):
		a.Policy, ok = parsePolicy(m)
		return a, ok
	}
	return nil, false
}

// parseCreateSize reads the four keys every create has: the two names of the
// sandbox and its size.
func parseCreateSize(m map[string]json.RawMessage) (*ManagedCreateArgs, bool) {
	name, ok1 := jsonString(m["name"])
	profile, ok2 := jsonString(m["profile"])
	cpus, ok3 := positiveInt(m["cpus"])
	mem, ok4 := positiveInt(m["mem_mb"])
	if !ok1 || !ok2 || !ok3 || !ok4 || name == "" || profile == "" {
		return nil, false
	}
	return &ManagedCreateArgs{Name: name, Profile: profile, CPUs: cpus, MemMB: mem}, true
}

// parsePolicy reads the policy triple of a create.
func parsePolicy(m map[string]json.RawMessage) (*ManagedPolicy, bool) {
	ref, ok1 := jsonString(m["policy"])
	digest, ok2 := jsonString(m["policy_digest"])
	rev, ok3 := positiveInt(m["policy_revision"])
	slug, ok4 := strings.CutPrefix(ref, "policy:")
	if !ok1 || !ok2 || !ok3 || !ok4 || !validSlug(slug) || len(digest) != 64 ||
		!isHex(digest) {
		return nil, false
	}
	return &ManagedPolicy{Ref: ref, Digest: digest, Revision: rev}, true
}

// parseExecArgs reads timeout_s, exactly one of argv_b64 and script_b64,
// and for an argv_b64 exec env and env_salt when both are there.
func parseExecArgs(raw json.RawMessage) (*ManagedExecArgs, bool) {
	m, err := strictObject(raw, execKeys)
	timeout, ok := positiveInt(m["timeout_s"])
	_, hasEnv := m["env"]
	_, hasSalt := m["env_salt"]
	want := 2
	if hasEnv {
		want = 4
	}
	if err != nil || !ok || hasEnv != hasSalt || len(m) != want {
		return nil, false
	}
	a := &ManagedExecArgs{TimeoutSeconds: timeout}
	if hasEnv {
		// A script reads its environment in ways the host cannot see, and
		// the Control Room never signs env for one.
		if _, has := m["argv_b64"]; !has {
			return nil, false
		}
		if a.Env, a.EnvSalt, ok = parseExecEnv(m["env"], m["env_salt"]); !ok {
			return nil, false
		}
	}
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

// parseExecEnv reads env, 1 to maxManagedEnv entries of exactly digest and
// name, sorted by name with none repeated, and env_salt, managedSaltSize
// bytes in padded standard base64.
func parseExecEnv(rawEnv, rawSalt json.RawMessage) ([]ManagedEnvVar, []byte, bool) {
	s, ok := jsonString(rawSalt)
	salt, err := base64.StdEncoding.Strict().DecodeString(s)
	if !ok || err != nil || len(salt) != managedSaltSize {
		return nil, nil, false
	}
	var elems []json.RawMessage
	if !bytes.HasPrefix(rawEnv, []byte("[")) || json.Unmarshal(rawEnv, &elems) != nil ||
		len(elems) == 0 || len(elems) > maxManagedEnv {
		return nil, nil, false
	}
	env := make([]ManagedEnvVar, 0, len(elems))
	for _, e := range elems {
		m, err := strictObject(e, envEntryKeys)
		name, ok1 := jsonString(m["name"])
		digest, ok2 := jsonString(m["digest"])
		if err != nil || len(m) != len(envEntryKeys) || !ok1 || !ok2 ||
			!validEnvName(name) || len(digest) != 64 || !isHex(digest) {
			return nil, nil, false
		}
		// Strictly ascending: one order to sign, and no name given twice
		// with two digests the host would have to choose between.
		if len(env) > 0 && name <= env[len(env)-1].Name {
			return nil, nil, false
		}
		env = append(env, ManagedEnvVar{Name: name, Digest: digest})
	}
	return env, salt, true
}

// validEnvName reports whether s is a portable environment variable name: a
// letter or underscore, then letters, digits and underscores, maxEnvNameLen
// characters at most.
func validEnvName(s string) bool {
	if s == "" || len(s) > maxEnvNameLen || (s[0] >= '0' && s[0] <= '9') {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != '_' && (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') {
			return false
		}
	}
	return true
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
