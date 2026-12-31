// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"encoding/base64"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
)

// The type fields of the statements of a terminal.
const (
	// TerminalGrantType is a grant: one person may attach to one session of
	// this host, for a minute at most. The deployment signs it, the host
	// checks it.
	TerminalGrantType = "brig.terminal-attach-grant/v1"
	// TerminalHostConnectType is the first message of the host on its socket.
	// The host signs it, the relay checks it.
	TerminalHostConnectType = "brig.terminal-host-connect/v1"
	// TerminalHostHelloType is the host's half of the key exchange. The host
	// signs it, the browser checks it.
	TerminalHostHelloType = "brig.terminal-host-hello/v1"
)

// The values of role.
const (
	TerminalRoleRead  = "read"
	TerminalRoleWrite = "write"
)

// The bounds of the terminal statements.
const (
	// TerminalGrantMaxLifetime bounds not_after minus issued_at of a grant.
	TerminalGrantMaxLifetime = 60 * time.Second
	// TerminalShareSize is the size of either side's share: 1568 bytes of
	// ML-KEM-1024, a key or a ciphertext, and an uncompressed P-384 point.
	TerminalShareSize = 1568 + 97
	// TerminalMaxInteger bounds epoch and serial. It is the largest integer
	// that every JSON reader holds exactly, a browser's among them: above it
	// two readers of one signed statement could see two epochs.
	TerminalMaxInteger = 1<<53 - 1
)

// The refusals of the terminal statements, in the order the checks are made.
// The word for another type is not the wrong_type of the commands: these words
// also travel to the browser, which knows unsupported_version alone.
var (
	ErrTerminalBadSignature = refusal("bad_signature", "the terminal statement signature does not verify")
	ErrTerminalUnsupported  = refusal("unsupported_version", "the statement is not the terminal statement expected here")
	ErrTerminalMalformed    = refusal("malformed", "the terminal statement is malformed")
)

// TerminalAttachment says which attachment a statement is about. A grant and
// the hello that answers it hold the same one, and so does every renewal of
// the grant. It is comparable for that reason.
type TerminalAttachment struct {
	Connector  string // a UUID
	Sandbox    string // the name of the sandbox, "brig-" and its two halves
	Session    string // a UUID
	BootID     string // 32 lower-case hex characters
	Attachment string // a UUID
	Role       string // TerminalRoleRead or TerminalRoleWrite
	// Epoch orders the writers of a session: 1 to TerminalMaxInteger for a
	// writer, and always 0 for a reader.
	Epoch uint64
}

// TerminalGrant is a verified grant. CheckTerminalGrant returns it with every
// field set.
type TerminalGrant struct {
	TerminalAttachment
	Serial uint64 // 1 in the first grant, one higher in each renewal
	// ClientShare is TerminalShareSize bytes. Only its length was checked:
	// the key exchange finds out if it holds a key and a point.
	ClientShare []byte
	IssuedAt    time.Time
	NotAfter    time.Time // after IssuedAt, by TerminalGrantMaxLifetime at most
}

// TerminalHostConnect is what a host says when it opens the socket of a
// session.
type TerminalHostConnect struct {
	Connector string // a UUID
	Session   string // a UUID
	BootID    string // 32 lower-case hex characters
	// Audience is the host name of the relay in lower case, with no port. It
	// stops one relay from using the statement at another.
	Audience string
	IssuedAt time.Time // signed to the whole second
	// Nonce is 24 fresh random bytes as 32 base64url characters. The relay
	// takes each one once.
	Nonce string
}

// TerminalHostHello is the host's answer to a first grant.
type TerminalHostHello struct {
	TerminalAttachment
	Generation  int64  // 1 to ManagedMaxGeneration
	GrantSHA256 string // 64 lower-case hex characters, over the signed bytes of the grant
	HostShare   []byte // TerminalShareSize bytes
}

var (
	terminalGrantKeys = map[string]bool{
		"attachment": true, "boot_id": true, "client_share": true,
		"connector": true, "epoch": true, "issued_at": true,
		"not_after": true, "role": true, "sandbox": true, "serial": true,
		"session": true, "type": true,
	}
	terminalHostConnectKeys = map[string]bool{
		"audience": true, "boot_id": true, "connector": true,
		"issued_at": true, "nonce": true, "session": true, "type": true,
	}
	terminalHostHelloKeys = map[string]bool{
		"attachment": true, "boot_id": true, "connector": true, "epoch": true,
		"generation": true, "grant_sha256": true, "host_share": true,
		"role": true, "sandbox": true, "session": true, "type": true,
	}
)

// CheckTerminalGrant verifies a grant the deployment signed with the key this
// host pinned at enrollment, and returns it. It checks, in this order, each
// failure its own RefusalError:
//
//	bad_signature       the signature over the bytes as received
//	unsupported_version the type is a version 1 grant
//	malformed           one canonical, strict object, every field present and
//	                    in its bounds
//
// It does not judge if the grant is for this host, session and boot, nor its
// times and its epoch. That takes what the host knows of the session, and is
// the work of CheckFirstGrant and CheckRenewal in package termwire.
func CheckTerminalGrant(statement, signature []byte, pub *compsig.PublicKey) (TerminalGrant, error) {
	return checkTerminal(statement, signature, pub, TerminalGrantType, parseTerminalGrant)
}

// CheckTerminalHostConnect verifies a connect statement as a relay does, with
// the checks of CheckTerminalGrant. A host uses it only to check its own
// output. The audience, the age and the nonce are for the relay to judge.
func CheckTerminalHostConnect(statement, signature []byte, pub *compsig.PublicKey) (TerminalHostConnect, error) {
	return checkTerminal(statement, signature, pub, TerminalHostConnectType, parseTerminalHostConnect)
}

// CheckTerminalHostHello verifies a hello as a browser does, with the checks of
// CheckTerminalGrant. A host uses it only to check its own output. It does not
// compare the hello with a grant.
func CheckTerminalHostHello(statement, signature []byte, pub *compsig.PublicKey) (TerminalHostHello, error) {
	return checkTerminal(statement, signature, pub, TerminalHostHelloType, parseTerminalHostHello)
}

// SignTerminalHostConnect builds the connect statement c and signs it. It
// returns the exact bytes that were signed, and refuses as malformed a value
// that CheckTerminalHostConnect would refuse.
func SignTerminalHostConnect(c TerminalHostConnect, signer Signer) (statement, signature []byte, err error) {
	return signTerminal(terminalHostConnectStatement{
		Audience:  c.Audience,
		BootID:    c.BootID,
		Connector: c.Connector,
		IssuedAt:  c.IssuedAt.UTC().Format(time.RFC3339),
		Nonce:     c.Nonce,
		Session:   c.Session,
		Type:      TerminalHostConnectType,
	}, signer, parseTerminalHostConnect)
}

// SignTerminalHostHello builds the hello h and signs it. It returns the exact
// bytes that were signed, and refuses as malformed a value that
// CheckTerminalHostHello would refuse.
func SignTerminalHostHello(h TerminalHostHello, signer Signer) (statement, signature []byte, err error) {
	return signTerminal(terminalHostHelloStatement{
		Attachment:  h.Attachment,
		BootID:      h.BootID,
		Connector:   h.Connector,
		Epoch:       h.Epoch,
		Generation:  h.Generation,
		GrantSHA256: h.GrantSHA256,
		HostShare:   h.HostShare,
		Role:        h.Role,
		Sandbox:     h.Sandbox,
		Session:     h.Session,
		Type:        TerminalHostHelloType,
	}, signer, parseTerminalHostHello)
}

// terminalHostConnectStatement and terminalHostHelloStatement are the signed
// JSON. The fields are in the order of their keys, because encoding/json
// writes a struct in field order and the canonical form has the keys sorted.
type terminalHostConnectStatement struct {
	Audience  string `json:"audience"`
	BootID    string `json:"boot_id"`
	Connector string `json:"connector"`
	IssuedAt  string `json:"issued_at"`
	Nonce     string `json:"nonce"`
	Session   string `json:"session"`
	Type      string `json:"type"`
}

type terminalHostHelloStatement struct {
	Attachment  string `json:"attachment"`
	BootID      string `json:"boot_id"`
	Connector   string `json:"connector"`
	Epoch       uint64 `json:"epoch"`
	Generation  int64  `json:"generation"`
	GrantSHA256 string `json:"grant_sha256"`
	HostShare   []byte `json:"host_share"`
	Role        string `json:"role"`
	Sandbox     string `json:"sandbox"`
	Session     string `json:"session"`
	Type        string `json:"type"`
}

// checkTerminal makes the checks of every terminal statement in their order.
// Nothing reads the bytes before their signature verifies.
func checkTerminal[T any](statement, signature []byte, pub *compsig.PublicKey, want string, parse func([]byte) (T, bool)) (T, error) {
	var none T
	if pub == nil || !pub.Verify(statement, signature) {
		return none, ErrTerminalBadSignature
	}
	switch typ, ok := terminalType(statement); {
	case !ok:
		return none, ErrTerminalMalformed
	case typ != want:
		return none, ErrTerminalUnsupported
	}
	v, ok := parse(statement)
	if !ok {
		return none, ErrTerminalMalformed
	}
	return v, nil
}

// signTerminal encodes and signs a statement. It holds the bytes to the
// reader's own parse before the key touches them, so there is one set of rules
// and a signed statement that no reader takes cannot exist.
func signTerminal[T any](statement any, signer Signer, parse func([]byte) (T, bool)) ([]byte, []byte, error) {
	b, err := json.Marshal(statement)
	if err != nil {
		return nil, nil, ErrTerminalMalformed
	}
	if _, ok := parse(b); !ok {
		return nil, nil, ErrTerminalMalformed
	}
	sig, err := signer.Sign(b)
	if err != nil {
		return nil, nil, err
	}
	return b, sig, nil
}

// terminalType reads the type of a statement before its strict decode. It is
// narrower than peekType, which the commands use: a type that is missing or is
// not text makes the statement malformed here, and not one of another type.
func terminalType(statement []byte) (string, bool) {
	var m map[string]json.RawMessage
	if json.Unmarshal(statement, &m) != nil {
		return "", false
	}
	return jsonString(m["type"])
}

// terminalObject decodes a statement that holds exactly keys, in its one
// canonical spelling.
func terminalObject(statement []byte, keys map[string]bool) (map[string]json.RawMessage, bool) {
	m, ok := exactArgs(statement, keys)
	return m, ok && canonicalJSON(statement)
}

func parseTerminalGrant(statement []byte) (TerminalGrant, bool) {
	m, ok := terminalObject(statement, terminalGrantKeys)
	if !ok {
		return TerminalGrant{}, false
	}
	at, ok1 := parseTerminalAttachment(m)
	serial, ok2 := uintBetween(m["serial"], 1, TerminalMaxInteger)
	share, ok3 := parseTerminalShare(m["client_share"])
	issuedAt, ok4 := jsonTime(m["issued_at"])
	notAfter, ok5 := jsonTime(m["not_after"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 ||
		!notAfter.After(issuedAt) || notAfter.Sub(issuedAt) > TerminalGrantMaxLifetime {
		return TerminalGrant{}, false
	}
	return TerminalGrant{
		TerminalAttachment: at,
		Serial:             serial,
		ClientShare:        share,
		IssuedAt:           issuedAt,
		NotAfter:           notAfter,
	}, true
}

func parseTerminalHostConnect(statement []byte) (TerminalHostConnect, bool) {
	m, ok := terminalObject(statement, terminalHostConnectKeys)
	if !ok {
		return TerminalHostConnect{}, false
	}
	connector, ok1 := jsonString(m["connector"])
	session, ok2 := jsonString(m["session"])
	boot, ok3 := jsonString(m["boot_id"])
	audience, ok4 := jsonString(m["audience"])
	issuedAt, ok5 := jsonTime(m["issued_at"])
	nonce, ok6 := jsonString(m["nonce"])
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 ||
		!validUUID(connector) || !validUUID(session) || !validBootID(boot) ||
		!validHostName(audience) || len(nonce) != 32 || !validNonce(nonce) {
		return TerminalHostConnect{}, false
	}
	return TerminalHostConnect{
		Connector: connector,
		Session:   session,
		BootID:    boot,
		Audience:  audience,
		IssuedAt:  issuedAt,
		Nonce:     nonce,
	}, true
}

func parseTerminalHostHello(statement []byte) (TerminalHostHello, bool) {
	m, ok := terminalObject(statement, terminalHostHelloKeys)
	if !ok {
		return TerminalHostHello{}, false
	}
	at, ok1 := parseTerminalAttachment(m)
	generation, ok2 := intUpTo(m["generation"], ManagedMaxGeneration)
	digest, ok3 := jsonString(m["grant_sha256"])
	share, ok4 := parseTerminalShare(m["host_share"])
	if !ok1 || !ok2 || !ok3 || !ok4 || len(digest) != 64 || !isHex(digest) {
		return TerminalHostHello{}, false
	}
	return TerminalHostHello{
		TerminalAttachment: at,
		Generation:         generation,
		GrantSHA256:        digest,
		HostShare:          share,
	}, true
}

// parseTerminalAttachment reads the seven keys a grant and a hello share.
func parseTerminalAttachment(m map[string]json.RawMessage) (TerminalAttachment, bool) {
	connector, ok1 := jsonString(m["connector"])
	sandbox, ok2 := jsonString(m["sandbox"])
	session, ok3 := jsonString(m["session"])
	boot, ok4 := jsonString(m["boot_id"])
	attachment, ok5 := jsonString(m["attachment"])
	role, ok6 := jsonString(m["role"])
	epoch, ok7 := uintBetween(m["epoch"], 0, TerminalMaxInteger)
	name, ok8 := strings.CutPrefix(sandbox, "brig-")
	if !ok1 || !ok2 || !ok3 || !ok4 || !ok5 || !ok6 || !ok7 || !ok8 ||
		!validUUID(connector) || !isLabelChars(name) || !validUUID(session) ||
		!validBootID(boot) || !validUUID(attachment) {
		return TerminalAttachment{}, false
	}
	// A reader with an epoch, or a writer without one, would have a place in
	// the order of the writers that its role does not give it.
	if role != TerminalRoleRead && role != TerminalRoleWrite ||
		(role == TerminalRoleWrite) != (epoch > 0) {
		return TerminalAttachment{}, false
	}
	return TerminalAttachment{
		Connector:  connector,
		Sandbox:    sandbox,
		Session:    session,
		BootID:     boot,
		Attachment: attachment,
		Role:       role,
		Epoch:      epoch,
	}, true
}

// parseTerminalShare reads TerminalShareSize bytes in padded standard base64.
// It encodes them again to compare: even a strict decoder skips a line break,
// and one share would then have many spellings.
func parseTerminalShare(raw json.RawMessage) ([]byte, bool) {
	s, ok := jsonString(raw)
	b, err := base64.StdEncoding.Strict().DecodeString(s)
	if !ok || err != nil || len(b) != TerminalShareSize || base64.StdEncoding.EncodeToString(b) != s {
		return nil, false
	}
	return b, true
}

// jsonTime reads a time as parseWholeSecondUTC does.
func jsonTime(raw json.RawMessage) (time.Time, bool) {
	s, ok := jsonString(raw)
	if !ok {
		return time.Time{}, false
	}
	return parseWholeSecondUTC(s)
}

// uintBetween reads a JSON integer from least to limit, written with no sign,
// fraction or exponent. Unlike positiveInt it can take 0, the epoch of a
// reader.
func uintBetween(raw json.RawMessage, least, limit uint64) (uint64, bool) {
	n, err := strconv.ParseUint(string(raw), 10, 64)
	return n, err == nil && n >= least && n <= limit
}

// validHostName reports whether s is a DNS name in lower case, with no port
// and no dot at its end. The relay compares the audience as text, so another
// spelling of its name would be another name.
func validHostName(s string) bool {
	if len(s) > 253 {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' || !validSlug(label) {
			return false
		}
	}
	return true
}
