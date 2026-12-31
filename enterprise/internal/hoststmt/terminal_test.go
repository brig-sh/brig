// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

const termAttachment = "5b0f9d7e-1c2a-4e3b-8f6d-7a8b9c0d1e2f"

// termShare is a share by its length alone, which is all a statement checks.
var termShare = bytes.Repeat([]byte{0xa5}, 1665)

func b64(b []byte) string { return quote(base64.StdEncoding.EncodeToString(b)) }

// termStatements are a good statement of each type.
func termStatements() map[string]object {
	return map[string]object{
		"grant": {
			"attachment": quote(termAttachment), "boot_id": quote(v1Boot), "client_share": b64(termShare),
			"connector": quote(v1Conn), "epoch": "3", "issued_at": `"2027-01-04T09:00:00Z"`,
			"not_after": `"2027-01-04T09:01:00Z"`, "role": `"write"`, "sandbox": `"brig-ubuntu-demo"`,
			"serial": "1", "session": quote(v1Session), "type": `"brig.terminal-attach-grant/v1"`,
		},
		"connect": {
			"audience": `"relay.example.com"`, "boot_id": quote(v1Boot), "connector": quote(v1Conn),
			"issued_at": `"2027-01-04T09:00:00Z"`, "nonce": quote(strings.Repeat("A", 32)),
			"session": quote(v1Session), "type": `"brig.terminal-host-connect/v1"`,
		},
		"hello": {
			"attachment": quote(termAttachment), "boot_id": quote(v1Boot), "connector": quote(v1Conn),
			"epoch": "3", "generation": "1", "grant_sha256": quote(v1SHA256), "host_share": b64(termShare),
			"role": `"write"`, "sandbox": `"brig-ubuntu-demo"`, "session": quote(v1Session),
			"type": `"brig.terminal-host-hello/v1"`,
		},
	}
}

// checkTerm runs the reader of the kind.
func checkTerm(kind string, st, sig []byte, pub *compsig.PublicKey) (any, error) {
	switch kind {
	case "grant":
		return hoststmt.CheckTerminalGrant(st, sig, pub)
	case "connect":
		return hoststmt.CheckTerminalHostConnect(st, sig, pub)
	}
	return hoststmt.CheckTerminalHostHello(st, sig, pub)
}

// checkTerm signs a statement and reports an error unless the answer of the
// kind's reader is want. A refusal must return no part of the statement.
func (c v1Checker) checkTerm(t *testing.T, kind, name, statement string, want error) {
	t.Helper()
	got, err := checkTerm(kind, []byte(statement), c.key.Sign([]byte(statement)), c.pub)
	if !errors.Is(err, want) {
		t.Errorf("%s: %s: err = %v, want %v", kind, name, err, want)
	}
	if err != nil && !reflect.ValueOf(got).IsZero() {
		t.Errorf("%s: %s: refused, but returned a value", kind, name)
	}
}

func TestTerminalStatementValues(t *testing.T) {
	c := newV1Checker(t)
	at := hoststmt.TerminalAttachment{
		Connector: v1Conn, Sandbox: "brig-ubuntu-demo", Session: v1Session, BootID: v1Boot,
		Attachment: termAttachment, Role: "write", Epoch: 3,
	}
	for kind, want := range map[string]any{
		"grant": hoststmt.TerminalGrant{
			TerminalAttachment: at, Serial: 1, ClientShare: termShare,
			IssuedAt: v1Issued, NotAfter: v1Issued.Add(time.Minute),
		},
		"connect": hoststmt.TerminalHostConnect{
			Connector: v1Conn, Session: v1Session, BootID: v1Boot, Audience: "relay.example.com",
			IssuedAt: v1Issued, Nonce: strings.Repeat("A", 32),
		},
		"hello": hoststmt.TerminalHostHello{
			TerminalAttachment: at, Generation: 1, GrantSHA256: v1SHA256, HostShare: termShare,
		},
	} {
		st := []byte(termStatements()[kind].String())
		got, err := checkTerm(kind, st, c.key.Sign(st), c.pub)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: got %+v, %v", kind, got, err)
		}
	}
}

// Every key is required once, no other is allowed, and each value has one JSON
// type. A type that is not text is malformed, and not another type.
func TestTerminalStatementKeys(t *testing.T) {
	c := newV1Checker(t)
	malformed := hoststmt.ErrTerminalMalformed
	for kind, st := range termStatements() {
		c.checkTerm(t, kind, "good", st.String(), nil)
		c.checkTerm(t, kind, "extra key", st.with("account", `"x"`).String(), malformed)
		for key, raw := range st {
			other := "7"
			if raw[0] != '"' {
				other = quote(raw)
			}
			c.checkTerm(t, kind, key+" missing", st.without(key).String(), malformed)
			c.checkTerm(t, kind, key+" in upper case", st.without(key).with(strings.ToUpper(key), raw).String(), malformed)
			c.checkTerm(t, kind, key+" repeated", strings.Replace(st.String(), "{", "{"+quote(key)+":"+raw+",", 1), malformed)
			for _, bad := range []string{"null", "true", "[" + raw + "]", `{"a":` + raw + `}`, `""`, other} {
				want := malformed
				if key == "type" && bad == `""` {
					want = hoststmt.ErrTerminalUnsupported
				}
				c.checkTerm(t, kind, key+" "+bad, st.with(key, bad).String(), want)
			}
		}
	}
}

// Every value, on both sides of its rule. The bounds are written out and not
// taken from the constants, so a constant that moves fails here.
func TestTerminalStatementBounds(t *testing.T) {
	c := newV1Checker(t)
	badInts := []string{"-1", "-0", "1.0", "1.5", "1e0", "1E2", "9007199254740992", "18446744073709551617"}
	badUUIDs := []string{
		quote(strings.ToUpper(v1Session)), quote(v1Session[:35]), quote(v1Session + "0"),
		`"00000000-0000-0000-0000-000000000000"`, `"machine-1"`,
	}
	badBoots := []string{quote(v1Boot[:31]), quote(v1Boot + "0"), quote(strings.ToUpper(v1Boot))}
	badTimes := []string{`"2027-01-04T09:00:00.5Z"`, `"2027-01-04T10:00:00+01:00"`, `"2027-01-04"`, `"2027-01-04T09:00:00z"`}
	share := base64.StdEncoding.EncodeToString(termShare)
	badShares := []string{
		b64(termShare[:1664]), b64(append(bytes.Clone(termShare), 0)),
		// Another spelling of the same bytes.
		quote(share[:76] + `\n` + share[76:]), quote(share[:76] + `\r\n` + share[76:]),
		quote(share + "="), quote(strings.ReplaceAll(share, "pa", "p-")),
	}
	for _, tc := range []struct {
		kinds     string
		key       string
		good, bad []string
	}{
		{"grant connect hello", "connector", []string{quote(v1Start)}, badUUIDs},
		{"grant connect hello", "session", []string{quote(v1Start)}, badUUIDs},
		{"grant hello", "attachment", []string{quote(v1Start)}, badUUIDs},
		{"grant connect hello", "boot_id", []string{`"00000000000000000000000000000001"`}, badBoots},
		{"grant hello", "sandbox", []string{`"brig-a-b"`}, []string{`"ubuntu-demo"`, `"brig-"`, `"brig-Ubuntu-demo"`, `"brig-a/../b"`, `"brig-a b"`}},
		// A writer has an epoch from 1, a reader none.
		{"grant hello", "role", nil, []string{`"read"`, `"Write"`, `"owner"`}},
		{"grant hello", "epoch", []string{"1", "9007199254740991"}, append(badInts, "0")},
		{"grant", "serial", []string{"2", "9007199254740991"}, append(badInts, "0")},
		{"grant", "client_share", nil, badShares},
		{"hello", "host_share", nil, badShares},
		{"hello", "generation", []string{"2147483647"}, append(badInts, "0", "2147483648")},
		{"hello", "grant_sha256", nil, []string{quote(v1SHA256[:63]), quote(v1SHA256 + "0"), quote(strings.ToUpper(v1SHA256)), quote("sha256:" + v1SHA256)}},
		{"grant", "issued_at", []string{`"2027-01-04T09:00:59Z"`}, append(badTimes, `"2027-01-04T09:01:00Z"`, `"2027-01-04T08:59:59Z"`)},
		{"grant", "not_after", []string{`"2027-01-04T09:00:01Z"`}, append(badTimes, `"2027-01-04T09:01:01Z"`, `"2027-01-04T08:59:59Z"`)},
		{"connect", "issued_at", []string{`"2027-02-28T23:59:59Z"`}, append(badTimes, `"2027-02-29T00:00:00Z"`)},
		{"connect", "nonce", []string{quote(strings.Repeat("-_a9", 8))}, []string{quote(strings.Repeat("A", 31)), quote(strings.Repeat("A", 33)), quote(strings.Repeat("A", 31) + "+")}},
		{"connect", "audience", []string{`"localhost"`, `"a-1.example"`}, []string{
			`"Relay.example.com"`, `"relay.example.com:443"`, `"relay.example.com."`, `".example.com"`, `"-a.example"`,
			`"a-.example"`, `"https://relay.example.com"`, `"a b"`, quote(strings.Repeat("a", 64)), quote(strings.Repeat("a.", 127) + "a"),
		}},
	} {
		for kind := range strings.FieldsSeq(tc.kinds) {
			st := termStatements()[kind]
			for _, v := range tc.good {
				c.checkTerm(t, kind, tc.key+" "+v, st.with(tc.key, v).String(), nil)
			}
			for _, v := range tc.bad {
				c.checkTerm(t, kind, tc.key+" "+v[:min(len(v), 60)], st.with(tc.key, v).String(), hoststmt.ErrTerminalMalformed)
			}
		}
	}
	for _, kind := range []string{"grant", "hello"} {
		reader := termStatements()[kind].with("role", `"read"`)
		c.checkTerm(t, kind, "reader", reader.with("epoch", "0").String(), nil)
		c.checkTerm(t, kind, "reader with an epoch", reader.with("epoch", "1").String(), hoststmt.ErrTerminalMalformed)
	}
}

// The signature comes first, then the type, then the shape.
func TestTerminalStatementOrder(t *testing.T) {
	c, other := newV1Checker(t), newV1Checker(t)
	for kind, o := range termStatements() {
		good := o.String()
		wrongType := o.with("type", `"brig.terminal-attach-grant/v2"`)
		sig := c.key.Sign([]byte(good))
		for name, tc := range map[string]struct {
			st  string
			sig []byte
			pub *compsig.PublicKey
		}{
			"wrong type under another signature": {wrongType.String(), sig, c.pub},
			"no JSON under another signature":    {"x", sig, c.pub},
			"added space":                        {good + " ", sig, c.pub},
			"another key":                        {good, other.key.Sign([]byte(good)), c.pub},
			"no key":                             {good, sig, nil},
			"no signature":                       {good, nil, c.pub},
		} {
			if _, err := checkTerm(kind, []byte(tc.st), tc.sig, tc.pub); !errors.Is(err, hoststmt.ErrTerminalBadSignature) {
				t.Errorf("%s: %s: err = %v, want bad_signature", kind, name, err)
			}
		}
		c.checkTerm(t, kind, "wrong type and extra key", wrongType.with("x", "1").String(), hoststmt.ErrTerminalUnsupported)
		for otherKind, s := range termStatements() {
			if otherKind != kind {
				c.checkTerm(t, kind, "a "+otherKind, s.String(), hoststmt.ErrTerminalUnsupported)
			}
		}
		c.checkTerm(t, kind, "a command", v1Head("terminal_end", v1Args()["terminal_end"].String()).String(), hoststmt.ErrTerminalUnsupported)
		for name, st := range map[string]string{
			"empty": "", "null": "null", "an array": "[" + good + "]", "a string": `"x"`, "cut short": good[:len(good)-1],
			"trailing object": good + "{}", "trailing space": good + " ", "leading space": " " + good,
			"space after a colon": strings.Replace(good, ":", ": ", 1),
			"needless escape":     strings.Replace(good, `"boot_id"`, `"\u0062oot_id"`, 1),
			"deep nesting":        strings.Repeat("[", 20000),
			"keys out of order":   `{"type":` + o["type"] + "," + strings.TrimSuffix(good[1:], `,"type":`+o["type"]+"}") + "}",
		} {
			c.checkTerm(t, kind, name, st, hoststmt.ErrTerminalMalformed)
		}
	}
}

// signCounter is a Signer that counts what it was asked to sign.
type signCounter struct {
	hoststmt.Signer
	n int
}

func (s *signCounter) Sign(b []byte) ([]byte, error) {
	s.n++
	return s.Signer.Sign(b)
}

// What the host signs is the canonical statement, and its own reader takes it.
func TestSignTerminalStatements(t *testing.T) {
	key, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := compsig.ParsePublicKey(key.Public())
	if err != nil {
		t.Fatal(err)
	}
	signer := &signCounter{Signer: hoststmt.NewMemorySigner(key)}
	hello := hoststmt.TerminalHostHello{
		TerminalAttachment: hoststmt.TerminalAttachment{
			Connector: v1Conn, Sandbox: "brig-ubuntu-demo", Session: v1Session, BootID: v1Boot,
			Attachment: termAttachment, Role: "write", Epoch: 3,
		},
		Generation: 1, GrantSHA256: v1SHA256, HostShare: termShare,
	}
	connect := hoststmt.TerminalHostConnect{
		Connector: v1Conn, Session: v1Session, BootID: v1Boot, Audience: "relay.example.com",
		// A clock has a fraction and a zone, the statement has neither.
		IssuedAt: v1Issued.Add(400 * time.Millisecond).In(time.FixedZone("", 7200)), Nonce: strings.Repeat("A", 32),
	}
	st, sig, err := hoststmt.SignTerminalHostHello(hello, signer)
	if err != nil || string(st) != termStatements()["hello"].String() {
		t.Fatalf("hello: %s, %v", st, err)
	}
	if got, err := hoststmt.CheckTerminalHostHello(st, sig, pub); err != nil || !reflect.DeepEqual(got, hello) {
		t.Errorf("hello: read back %+v, %v", got, err)
	}
	st, sig, err = hoststmt.SignTerminalHostConnect(connect, signer)
	if err != nil || string(st) != termStatements()["connect"].String() {
		t.Fatalf("connect: %s, %v", st, err)
	}
	if _, err := hoststmt.CheckTerminalHostConnect(st, sig, pub); err != nil {
		t.Errorf("connect: %v", err)
	}

	// A value no reader takes is refused before the key is used.
	signer.n = 0
	for name, change := range map[string]func(*hoststmt.TerminalHostHello){
		"connector":  func(h *hoststmt.TerminalHostHello) { h.Connector = "machine-1" },
		"sandbox":    func(h *hoststmt.TerminalHostHello) { h.Sandbox = "brig-\xff" },
		"role":       func(h *hoststmt.TerminalHostHello) { h.Role = "read" },
		"epoch":      func(h *hoststmt.TerminalHostHello) { h.Epoch = 0 },
		"big epoch":  func(h *hoststmt.TerminalHostHello) { h.Epoch = 1 << 53 },
		"generation": func(h *hoststmt.TerminalHostHello) { h.Generation = 0 },
		"digest":     func(h *hoststmt.TerminalHostHello) { h.GrantSHA256 = "" },
		"share":      func(h *hoststmt.TerminalHostHello) { h.HostShare = termShare[1:] },
		"no share":   func(h *hoststmt.TerminalHostHello) { h.HostShare = nil },
	} {
		h := hello
		change(&h)
		if st, sig, err := hoststmt.SignTerminalHostHello(h, signer); !errors.Is(err, hoststmt.ErrTerminalMalformed) || st != nil || sig != nil {
			t.Errorf("hello with a bad %s: err = %v, want malformed", name, err)
		}
	}
	for name, change := range map[string]func(*hoststmt.TerminalHostConnect){
		"connector": func(c *hoststmt.TerminalHostConnect) { c.Connector = "" },
		"session":   func(c *hoststmt.TerminalHostConnect) { c.Session = strings.ToUpper(v1Session) },
		"boot":      func(c *hoststmt.TerminalHostConnect) { c.BootID = "" },
		"audience":  func(c *hoststmt.TerminalHostConnect) { c.Audience = "Relay.example.com" },
		"nonce":     func(c *hoststmt.TerminalHostConnect) { c.Nonce = "A" },
		"year":      func(c *hoststmt.TerminalHostConnect) { c.IssuedAt = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC) },
	} {
		c := connect
		change(&c)
		if st, sig, err := hoststmt.SignTerminalHostConnect(c, signer); !errors.Is(err, hoststmt.ErrTerminalMalformed) || st != nil || sig != nil {
			t.Errorf("connect with a bad %s: err = %v, want malformed", name, err)
		}
	}
	if signer.n != 0 {
		t.Errorf("the key signed %d of the refused statements", signer.n)
	}
}
