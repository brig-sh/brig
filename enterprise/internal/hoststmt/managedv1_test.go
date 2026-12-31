// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The values the tests below build a statement from. They are the ones of the
// vectors in testdata/managed-command-v1.
const (
	v1Conn    = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
	v1Boot    = "5f0c1d2e3a4b5c6d7e8f901a2b3c4d5e"
	v1Session = "0f6c2f1e-6c1b-4c55-9d43-3c1f3f0f9a11"
	v1Start   = "7b1f7a52-2b53-4c0a-8d7e-0a4f3d2c1b10"
	v1Commit  = "a48d72e0c1b2a3948576d0e1f2a3b4c5d6e7f809"
	v1SHA256  = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

var (
	v1Issued = time.Date(2027, 1, 4, 9, 0, 0, 0, time.UTC)
	v1Now    = v1Issued.Add(time.Minute)
	v1Expect = hoststmt.ManagedExpect{Connector: v1Conn}
)

// object is a JSON object as raw values by key. It holds a value as it is to
// be written, so a test can spell a number or a time no encoder would write.
type object map[string]string

// with is o with one key set.
func (o object) with(key, raw string) object {
	c := maps.Clone(o)
	c[key] = raw
	return c
}

// without is o with one key gone.
func (o object) without(key string) object {
	c := maps.Clone(o)
	delete(c, key)
	return c
}

// String writes o as the signer does: keys sorted and no whitespace.
func (o object) String() string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(o)) {
		parts = append(parts, quote(k)+":"+o[k])
	}
	return "{" + strings.Join(parts, ",") + "}"
}

func quote(s string) string { return `"` + s + `"` }

// v1Args are good args of every kind.
func v1Args() map[string]object {
	return map[string]object{
		"create": {
			"cpus": "2", "host_credentials": `"none"`, "mem_mb": "4096", "name": `"demo"`,
			"policy": `"policy:code-review"`, "policy_digest": quote(v1SHA256), "policy_revision": "3",
			"profile": `"ubuntu"`, "stop_at": `"2027-01-04T10:00:00Z"`,
		},
		"workspace_prepare": {
			"boot_id": quote(v1Boot), "bundle_bytes": "1048576", "bundle_sha256": quote(v1SHA256),
			"commit": quote(v1Commit),
		},
		"terminal_start": {
			"auth": `"none"`, "boot_id": quote(v1Boot), "cols": "120", "generation": "1", "rows": "36",
			"session": quote(v1Session), "start": quote(v1Start), "workspace": `"empty"`,
		},
		"terminal_end": {
			"boot_id": quote(v1Boot), "generation": "1", "session": quote(v1Session),
		},
	}
}

// v1Head is a good statement of the kind around args.
func v1Head(kind, args string) object {
	return object{
		"args": args, "command": `"3d5b1c9a-7e44-4f0b-9a52-6c1d2e3f4a5b"`, "connector": quote(v1Conn),
		"invocation": `"9c8b7a6d-5e4f-4d3c-8b2a-1f0e9d8c7b6a"`, "issued_at": `"2027-01-04T09:00:00Z"`,
		"kind": quote(kind), "nonce": quote(strings.Repeat("A", 32)), "not_after": `"2027-01-04T09:05:00Z"`,
		"sandbox": `"brig-ubuntu-demo"`, "sandbox_ref": `"ubuntu@demo"`, "type": `"brig.managed-host-command/v1"`,
	}
}

// v1Checker signs statements with one key and holds CheckManagedV1 to an
// answer for each.
type v1Checker struct {
	key compsigtest.Key
	pub *compsig.PublicKey
}

func newV1Checker(t *testing.T) v1Checker {
	t.Helper()
	k, pub := managedKey(t)
	return v1Checker{k, pub}
}

// check signs the statement and reports an error unless the answer is want. A
// refusal must return no part of the command.
func (c v1Checker) check(t *testing.T, name, statement string, want error) hoststmt.ManagedCommandV1 {
	t.Helper()
	st := []byte(statement)
	got, err := hoststmt.CheckManagedV1(st, c.key.Sign(st), c.pub, v1Expect, v1Now)
	if !errors.Is(err, want) {
		t.Errorf("%s: err = %v, want %v", name, err, want)
	}
	if err != nil && !reflect.DeepEqual(got, hoststmt.ManagedCommandV1{}) {
		t.Errorf("%s: refused, but returned %+v", name, got)
	}
	return got
}

// v1Manifest is testdata/managed-command-v1/manifest.json.
type v1Manifest struct {
	Version int    `json:"version"`
	Note    string `json:"note"`
	Keys    map[string]struct {
		Algorithm string `json:"algorithm"`
		KeyID     string `json:"key_id"`
		Public    v1File `json:"public"`
	} `json:"keys"`
	Cases []struct {
		Name  string `json:"name"`
		Kind  string `json:"kind"`
		Input struct {
			Signature  v1File `json:"signature"`
			Statement  v1File `json:"statement"`
			VerifyWith string `json:"verify_with"`
		} `json:"input"`
		Expect  map[string]any `json:"expect"`
		Refused string         `json:"refused"`
	} `json:"cases"`
}

type v1File struct {
	File string `json:"file"`
}

func (f v1File) read(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "managed-command-v1", filepath.FromSlash(f.File)))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) == 0 {
		t.Fatalf("%s is empty", f.File)
	}
	return b
}

// v1Fields spells a command as the manifest's expect does, so that one
// comparison covers every field, and a field only one side has fails it.
func v1Fields(t *testing.T, c hoststmt.ManagedCommandV1) map[string]any {
	t.Helper()
	var args []map[string]any
	if a := c.Create; a != nil {
		args = append(args, map[string]any{
			"cpus": float64(a.CPUs), "host_credentials": a.HostCredentials, "mem_mb": float64(a.MemMB),
			"name": a.Name, "policy": a.Policy.Ref, "policy_digest": a.Policy.Digest,
			"policy_revision": float64(a.Policy.Revision), "profile": a.Profile,
			"stop_at": a.StopAt.Format(time.RFC3339Nano),
		})
	}
	if a := c.WorkspacePrepare; a != nil {
		args = append(args, map[string]any{
			"boot_id": a.BootID, "bundle_bytes": float64(a.BundleBytes), "bundle_sha256": a.BundleSHA256,
			"commit": a.Commit,
		})
	}
	if a := c.TerminalStart; a != nil {
		args = append(args, map[string]any{
			"auth": a.Auth, "boot_id": a.BootID, "cols": float64(a.Cols), "generation": float64(a.Generation),
			"rows": float64(a.Rows), "session": a.Session, "start": a.Start, "workspace": a.Workspace,
		})
	}
	if a := c.TerminalEnd; a != nil {
		args = append(args, map[string]any{
			"boot_id": a.BootID, "generation": float64(a.Generation), "session": a.Session,
		})
	}
	if len(args) != 1 {
		t.Fatalf("%d of the args are set, want exactly one: %+v", len(args), c)
	}
	return map[string]any{
		"args": args[0], "command": c.Command, "connector": c.Connector, "invocation": c.Invocation,
		"issued_at": c.IssuedAt.Format(time.RFC3339Nano), "kind": c.Kind, "nonce": c.Nonce,
		"not_after": c.NotAfter.Format(time.RFC3339Nano), "sandbox": c.Sandbox, "sandbox_ref": c.SandboxRef,
		"type": hoststmt.ManagedCommandV1Type,
	}
}

// The reader gives the signer's own vectors the answers the manifest holds.
func TestCheckManagedV1Vectors(t *testing.T) {
	var m v1Manifest
	dec := json.NewDecoder(bytes.NewReader(v1File{"manifest.json"}.read(t)))
	// A field this test does not know is one it does not check.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	if m.Version != 1 {
		t.Fatalf("manifest version %d, want 1", m.Version)
	}
	keys := map[string]*compsig.PublicKey{}
	for name, k := range m.Keys {
		raw := k.Public.read(t)
		pub, err := compsig.ParsePublicKey(raw)
		if err != nil {
			t.Fatalf("key %s: %v", name, err)
		}
		if k.Algorithm != compsig.Algorithm || k.KeyID != compsig.KeyID(raw) {
			t.Errorf("key %s is %s %s, the manifest says %s %s", name, compsig.Algorithm, compsig.KeyID(raw), k.Algorithm, k.KeyID)
		}
		keys[name] = pub
	}
	refusals := map[string]error{
		"unsupported_version": hoststmt.ErrManagedWrongType,
		"malformed":           hoststmt.ErrManagedMalformed,
		"bad_signature":       hoststmt.ErrManagedBadSignature,
	}
	accepted := 0
	for _, c := range m.Cases {
		t.Run(c.Name, func(t *testing.T) {
			if c.Kind != "statement_v1_command" {
				t.Fatalf("this test does not know the case kind %q", c.Kind)
			}
			pub := keys[c.Input.VerifyWith]
			if pub == nil {
				t.Fatalf("the manifest has no key %q", c.Input.VerifyWith)
			}
			if (c.Expect == nil) == (c.Refused == "") {
				t.Fatal("a case has either expect or refused")
			}
			st, sig := c.Input.Statement.read(t), c.Input.Signature.read(t)
			got, err := hoststmt.CheckManagedV1(st, sig, pub, v1Expect, v1Now)
			if c.Refused != "" {
				want, known := refusals[c.Refused]
				if !known {
					t.Fatalf("this test does not know the refusal %q", c.Refused)
				}
				if !errors.Is(err, want) {
					t.Fatalf("err = %v, want %v", err, want)
				}
				return
			}
			accepted++
			if err != nil {
				t.Fatalf("CheckManagedV1: %v", err)
			}
			if fields := v1Fields(t, got); !reflect.DeepEqual(fields, c.Expect) {
				t.Errorf("got  %v\nwant %v", fields, c.Expect)
			}
			// A host that reads only version 0 refuses it by its type.
			if _, err := hoststmt.CheckManaged(st, sig, pub, v1Expect, v1Now); !errors.Is(err, hoststmt.ErrManagedWrongType) {
				t.Errorf("CheckManaged: err = %v, want wrong_type", err)
			}
		})
	}
	// Pinned, so a manifest that lost its cases does not pass.
	if len(m.Cases) != 18 || accepted != 5 {
		t.Errorf("%d cases, %d of them accepted; want 18 and 5", len(m.Cases), accepted)
	}
}

// Every key of the args is required, no other is allowed, and each value has
// one JSON type.
func TestCheckManagedV1ArgsKeys(t *testing.T) {
	c := newV1Checker(t)
	malformed := hoststmt.ErrManagedMalformed
	all := v1Args()
	for kind, args := range all {
		t.Run(kind, func(t *testing.T) {
			check := func(name, args string, want error) {
				t.Helper()
				c.check(t, name, v1Head(kind, args).String(), want)
			}
			check("good args", args.String(), nil)
			check("extra key", args.with("zone", `"x"`).String(), malformed)
			for _, raw := range []string{"{}", "null", "[]", `"x"`, "7", "[" + args.String() + "]"} {
				check("args "+raw, raw, malformed)
			}
			for key, raw := range args {
				check(key+" missing", args.without(key).String(), malformed)
				check(key+" renamed", args.without(key).with(key+"x", raw).String(), malformed)
				check(key+" repeated", strings.Replace(args.String(), "{", "{"+quote(key)+":"+raw+",", 1), malformed)
				other := "7"
				if raw[0] != '"' {
					other = quote(raw)
				}
				for _, bad := range []string{"null", "true", "[" + raw + "]", `{"a":` + raw + `}`, other} {
					check(key+" "+bad, args.with(key, bad).String(), malformed)
				}
			}
			for other, otherArgs := range all {
				if other != kind {
					check("args of "+other, otherArgs.String(), malformed)
				}
			}
		})
	}
}

// Every number, on both sides of both its bounds, and in every spelling that
// is not a plain integer. The bounds are written out and not taken from the
// constants, so a constant that moves fails here.
func TestCheckManagedV1Numbers(t *testing.T) {
	c := newV1Checker(t)
	for _, n := range []struct{ kind, key, max, over string }{
		{"create", "cpus", "2147483647", "2147483648"},
		{"create", "mem_mb", "2147483647", "2147483648"},
		{"create", "policy_revision", "2147483647", "2147483648"},
		{"workspace_prepare", "bundle_bytes", "524288000", "524288001"},
		{"terminal_start", "generation", "2147483647", "2147483648"},
		{"terminal_start", "cols", "1000", "1001"},
		{"terminal_start", "rows", "1000", "1001"},
		{"terminal_end", "generation", "2147483647", "2147483648"},
	} {
		t.Run(n.kind+" "+n.key, func(t *testing.T) {
			args := v1Args()[n.kind]
			for _, good := range []string{"1", n.max} {
				c.check(t, good, v1Head(n.kind, args.with(n.key, good).String()).String(), nil)
			}
			for _, bad := range []string{
				"0", "-1", "-0", n.over,
				"1.0", "1.5", "1e2", "1E2", "1e0", "01", "+1", "0x10",
				"4294967297",           // 1 when cut to 32 bits
				"9223372036854775807",  // the largest int64
				"9223372036854775808",  // one above it
				"18446744073709551617", // 1 when cut to 64 bits
			} {
				c.check(t, bad, v1Head(n.kind, args.with(n.key, bad).String()).String(), hoststmt.ErrManagedMalformed)
			}
		})
	}
}

// Every string of the args, with the values on both sides of its rule.
func TestCheckManagedV1Strings(t *testing.T) {
	c := newV1Checker(t)
	hex := func(n int) string { return strings.Repeat("a1", 40)[:n] }
	notHex := func(n int) []string {
		return []string{"", hex(n - 1), hex(n + 1), strings.ToUpper(hex(n)), hex(n-1) + "A", hex(n-1) + "g", hex(n-1) + " "}
	}
	badCommits := append(notHex(40), notHex(64)...)
	badUUIDs := []string{
		"", strings.ToUpper(v1Session), strings.ReplaceAll(v1Session, "-", ""), v1Session[:35], v1Session + "0",
		"00000000-0000-0000-0000-000000000000", "{" + v1Session + "}", "0f6c2f1e-6c1b-4c55-9d433-c1f3f0f9a11",
	}
	for _, s := range []struct {
		kind, key string
		good, bad []string
	}{
		{"create", "host_credentials", []string{"none"}, []string{"", "None", "none ", "all", "native"}},
		{"create", "policy", []string{"policy:a", "policy:a-1"}, []string{"", "a", "policy:", "policy:A", "policy:a b", "Policy:a"}},
		{"create", "policy_digest", []string{hex(64)}, notHex(64)},
		// Names that are good, but not the ones sandbox_ref holds, are refused too.
		{"create", "name", nil, []string{"", "demo2", "Demo", "demo-", "../demo"}},
		{"create", "profile", nil, []string{"", "ubuntu2", "Ubuntu", "-ubuntu", "../ubuntu"}},
		{"create", "stop_at",
			// One second after issued_at, and 12 hours after it.
			[]string{"2027-01-04T09:00:01Z", "2027-01-04T21:00:00Z"},
			[]string{
				"2027-01-04T09:00:00Z", "2027-01-04T08:59:59Z", "2027-01-04T21:00:01Z", "9999-12-31T23:59:59Z",
				"0001-01-01T00:00:00Z", "", "2027-01-04", "2027-01-04T10:00:00", "2027-01-04T10:00:00.5Z",
				"2027-01-04T10:00:00.0Z", "2027-01-04T11:00:00+01:00", "2027-01-04T10:00:00+00:00",
				"2027-01-04T10:00:00z", "2027-01-04T10:00:60Z", "2027-02-30T10:00:00Z",
			}},
		{"workspace_prepare", "boot_id", []string{hex(32)}, notHex(32)},
		{"workspace_prepare", "commit", []string{hex(40), hex(64)}, append(badCommits, "empty", "main")},
		{"workspace_prepare", "bundle_sha256", []string{hex(64)}, append(notHex(64), hex(40))},
		{"terminal_start", "boot_id", []string{hex(32)}, notHex(32)},
		{"terminal_start", "session", []string{v1Start}, badUUIDs},
		{"terminal_start", "start", []string{v1Session}, badUUIDs},
		{"terminal_start", "workspace", []string{"empty", hex(40), hex(64)}, append(badCommits, "Empty", "none", "main")},
		{"terminal_start", "auth", []string{"none", "native"}, []string{"", "None", "Native", "native ", "all"}},
		{"terminal_end", "boot_id", []string{hex(32)}, notHex(32)},
		{"terminal_end", "session", []string{v1Start}, badUUIDs},
	} {
		t.Run(s.kind+" "+s.key, func(t *testing.T) {
			args := v1Args()[s.kind]
			for _, good := range s.good {
				c.check(t, quote(good), v1Head(s.kind, args.with(s.key, quote(good)).String()).String(), nil)
			}
			for _, bad := range s.bad {
				c.check(t, quote(bad), v1Head(s.kind, args.with(s.key, quote(bad)).String()).String(), hoststmt.ErrManagedMalformed)
			}
		})
	}
}

// The eleven top-level keys follow the version 0 rules.
func TestCheckManagedV1Head(t *testing.T) {
	c := newV1Checker(t)
	malformed, wrongType := hoststmt.ErrManagedMalformed, hoststmt.ErrManagedWrongType
	args := v1Args()
	head := v1Head("terminal_end", args["terminal_end"].String())
	if len(head) != 11 {
		t.Fatalf("the head has %d keys, want 11", len(head))
	}
	c.check(t, "good", head.String(), nil)
	c.check(t, "extra key", head.with("machine_id", `"m"`).String(), malformed)
	for key, raw := range head {
		// The type is read on its own first, as CheckManaged reads it: a
		// statement with no type is another type, not a malformed command.
		want := malformed
		if key == "type" {
			want = wrongType
		}
		c.check(t, key+" missing", head.without(key).String(), want)
		c.check(t, key+" null", head.with(key, "null").String(), want)
		c.check(t, key+" as a number", head.with(key, "7").String(), malformed)
		c.check(t, key+" in an array", head.with(key, "["+raw+"]").String(), malformed)
		c.check(t, key+" repeated", strings.Replace(head.String(), "{", "{"+quote(key)+":"+raw+",", 1), malformed)
	}
	for key, bad := range map[string][]string{
		"command":     {"", "3D5B1C9A-7E44-4F0B-9A52-6C1D2E3F4A5B", "00000000-0000-0000-0000-000000000000"},
		"connector":   {"", strings.ToUpper(v1Conn), "00000000-0000-0000-0000-000000000000"},
		"invocation":  {"", "9C8B7A6D-5E4F-4D3C-8B2A-1F0E9D8C7B6A", "00000000-0000-0000-0000-000000000000"},
		"issued_at":   {"", "2027-01-04T09:00:00.5Z", "2027-01-04T10:00:00+01:00"},
		"not_after":   {"", "2027-01-04T09:05:00.5Z", "2027-01-04T10:05:00+01:00"},
		"nonce":       {"", strings.Repeat("A", 31), strings.Repeat("A", 33), strings.Repeat("A", 31) + "+"},
		"sandbox":     {"", "brig-ubuntu-demo2", "ubuntu-demo"},
		"sandbox_ref": {"", "ubuntu", "ubuntu@demo2", "@demo", "ubuntu@", "ubuntu@demo@x"},
		// The kinds of version 0 that version 1 dropped, and near misses.
		"kind": {"", "exec", "stop", "remove", "kill", "Create", "terminal_resize"},
	} {
		for _, b := range bad {
			c.check(t, key+" "+quote(b), head.with(key, quote(b)).String(), malformed)
		}
	}

	// A create is held to the sandbox_ref of its own statement, even when
	// the head agrees with itself.
	create := v1Head("create", args["create"].String())
	c.check(t, "create", create.String(), nil)
	c.check(t, "create for another sandbox", create.with("sandbox", `"brig-ubuntu-demo2"`).with("sandbox_ref", `"ubuntu@demo2"`).String(), malformed)
	c.check(t, "create on another profile", create.with("sandbox", `"brig-debian-demo"`).with("sandbox_ref", `"debian@demo"`).String(), malformed)

	// The dropped kinds stay refused with the very args version 0 takes.
	for kind, a := range map[string]string{"exec": argvArgs, "stop": `{"ref":"ubuntu@demo"}`, "remove": `{"ref":"ubuntu@demo"}`} {
		c.check(t, kind+" with its version 0 args", v1Head(kind, a).String(), malformed)
	}
	c.check(t, "create with no policy", v1Head("create",
		args["create"].without("policy").without("policy_digest").without("policy_revision").String()).String(), malformed)
}

// Bytes that are no statement, or not the one spelling of it. None may panic,
// and none is judged at all before its signature verifies.
func TestCheckManagedV1MalformedBytes(t *testing.T) {
	c := newV1Checker(t)
	good := v1Head("terminal_end", v1Args()["terminal_end"].String()).String()
	in := func(old, new string) string {
		if !strings.Contains(good, old) {
			t.Fatalf("%q is not in the statement", old)
		}
		return strings.Replace(good, old, new, 1)
	}
	for name, st := range map[string]string{
		"empty":               "",
		"not JSON":            "not json",
		"an array":            "[" + good + "]",
		"a string":            `"x"`,
		"cut short":           good[:len(good)-1],
		"deep nesting":        strings.Repeat("[", 20000),
		"deep args":           in(`"args":{`, `"args":{"x":`+strings.Repeat("[", 20000)+`,`),
		"trailing object":     good + "{}",
		"trailing space":      good + " ",
		"trailing newline":    good + "\n",
		"leading space":       " " + good,
		"byte order mark":     "\ufeff" + good,
		"space after a colon": in(`"kind":`, `"kind": `),
		"space in the args":   in(`"generation":1`, `"generation": 1`),
		"keys out of order":   "{" + `"type":"brig.managed-host-command/v1",` + strings.TrimSuffix(good[1:], `,"type":"brig.managed-host-command/v1"}`) + "}",
		"needless escape":     in(`"brig-ubuntu-demo"`, `"\u0062rig-ubuntu-demo"`),
		"escape in a key":     in(`"kind"`, `"\u006bind"`),
		"not ASCII":           in(`"brig-ubuntu-demo"`, `"brïg-ubuntu-demo"`),
		"not UTF-8":           in(`"brig-ubuntu-demo"`, "\"brig-ubuntu-dem\xff\""),
		"NUL":                 in(`"brig-ubuntu-demo"`, "\"brig-ubuntu-demo\x00\""),
	} {
		c.check(t, name, st, hoststmt.ErrManagedMalformed)
		if _, err := hoststmt.CheckManagedV1([]byte(st), c.key.Sign([]byte(good)), c.pub, v1Expect, v1Now); !errors.Is(err, hoststmt.ErrManagedBadSignature) {
			t.Errorf("%s under another statement's signature: err = %v, want bad_signature", name, err)
		}
	}
	// JSON null reads as an object with no type.
	c.check(t, "null", "null", hoststmt.ErrManagedWrongType)
}

// The signature is checked over the bytes as received, with the pinned key.
func TestCheckManagedV1Signature(t *testing.T) {
	c, other := newV1Checker(t), newV1Checker(t)
	st := []byte(v1Head("terminal_end", v1Args()["terminal_end"].String()).String())
	sig := c.key.Sign(st)
	for _, tc := range []struct {
		name    string
		st, sig []byte
		pub     *compsig.PublicKey
	}{
		{"changed byte", bytes.Replace(st, []byte(`"generation":1`), []byte(`"generation":2`), 1), sig, c.pub},
		{"added space", append(bytes.Clone(st), ' '), sig, c.pub},
		{"another key", st, other.key.Sign(st), c.pub},
		{"no key", st, sig, nil},
		{"no signature", st, nil, c.pub},
		{"short signature", st, sig[:len(sig)-1], c.pub},
	} {
		if _, err := hoststmt.CheckManagedV1(tc.st, tc.sig, tc.pub, v1Expect, v1Now); !errors.Is(err, hoststmt.ErrManagedBadSignature) {
			t.Errorf("%s: err = %v, want bad_signature", tc.name, err)
		}
	}
}

// The connector and the times, on both sides of each bound.
func TestCheckManagedV1ConnectorAndTimes(t *testing.T) {
	c := newV1Checker(t)
	head := v1Head("terminal_end", v1Args()["terminal_end"].String())
	c.check(t, "another connector", head.with("connector", `"b1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"`).String(), hoststmt.ErrManagedWrongConn)

	// v1Now is a minute past issue, so a lead of 60 seconds is 09:02:00.
	c.check(t, "issued 60 seconds ahead", head.with("issued_at", `"2027-01-04T09:02:00Z"`).String(), nil)
	c.check(t, "issued 61 seconds ahead", head.with("issued_at", `"2027-01-04T09:02:01Z"`).String(), hoststmt.ErrManagedNotYetValid)

	c.check(t, "not_after a second after issue", head.with("not_after", `"2027-01-04T09:00:01Z"`).String(), nil)
	c.check(t, "not_after at issue", head.with("not_after", `"2027-01-04T09:00:00Z"`).String(), hoststmt.ErrManagedBadLifetime)
	c.check(t, "not_after before issue", head.with("not_after", `"2027-01-04T08:59:59Z"`).String(), hoststmt.ErrManagedBadLifetime)
}

// A statement with two faults is refused for the one checked first.
func TestCheckManagedV1RefusalOrder(t *testing.T) {
	c := newV1Checker(t)
	head := v1Head("terminal_end", v1Args()["terminal_end"].String())
	const (
		otherConn = `"b1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"`
		farAhead  = `"2027-01-05T09:00:00Z"`
	)
	wrongType := head.with("type", `"brig.managed-host-command/v2"`)
	if _, err := hoststmt.CheckManagedV1([]byte(wrongType.String()), c.key.Sign([]byte(head.String())), c.pub, v1Expect, v1Now); !errors.Is(err, hoststmt.ErrManagedBadSignature) {
		t.Errorf("bad signature and wrong type: err = %v, want bad_signature", err)
	}
	c.check(t, "wrong type and malformed", wrongType.with("extra", "1").String(), hoststmt.ErrManagedWrongType)
	c.check(t, "malformed head and wrong connector", head.with("connector", otherConn).with("nonce", `"x"`).String(), hoststmt.ErrManagedMalformed)
	c.check(t, "malformed args and wrong connector", head.with("connector", otherConn).with("args", "{}").String(), hoststmt.ErrManagedMalformed)
	c.check(t, "malformed args and bad lifetime", head.with("not_after", `"2027-01-04T09:00:00Z"`).with("args", "{}").String(), hoststmt.ErrManagedMalformed)
	c.check(t, "wrong connector and issued ahead", head.with("connector", otherConn).with("issued_at", farAhead).with("not_after", `"2027-01-06T09:00:00Z"`).String(), hoststmt.ErrManagedWrongConn)
	c.check(t, "issued ahead and bad lifetime", head.with("issued_at", farAhead).String(), hoststmt.ErrManagedNotYetValid)
}

// Each version's verifier refuses the other's statement by its type.
func TestManagedVersionsDoNotCross(t *testing.T) {
	c := newV1Checker(t)
	for _, v0 := range []string{
		managedStmt("create", createArgs), managedStmt("create", policyArgs), managedStmt("exec", argvArgs),
		managedStmt("stop", refArgs), managedStmt("remove", refArgs),
	} {
		c.check(t, "version 0 "+v0, v0, hoststmt.ErrManagedWrongType)
	}
	for kind, args := range v1Args() {
		st := []byte(v1Head(kind, args.String()).String())
		if _, err := hoststmt.CheckManaged(st, c.key.Sign(st), c.pub, v1Expect, v1Now); !errors.Is(err, hoststmt.ErrManagedWrongType) {
			t.Errorf("version 1 %s as version 0: err = %v, want wrong_type", kind, err)
		}
	}
}

// The same bytes come again when an answer was lost, so a command past its
// not_after, and a create past its stop_at, still verify, and verify twice.
func TestCheckManagedV1ExpiredStillVerifies(t *testing.T) {
	c := newV1Checker(t)
	st := []byte(v1Head("create", v1Args()["create"].String()).String())
	sig := c.key.Sign(st)
	var cmd hoststmt.ManagedCommandV1
	for range 2 {
		var err error
		if cmd, err = hoststmt.CheckManagedV1(st, sig, c.pub, v1Expect, v1Issued.Add(24*time.Hour)); err != nil {
			t.Fatalf("CheckManagedV1 a day after issue: %v", err)
		}
	}
	for at, want := range map[time.Duration]bool{4*time.Minute + 59*time.Second: false, 5 * time.Minute: true, time.Hour: true} {
		if got := cmd.Expired(v1Issued.Add(at)); got != want {
			t.Errorf("Expired at issued_at+%v = %v, want %v", at, got, want)
		}
	}
}

// A host takes both versions through one path, so a version 1 command in the
// form of version 0 must keep all of its head, and a create must still say that
// it is version 1 and carry what only that version has.
func TestManagedV1AsManaged(t *testing.T) {
	c := newV1Checker(t)
	for kind, args := range v1Args() {
		st := []byte(v1Head(kind, args.String()).String())
		cmd, err := hoststmt.CheckManagedV1(st, c.key.Sign(st), c.pub, v1Expect, v1Now)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		got := cmd.Managed()
		if got.Command != cmd.Command || got.Connector != cmd.Connector || got.Invocation != cmd.Invocation || got.Kind != kind ||
			got.Sandbox != cmd.Sandbox || got.SandboxRef != cmd.SandboxRef || got.Nonce != cmd.Nonce ||
			!got.IssuedAt.Equal(cmd.IssuedAt) || !got.NotAfter.Equal(cmd.NotAfter) || got.Exec != nil ||
			got.WorkspacePrepare != cmd.WorkspacePrepare || got.TerminalStart != cmd.TerminalStart || got.TerminalEnd != cmd.TerminalEnd {
			t.Errorf("%s reads %+v, from %+v", kind, got, cmd)
		}
		if kind != hoststmt.ManagedCreate {
			if got.Create != nil {
				t.Errorf("%s reads as a create: %+v", kind, got.Create)
			}
			continue
		}
		a := got.Create
		if a == nil || a.V1 != cmd.Create || a.Policy == nil || *a.Policy != cmd.Create.Policy ||
			a.Name != cmd.Create.Name || a.Profile != cmd.Create.Profile || a.CPUs != cmd.Create.CPUs || a.MemMB != cmd.Create.MemMB {
			t.Errorf("the create reads %+v, from %+v", a, cmd.Create)
		}
	}
}
