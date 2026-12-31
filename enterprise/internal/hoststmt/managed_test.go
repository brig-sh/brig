// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// The managed command test vectors, byte for byte as the Control Room signs
// them. managedStmt substitutes the args and the kind into the head.
const (
	managedHead    = `{"args":ARGS,"command":"1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f","connector":"8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b","invocation":"7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7","issued_at":"2026-12-19T09:00:00Z","kind":"KIND","nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX","not_after":"2026-12-19T09:10:00Z","sandbox":"brig-ubuntu-build-1","sandbox_ref":"ubuntu@build-1","type":"brig.managed-host-command/v0"}`
	createArgs     = `{"cpus":2,"mem_mb":4096,"name":"build-1","profile":"ubuntu"}`
	policyArgs     = `{"cpus":2,"mem_mb":4096,"name":"build-1","policy":"policy:ci","policy_digest":"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08","policy_revision":3,"profile":"ubuntu"}`
	argvArgs       = `{"argv_b64":["dW5hbWU=","LWE="],"timeout_s":30}`
	scriptArgs     = `{"script_b64":"ZWNobyBoaQpleGl0IDMK","timeout_s":60}`
	refArgs        = `{"ref":"ubuntu@build-1"}`
	envArgs        = `{"argv_b64":["ZGVwbG95","LS1ub3c="],"env":[{"digest":"` + envDigestToken + `","name":"API_TOKEN"},{"digest":"` + envDigestRegion + `","name":"REGION"}],"env_salt":"` + envSalt + `","timeout_s":600}`
	managedConn    = "8a6f4c1e-2d3b-4f5a-9c7e-1b2d3e4f5a6b"
	policyDigestCI = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	// The env vector's salt is the bytes 0x00 to 0x0f, and its digests are
	// of the values envValues holds.
	envSalt         = "AAECAwQFBgcICQoLDA0ODw=="
	envDigestToken  = "730cfbc9c624ccd02cd1963cfbce9b7f82b7b18f4f26aef9b47e0e08d13caea5"
	envDigestRegion = "d1af042aea9268ad929cb20935cab3811ddca040f0f61fb20d8a3cbc1a7d495f"
)

// envValues are the values the env vector's digests are of. Neither is a
// real secret.
var envValues = map[string]string{"API_TOKEN": "not-a-real-token", "REGION": "eu-west-1"}

var (
	managedIssued = time.Date(2026, 12, 19, 9, 0, 0, 0, time.UTC)
	managedNow    = managedIssued.Add(time.Minute)
	managedExpect = hoststmt.ManagedExpect{Connector: managedConn}
)

func managedStmt(kind, args string) string {
	return strings.NewReplacer("ARGS", args, "KIND", kind).Replace(managedHead)
}

func managedKey(t *testing.T) (compsigtest.Key, *compsig.PublicKey) {
	t.Helper()
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	return k, pub
}

// Every vector verifies and decodes to the values it spells.
func TestCheckManagedVectors(t *testing.T) {
	k, pub := managedKey(t)
	cases := []struct {
		kind, args string
		create     *hoststmt.ManagedCreateArgs
		exec       *hoststmt.ManagedExecArgs
	}{
		{kind: "create", args: createArgs, create: &hoststmt.ManagedCreateArgs{Name: "build-1", Profile: "ubuntu", CPUs: 2, MemMB: 4096}},
		{kind: "create", args: policyArgs, create: &hoststmt.ManagedCreateArgs{Name: "build-1", Profile: "ubuntu", CPUs: 2, MemMB: 4096,
			Policy: &hoststmt.ManagedPolicy{Ref: "policy:ci", Digest: policyDigestCI, Revision: 3}}},
		{kind: "exec", args: argvArgs, exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 30, Argv: []string{"uname", "-a"}}},
		{kind: "exec", args: scriptArgs, exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 60, Script: []byte("echo hi\nexit 3\n")}},
		{kind: "exec", args: envArgs, exec: &hoststmt.ManagedExecArgs{TimeoutSeconds: 600, Argv: []string{"deploy", "--now"},
			Env:     []hoststmt.ManagedEnvVar{{Name: "API_TOKEN", Digest: envDigestToken}, {Name: "REGION", Digest: envDigestRegion}},
			EnvSalt: []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}}},
		{kind: "stop", args: refArgs},
		{kind: "remove", args: refArgs},
	}
	for _, c := range cases {
		t.Run(c.kind+" "+c.args, func(t *testing.T) {
			st := []byte(managedStmt(c.kind, c.args))
			got, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedNow)
			if err != nil {
				t.Fatalf("CheckManaged: %v", err)
			}
			want := hoststmt.ManagedCommand{
				Command:    "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
				Connector:  managedConn,
				Invocation: "7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7",
				Kind:       c.kind,
				Sandbox:    "brig-ubuntu-build-1",
				SandboxRef: "ubuntu@build-1",
				Nonce:      "AAECAwQFBgcICQoLDA0ODxAREhMUFRYX",
				IssuedAt:   managedIssued,
				NotAfter:   managedIssued.Add(10 * time.Minute),
				Create:     c.create,
				Exec:       c.exec,
			}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("got  %+v\nwant %+v", got, want)
			}
		})
	}
}

// A profile follows the profile name rule, and the sandbox's own name the label
// rule: the same text can be good as one and refused as the other.
func TestCheckManagedHoldsEachHalfToItsRule(t *testing.T) {
	k, pub := managedKey(t)
	for _, c := range []struct {
		profile, name string
		want          error
	}{
		{"dev-", "build-1", nil},
		{"my--agent", "a.b_c", nil},
		{"agent.", "_x", nil},
		{"_x", "build-1", hoststmt.ErrManagedMalformed},
		{"ubuntu", "dev-", hoststmt.ErrManagedMalformed},
		{"ubuntu", ".hidden", hoststmt.ErrManagedMalformed},
	} {
		st := []byte(strings.NewReplacer("ubuntu@build-1", c.profile+"@"+c.name,
			"brig-ubuntu-build-1", "brig-"+c.profile+"-"+c.name).Replace(managedStmt("stop", refArgs)))
		if _, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedNow); !errors.Is(err, c.want) {
			t.Errorf("%s@%s: %v, want %v", c.profile, c.name, err, c.want)
		}
	}
}

// Every refusal, each with a statement that is a valid vector but for the one
// thing the case changes, signed with the right key, so the refusal is the
// rule's and not the signature's.
func TestCheckManagedRefusals(t *testing.T) {
	k, pub := managedKey(t)
	create := managedStmt("create", createArgs)
	argv := managedStmt("exec", argvArgs)
	stop := managedStmt("stop", refArgs)
	in := func(st, old, new string) string {
		if !strings.Contains(st, old) {
			t.Fatalf("%q is not in the vector", old)
		}
		return strings.Replace(st, old, new, 1)
	}
	head := func(old, new string) string { return in(argv, old, new) }
	createWith := func(args string) string { return managedStmt("create", args) }
	execWith := func(args string) string { return managedStmt("exec", args) }
	const base = `"cpus":2,"mem_mb":4096,"name":"build-1"`
	// envWith is the env vector with its entries and salt replaced.
	envWith := func(entries, salt string) string {
		return execWith(`{"argv_b64":["ZGVwbG95","LS1ub3c="],"env":` + entries + `,"env_salt":"` + salt + `","timeout_s":600}`)
	}
	entry := func(name string) string { return `{"digest":"` + envDigestRegion + `","name":"` + name + `"}` }
	entries := func(n int) string {
		var e []string
		for i := range n {
			e = append(e, entry(fmt.Sprintf("V%02d", i)))
		}
		return "[" + strings.Join(e, ",") + "]"
	}
	const tokenEntry = `{"digest":"` + envDigestToken + `","name":"API_TOKEN"}`
	const pol, dig, rev = `"policy":"policy:ci",`, `"policy_digest":"` + policyDigestCI + `",`, `"policy_revision":3,`
	malformed := hoststmt.ErrManagedMalformed

	cases := []struct {
		name string
		st   string
		want error
	}{
		{"not JSON", "not json", malformed},
		{"host command type", head(hoststmt.ManagedCommandType, hoststmt.CommandType), hoststmt.ErrManagedWrongType},
		{"missing key", head(`"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX",`, ""), malformed},
		{"extra key", head(`"nonce"`, `"machine_id":"m","nonce"`), malformed},
		{"duplicate key", head(`"kind":"exec",`, `"kind":"exec","kind":"exec",`), malformed},
		{"trailing data", argv + `{}`, malformed},
		{"trailing space", argv + ` `, malformed},
		{"insignificant whitespace", head(`"kind":"exec"`, `"kind": "exec"`), malformed},
		{"keys out of order", head(`"command":"1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f","connector":"`+managedConn+`"`,
			`"connector":"`+managedConn+`","command":"1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"`), malformed},
		{"needless escape", head(`"sandbox":"brig-`, `"sandbox":"\u0062rig-`), malformed},
		{"not ASCII", head(`"sandbox":"brig-`, `"sandbox":"brïg-`), malformed},
		{"string as number", head(`"sandbox":"brig-ubuntu-build-1"`, `"sandbox":7`), malformed},
		{"null string", head(`"sandbox":"brig-ubuntu-build-1"`, `"sandbox":null`), malformed},
		{"empty sandbox", head(`"sandbox":"brig-ubuntu-build-1"`, `"sandbox":""`), malformed},
		{"args as array", execWith(`[]`), malformed},
		{"unknown kind", managedStmt("kill", refArgs), malformed},
		{"create args of another name", createWith(strings.Replace(createArgs, "build-1", "build-2", 1)), malformed},
		{"create args of another profile", createWith(strings.Replace(createArgs, "ubuntu", "debian", 1)), malformed},
		{"create with another sandbox", in(createWith(createArgs), `"brig-ubuntu-build-1"`, `"brig-ubuntu-build-2"`), malformed},
		{"exec with another sandbox", head(`"brig-ubuntu-build-1"`, `"brig-ubuntu-build-2"`), malformed},
		{"stop with another sandbox", in(stop, `"brig-ubuntu-build-1"`, `"brig-ubuntu-build-2"`), malformed},
		{"sandbox_ref with no name", head(`"ubuntu@build-1"`, `"ubuntu"`), malformed},
		{"sandbox_ref with an empty profile", strings.NewReplacer("ubuntu@build-1", "@build-1", "brig-ubuntu-build-1", "brig--build-1").Replace(stop), malformed},
		{"sandbox_ref with an empty name", strings.NewReplacer("ubuntu@build-1", "ubuntu@", "brig-ubuntu-build-1", "brig-ubuntu-").Replace(stop), malformed},
		{"create with a @ in the profile", strings.NewReplacer(`"profile":"ubuntu"`, `"profile":"ubuntu@x"`, "ubuntu@build-1", "ubuntu@x@build-1",
			"brig-ubuntu-build-1", "brig-ubuntu-x@build-1").Replace(createWith(createArgs)), malformed},
		{"create with a path in the name", strings.NewReplacer(`"name":"build-1"`, `"name":"../../x"`, "ubuntu@build-1", `ubuntu@../../x`,
			"brig-ubuntu-build-1", `brig-ubuntu-../../x`).Replace(createWith(createArgs)), malformed},
		{"create with a NUL in the name", strings.NewReplacer(`"name":"build-1"`, `"name":"build-1\u0000"`, "ubuntu@build-1", `ubuntu@build-1\u0000`,
			"brig-ubuntu-build-1", `brig-ubuntu-build-1\u0000`).Replace(createWith(createArgs)), malformed},
		{"create with an upper-case name", strings.NewReplacer(`"name":"build-1"`, `"name":"Build-1"`, "ubuntu@build-1", `ubuntu@Build-1`,
			"brig-ubuntu-build-1", `brig-ubuntu-Build-1`).Replace(createWith(createArgs)), malformed},
		{"create with a dash at the end of the name", strings.NewReplacer(`"name":"build-1"`, `"name":"build-"`, "ubuntu@build-1", `ubuntu@build-`,
			"brig-ubuntu-build-1", `brig-ubuntu-build-`).Replace(createWith(createArgs)), malformed},
		{"create with two dashes in the name", strings.NewReplacer(`"name":"build-1"`, `"name":"build--1"`, "ubuntu@build-1", `ubuntu@build--1`,
			"brig-ubuntu-build-1", `brig-ubuntu-build--1`).Replace(createWith(createArgs)), malformed},
		{"create with a path in the profile", strings.NewReplacer(`"profile":"ubuntu"`, `"profile":"../x"`, "ubuntu@build-1", `../x@build-1`,
			"brig-ubuntu-build-1", `brig-../x-build-1`).Replace(createWith(createArgs)), malformed},
		{"create with a @ in the name", strings.NewReplacer(`"name":"build-1"`, `"name":"x@build-1"`, "ubuntu@build-1", "ubuntu@x@build-1",
			"brig-ubuntu-build-1", "brig-ubuntu-x@build-1").Replace(createWith(createArgs)), malformed},
		{"empty command", execWith(`{"argv_b64":[""],"timeout_s":1}`), malformed},
		{"NUL in an argument", execWith(`{"argv_b64":["bHM=","AA=="],"timeout_s":1}`), malformed},
		{"timeout past int32", execWith(`{"argv_b64":["dW5hbWU="],"timeout_s":2147483648}`), malformed},
		{"memory past int32", createWith(strings.Replace(createArgs, "4096", "2147483648", 1)), malformed},
		{"nonce of 31", head(`"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"`, `"AAECAwQFBgcICQoLDA0ODxAREhMUFRY"`), malformed},
		{"nonce of 33", head(`"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"`, `"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXA"`), malformed},
		{"nonce not base64url", head(`"AAECAwQFBgcICQoLDA0ODxAREhMUFRYX"`, `"AAECAwQFBgcICQoLDA0ODxAREhMUFRY+"`), malformed},
		{"upper-case UUID", head(`"1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f"`, `"1D2E3F40-5A6B-4C7D-8E9F-0A1B2C3D4E5F"`), malformed},
		{"nil UUID", head(`"7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7"`, `"00000000-0000-0000-0000-000000000000"`), malformed},
		{"UUID without hyphens", head(`"7c6b5a49-3827-4615-a4b3-c2d1e0f9a8b7"`, `"7c6b5a4938274615a4b3c2d1e0f9a8b7"`), malformed},
		{"fractional-second time", head(`"2026-12-19T09:00:00Z"`, `"2026-12-19T09:00:00.5Z"`), malformed},
		{"offset time", head(`"2026-12-19T09:10:00Z"`, `"2026-12-19T10:10:00+01:00"`), malformed},
		{"zero cpus", createWith(`{"cpus":0,"mem_mb":4096,"name":"build-1","profile":"ubuntu"}`), malformed},
		{"fractional number", createWith(`{"cpus":2.0,"mem_mb":4096,"name":"build-1","profile":"ubuntu"}`), malformed},
		{"exponent number", createWith(`{"cpus":2,"mem_mb":4e3,"name":"build-1","profile":"ubuntu"}`), malformed},
		{"number as string", createWith(`{"cpus":"2","mem_mb":4096,"name":"build-1","profile":"ubuntu"}`), malformed},
		{"empty profile", createWith(`{` + base + `,"profile":""}`), malformed},
		{"missing args key", createWith(`{"cpus":2,"mem_mb":4096,"profile":"ubuntu"}`), malformed},
		{"extra args key", createWith(`{` + base + `,"profile":"ubuntu","region":"x"}`), malformed},
		{"policy alone", createWith(`{` + base + `,` + pol + `"profile":"ubuntu"}`), malformed},
		{"digest alone", createWith(`{` + base + `,` + dig + `"profile":"ubuntu"}`), malformed},
		{"revision alone", createWith(`{` + base + `,` + rev + `"profile":"ubuntu"}`), malformed},
		{"policy and digest", createWith(`{` + base + `,` + pol + dig + `"profile":"ubuntu"}`), malformed},
		{"policy and revision", createWith(`{` + base + `,` + pol + rev + `"profile":"ubuntu"}`), malformed},
		{"digest and revision", createWith(`{` + base + `,` + dig + rev + `"profile":"ubuntu"}`), malformed},
		{"policy without prefix", in(managedStmt("create", policyArgs), `"policy:ci"`, `"ci"`), malformed},
		{"policy empty slug", in(managedStmt("create", policyArgs), `"policy:ci"`, `"policy:"`), malformed},
		{"digest upper-case", in(managedStmt("create", policyArgs), policyDigestCI, strings.ToUpper(policyDigestCI)), malformed},
		{"digest of 63", in(managedStmt("create", policyArgs), policyDigestCI, policyDigestCI[:63]), malformed},
		{"revision zero", in(managedStmt("create", policyArgs), `"policy_revision":3`, `"policy_revision":0`), malformed},
		{"revision past int32", in(managedStmt("create", policyArgs), `"policy_revision":3`, `"policy_revision":2147483648`), malformed},
		{"argv and script", execWith(`{"argv_b64":["dW5hbWU="],"script_b64":"ZWNobyBoaQpleGl0IDMK","timeout_s":30}`), malformed},
		{"neither argv nor script", execWith(`{"timeout_s":30}`), malformed},
		{"no timeout", execWith(`{"argv_b64":["dW5hbWU="]}`), malformed},
		{"zero timeout", execWith(`{"argv_b64":["dW5hbWU="],"timeout_s":0}`), malformed},
		{"empty argv", execWith(`{"argv_b64":[],"timeout_s":30}`), malformed},
		{"argv not an array", execWith(`{"argv_b64":"dW5hbWU=","timeout_s":30}`), malformed},
		{"argv unpadded", execWith(`{"argv_b64":["dW5hbWU"],"timeout_s":30}`), malformed},
		{"argv not strict", execWith(`{"argv_b64":["aGl="],"timeout_s":30}`), malformed},
		{"argv URL alphabet", execWith(`{"argv_b64":["-_-_"],"timeout_s":30}`), malformed},
		{"script not strict", execWith(`{"script_b64":"aGl=","timeout_s":30}`), malformed},
		{"script empty", execWith(`{"script_b64":"","timeout_s":30}`), malformed},
		// env and env_salt are the two env keys; any other is unknown.
		{"exec with env digests", execWith(`{"argv_b64":["dW5hbWU="],"env_digests":[],"timeout_s":30}`), malformed},
		{"env vector", execWith(envArgs), nil},
		{"env of 32", envWith(entries(32), envSalt), nil},
		{"env name of 128", envWith("["+entry("_"+strings.Repeat("a", 127))+"]", envSalt), nil},
		{"env without env_salt", execWith(`{"argv_b64":["ZGVwbG95"],"env":[` + tokenEntry + `],"timeout_s":600}`), malformed},
		{"env_salt without env", execWith(`{"argv_b64":["ZGVwbG95"],"env_salt":"` + envSalt + `","timeout_s":600}`), malformed},
		{"env_salt unpadded", envWith("["+tokenEntry+"]", "AAECAwQFBgcICQoLDA0ODw"), malformed},
		{"env_salt of 15", envWith("["+tokenEntry+"]", "AAECAwQFBgcICQoLDA0O"), malformed},
		{"env_salt of 17", envWith("["+tokenEntry+"]", "AAECAwQFBgcICQoLDA0ODxA="), malformed},
		{"env_salt URL alphabet", envWith("["+tokenEntry+"]", "AAECAwQFBgcICQoLDA0O-w=="), malformed},
		{"env_salt as number", in(execWith(envArgs), `"`+envSalt+`"`, `16`), malformed},
		{"env entry with extra key", envWith(`[{"digest":"`+envDigestToken+`","name":"API_TOKEN","value":"x"}]`, envSalt), malformed},
		{"env entry without digest", envWith(`[{"name":"API_TOKEN"}]`, envSalt), malformed},
		{"env entry without name", envWith(`[{"digest":"`+envDigestToken+`"}]`, envSalt), malformed},
		{"env entry not an object", envWith(`["API_TOKEN"]`, envSalt), malformed},
		{"env not an array", envWith(tokenEntry, envSalt), malformed},
		{"env null", envWith(`null`, envSalt), malformed},
		{"env name as number", envWith(`[{"digest":"`+envDigestToken+`","name":7}]`, envSalt), malformed},
		{"env names out of order", envWith("["+entry("REGION")+","+tokenEntry+"]", envSalt), malformed},
		{"env name twice", envWith("["+entry("REGION")+","+entry("REGION")+"]", envSalt), malformed},
		{"env of 0", envWith(`[]`, envSalt), malformed},
		{"env of 33", envWith(entries(33), envSalt), malformed},
		{"env digest upper-case", in(execWith(envArgs), envDigestToken, strings.ToUpper(envDigestToken)), malformed},
		{"env digest of 63", in(execWith(envArgs), envDigestToken, envDigestToken[:63]), malformed},
		{"env digest of 65", in(execWith(envArgs), envDigestToken, envDigestToken+"0"), malformed},
		{"env name starts with a digit", envWith("["+entry("1X")+"]", envSalt), malformed},
		{"env name with a dash", envWith("["+entry("API-TOKEN")+"]", envSalt), malformed},
		{"env name empty", envWith("["+entry("")+"]", envSalt), malformed},
		{"env name of 129", envWith("["+entry("_"+strings.Repeat("a", 128))+"]", envSalt), malformed},
		{"script with env", execWith(`{"env":[` + tokenEntry + `],"env_salt":"` + envSalt + `","script_b64":"ZWNobyBoaQpleGl0IDMK","timeout_s":60}`), malformed},
		{"env with neither argv nor script", execWith(`{"env":[` + tokenEntry + `],"env_salt":"` + envSalt + `","timeout_s":60}`), malformed},
		{"create args on stop", managedStmt("stop", createArgs), malformed},
		{"ref differs", in(stop, `{"ref":"ubuntu@build-1"}`, `{"ref":"ubuntu@build-2"}`), malformed},
		{"ref with extra key", in(stop, `{"ref":"ubuntu@build-1"}`, `{"force":true,"ref":"ubuntu@build-1"}`), malformed},
		{"another connector", in(create, `"connector":"8a6f4c1e`, `"connector":"9a6f4c1e`), hoststmt.ErrManagedWrongConn},
		{"issued too far ahead", in(create, `"issued_at":"2026-12-19T09:00:00Z"`, `"issued_at":"2026-12-19T09:02:01Z"`), hoststmt.ErrManagedNotYetValid},
		{"not_after equal to issued_at", in(create, `"not_after":"2026-12-19T09:10:00Z"`, `"not_after":"2026-12-19T09:00:00Z"`), hoststmt.ErrManagedBadLifetime},
		{"not_after before issued_at", in(create, `"not_after":"2026-12-19T09:10:00Z"`, `"not_after":"2026-12-19T08:59:59Z"`), hoststmt.ErrManagedBadLifetime},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st := []byte(c.st)
			if _, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedNow); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}

	// The signature is checked first, over the bytes as received.
	st := []byte(argv)
	sig := k.Sign(st)
	tampered := []byte(in(argv, `"timeout_s":30`, `"timeout_s":31`))
	other, _ := managedKey(t)
	for _, c := range []struct {
		name    string
		st, sig []byte
		pub     *compsig.PublicKey
	}{
		{"tampered byte", tampered, sig, pub},
		{"wrong key", st, other.Sign(st), pub},
		{"no key", st, sig, nil},
	} {
		if _, err := hoststmt.CheckManaged(c.st, c.sig, c.pub, managedExpect, managedNow); !errors.Is(err, hoststmt.ErrManagedBadSignature) {
			t.Errorf("%s: err = %v, want bad_signature", c.name, err)
		}
	}
}

// issued_at may lead this clock by CommandSkew and no more.
func TestCheckManagedSkewBoundary(t *testing.T) {
	k, pub := managedKey(t)
	st := []byte(managedStmt("stop", refArgs))
	if _, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedIssued.Add(-hoststmt.CommandSkew)); err != nil {
		t.Errorf("issued exactly CommandSkew ahead: %v", err)
	}
}

// The Control Room sends the same bytes again when an answer was lost, so a
// statement past its not_after still verifies; the caller judges expiry by
// Expired, after it has looked the command up in its own record.
func TestCheckManagedExpiredStillVerifies(t *testing.T) {
	k, pub := managedKey(t)
	st := []byte(managedStmt("exec", scriptArgs))
	cmd, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedIssued.Add(time.Hour))
	if err != nil {
		t.Fatalf("CheckManaged an hour after issue: %v", err)
	}
	for at, want := range map[time.Duration]bool{9*time.Minute + 59*time.Second: false, 10 * time.Minute: true, time.Hour: true} {
		if got := cmd.Expired(managedIssued.Add(at)); got != want {
			t.Errorf("Expired at issued_at+%v = %v, want %v", at, got, want)
		}
	}
}

// A kill or revoke_credentials still arrives as a host command. Each verifier
// refuses the other's statement by its type.
func TestManagedAndHostCommandsDoNotCross(t *testing.T) {
	k, pub := managedKey(t)
	host := buildCmd(validCommand())
	if _, err := hoststmt.CheckManaged(host, k.Sign(host), pub, managedExpect, testNow); !errors.Is(err, hoststmt.ErrManagedWrongType) {
		t.Errorf("host command as managed: err = %v", err)
	}
	managed := []byte(managedStmt("stop", refArgs))
	if _, err := hoststmt.Check(managed, k.Sign(managed), pub, cmdExpect, managedNow, hoststmt.NewMemoryNonceStore()); !errors.Is(err, hoststmt.ErrCmdWrongType) {
		t.Errorf("managed command as host command: err = %v", err)
	}
}

// The env vector, as the Control Room's own tests sign it, verifies, and its
// digests are the HMAC-SHA-256 of the values under the salt it carries.
func TestCheckManagedEnvVector(t *testing.T) {
	k, pub := managedKey(t)
	st := []byte(managedStmt("exec", envArgs))
	cmd, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedNow)
	if err != nil {
		t.Fatalf("CheckManaged: %v", err)
	}
	salt := []byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	if !reflect.DeepEqual(cmd.Exec.EnvSalt, salt) {
		t.Errorf("EnvSalt = %x, want %x", cmd.Exec.EnvSalt, salt)
	}
	if len(cmd.Exec.Env) != 2 {
		t.Fatalf("Env = %+v, want two entries", cmd.Exec.Env)
	}
	for _, v := range cmd.Exec.Env {
		mac := hmac.New(sha256.New, salt)
		mac.Write([]byte(envValues[v.Name]))
		if got := hex.EncodeToString(mac.Sum(nil)); got != v.Digest {
			t.Errorf("%s: HMAC of its value is %s, the vector signs %s", v.Name, got, v.Digest)
		}
	}
	if err := cmd.Exec.CheckEnv(envValues); err != nil {
		t.Errorf("CheckEnv with the signed values: %v", err)
	}
}

// CheckEnv accepts only the exact signed environment, and an error names a
// variable but never holds a value, since the caller may log it.
func TestManagedExecCheckEnv(t *testing.T) {
	k, pub := managedKey(t)
	exec := func(args string) hoststmt.ManagedExecArgs {
		st := []byte(managedStmt("exec", args))
		cmd, err := hoststmt.CheckManaged(st, k.Sign(st), pub, managedExpect, managedNow)
		if err != nil {
			t.Fatalf("CheckManaged: %v", err)
		}
		return *cmd.Exec
	}
	withEnv, noEnv := exec(envArgs), exec(argvArgs)
	const wrong = "a-wrong-value"
	for _, c := range []struct {
		name   string
		exec   hoststmt.ManagedExecArgs
		values map[string]string
		ok     bool
	}{
		{"signed values", withEnv, envValues, true},
		{"no env, nil values", noEnv, nil, true},
		{"no env, empty values", noEnv, map[string]string{}, true},
		{"wrong value", withEnv, map[string]string{"API_TOKEN": wrong, "REGION": "eu-west-1"}, false},
		{"values swapped", withEnv, map[string]string{"API_TOKEN": "eu-west-1", "REGION": "not-a-real-token"}, false},
		{"empty value", withEnv, map[string]string{"API_TOKEN": "", "REGION": "eu-west-1"}, false},
		{"missing name", withEnv, map[string]string{"API_TOKEN": "not-a-real-token"}, false},
		{"nil values", withEnv, nil, false},
		{"extra name", withEnv, map[string]string{"API_TOKEN": "not-a-real-token", "REGION": "eu-west-1", "EXTRA": wrong}, false},
		{"values to an exec with no env", noEnv, map[string]string{"REGION": "eu-west-1"}, false},
	} {
		err := c.exec.CheckEnv(c.values)
		if (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", c.name, err, c.ok)
			continue
		}
		if err == nil {
			continue
		}
		for _, v := range c.values {
			if v != "" && strings.Contains(err.Error(), v) {
				t.Errorf("%s: error %q holds the value %q", c.name, err, v)
			}
		}
	}
}
