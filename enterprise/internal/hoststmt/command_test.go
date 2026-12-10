// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// cmdFields are the command statement fields in the wire order, so a test can
// build the exact bytes a deployment would sign.
type cmdFields struct {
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

	CommandIssuedAt string `json:"command_issued_at"`
}

func validCommand() cmdFields {
	return cmdFields{
		Type:      hoststmt.CommandType,
		Connector: "conn-1",
		MachineID: "MACHINE-1",
		Sandbox:   "sbx-1",
		BootID:    "boot-1",
		Op:        hoststmt.OpKill,
		IssuedBy:  "admin@nofire.ai",
		IssuedAt:  testNow.Format(time.RFC3339),
		ExpiresAt: testNow.Add(2 * time.Minute).Format(time.RFC3339),
		Nonce:     "abcdef0123456789",

		CommandIssuedAt: testNow.Add(-time.Minute).Format(time.RFC3339),
	}
}

func buildCmd(f cmdFields) []byte {
	b, err := json.Marshal(f)
	if err != nil {
		panic(err)
	}
	return b
}

var cmdExpect = hoststmt.CommandExpect{Connector: "conn-1", MachineID: "MACHINE-1"}

func TestCheckAccepts(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	st := buildCmd(validCommand())
	cmd, err := hoststmt.Check(st, k.Sign(st), pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore())
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if cmd.Op != hoststmt.OpKill || cmd.Sandbox != "sbx-1" || cmd.Nonce != "abcdef0123456789" ||
		!cmd.CommandIssuedAt.Equal(testNow.Add(-time.Minute)) {
		t.Errorf("cmd = %+v", cmd)
	}
}

// command_issued_at is the time a command was first issued, which a
// redelivery signed afresh keeps. A command without it, with it in another
// spelling than RFC 3339 UTC to the whole second, or with it after issued_at
// is refused as malformed: the agent judges a command's age by it alone.
func TestCheckRefusesABadCommandIssuedAt(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	f := validCommand()
	missing := map[string]any{}
	b, _ := json.Marshal(f)
	if err := json.Unmarshal(b, &missing); err != nil {
		t.Fatal(err)
	}
	delete(missing, "command_issued_at")
	noKey, _ := json.Marshal(missing)

	cases := map[string][]byte{"missing": noKey}
	for name, v := range map[string]string{
		"empty":             "",
		"fractional":        testNow.Add(-time.Minute).Format(time.RFC3339Nano)[:19] + ".5Z",
		"offset":            testNow.Add(-time.Minute).In(time.FixedZone("x", 3600)).Format(time.RFC3339),
		"not a time":        "yesterday",
		"after issued_at":   testNow.Add(time.Second).Format(time.RFC3339),
		"a minute after it": testNow.Add(time.Minute).Format(time.RFC3339),
	} {
		g := f
		g.CommandIssuedAt = v
		cases[name] = buildCmd(g)
	}
	for name, st := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := hoststmt.Check(st, k.Sign(st), pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore())
			if !errors.Is(err, hoststmt.ErrCmdMalformed) {
				t.Fatalf("err = %v, want malformed", err)
			}
		})
	}

	// Equal to issued_at is a command signed once, when it was issued.
	g := f
	g.CommandIssuedAt = g.IssuedAt
	st := buildCmd(g)
	if _, err := hoststmt.Check(st, k.Sign(st), pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore()); err != nil {
		t.Errorf("command_issued_at equal to issued_at: %v", err)
	}
}

// The deployment sends boot_id "" when it does not know the sandbox's boot,
// which is every command today: Brig records no boot id. Such a command is
// valid, and its BootID is empty.
func TestCheckAcceptsAnUnknownBoot(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	f := validCommand()
	f.BootID = ""
	st := buildCmd(f)
	cmd, err := hoststmt.Check(st, k.Sign(st), pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore())
	if err != nil {
		t.Fatalf("Check refused a command with no boot_id: %v", err)
	}
	if cmd.BootID != "" || cmd.Sandbox != "sbx-1" {
		t.Errorf("cmd = %+v", cmd)
	}
}

// Every refusal reason, each with a command that is valid but for the one thing
// the case changes, so the reason word is the one the case names.
func TestCheckRefusals(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	// mutate returns the statement and the signature for a command the mutator
	// changed. The signature is over whatever bytes result, so a refusal is the
	// field's, not the signature's, unless the case is about the signature.
	mutate := func(fn func(*cmdFields)) ([]byte, []byte) {
		f := validCommand()
		fn(&f)
		st := buildCmd(f)
		return st, k.Sign(st)
	}

	cases := []struct {
		name   string
		reason string
		st     []byte
		sig    []byte
		seen   hoststmt.NonceStore
	}{
		{name: "wrong type", reason: "wrong_type", st: nil, sig: nil},
		{name: "wrong connector", reason: "wrong_connector"},
		{name: "wrong machine", reason: "wrong_machine"},
		{name: "unknown op", reason: "unknown_op"},
		{name: "not yet valid", reason: "not_yet_valid"},
		{name: "expired", reason: "expired"},
		{name: "lifetime too long", reason: "lifetime_too_long"},
		{name: "bad nonce", reason: "bad_nonce"},
		{name: "malformed", reason: "malformed"},
	}

	build := func(name string) ([]byte, []byte, hoststmt.NonceStore) {
		switch name {
		case "wrong type":
			st, sig := mutate(func(f *cmdFields) { f.Type = hoststmt.BatchType })
			return st, sig, nil
		case "wrong connector":
			st, sig := mutate(func(f *cmdFields) { f.Connector = "conn-2" })
			return st, sig, nil
		case "wrong machine":
			st, sig := mutate(func(f *cmdFields) { f.MachineID = "MACHINE-2" })
			return st, sig, nil
		case "unknown op":
			st, sig := mutate(func(f *cmdFields) { f.Op = "wipe" })
			return st, sig, nil
		case "not yet valid":
			st, sig := mutate(func(f *cmdFields) {
				f.IssuedAt = testNow.Add(2 * time.Minute).Format(time.RFC3339)
				f.ExpiresAt = testNow.Add(4 * time.Minute).Format(time.RFC3339)
			})
			return st, sig, nil
		case "expired":
			st, sig := mutate(func(f *cmdFields) {
				f.IssuedAt = testNow.Add(-4 * time.Minute).Format(time.RFC3339)
				f.ExpiresAt = testNow.Add(-1 * time.Minute).Format(time.RFC3339)
				f.CommandIssuedAt = f.IssuedAt
			})
			return st, sig, nil
		case "lifetime too long":
			st, sig := mutate(func(f *cmdFields) {
				f.ExpiresAt = testNow.Add(6 * time.Minute).Format(time.RFC3339)
			})
			return st, sig, nil
		case "bad nonce":
			st, sig := mutate(func(f *cmdFields) { f.Nonce = "short" })
			return st, sig, nil
		case "malformed":
			// A command with the right type but an extra key is malformed.
			st, _ := mutate(func(f *cmdFields) {})
			raw := string(st[:len(st)-1]) + `,"extra":1}`
			return []byte(raw), k.Sign([]byte(raw)), nil
		}
		return nil, nil, nil
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			st, sig, seen := build(c.name)
			if seen == nil {
				seen = hoststmt.NewMemoryNonceStore()
			}
			_, err := hoststmt.Check(st, sig, pub, cmdExpect, testNow, seen)
			var ce *hoststmt.RefusalError
			if !errors.As(err, &ce) || ce.Reason != c.reason {
				t.Fatalf("err = %v, want reason %q", err, c.reason)
			}
		})
	}
}

func TestCheckBadSignature(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	st := buildCmd(validCommand())
	sig := k.Sign(st)
	sig[20] ^= 1
	_, err = hoststmt.Check(st, sig, pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore())
	if !errors.Is(err, hoststmt.ErrCmdBadSignature) {
		t.Errorf("err = %v", err)
	}
}

// A command offered as a batch and a batch offered as a command are each
// refused by type, before their differing fields are read.
func TestTypeConfusion(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	cmd := buildCmd(validCommand())
	if _, err := hoststmt.Verify(cmd, k.Sign(cmd), []byte("{}"), pub, hoststmt.Expect{Connector: "conn-1", MachineID: "MACHINE-1"}); !errors.Is(err, hoststmt.ErrBatchType) {
		t.Errorf("command as batch: err = %v", err)
	}

	sk := newSignerKey(t)
	batchSt, batchSig := signBatch(t, sk, hoststmt.RouteEvents, 1, "", []byte("{}"))
	if _, err := hoststmt.Check(batchSt, batchSig, sk.pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore()); !errors.Is(err, hoststmt.ErrCmdWrongType) {
		t.Errorf("batch as command: err = %v", err)
	}
}

// A nonce acted on once is refused when it is offered again, and the refusal
// survives a restart: a new file store over the same directory still refuses.
func TestReplayAcrossRestart(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, err := compsig.ParsePublicKey(k.Public)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	now := time.Now()
	f := validCommand()
	f.IssuedAt = now.Format(time.RFC3339)
	f.ExpiresAt = now.Add(3 * time.Minute).Format(time.RFC3339)
	st := buildCmd(f)
	sig := k.Sign(st)

	store := hoststmt.NewFileNonceStore(dir, "https://my.nofire.ai")
	if _, err := hoststmt.Check(st, sig, pub, cmdExpect, now, store); err != nil {
		t.Fatalf("first Check: %v", err)
	}
	if _, err := hoststmt.Check(st, sig, pub, cmdExpect, now, store); !errors.Is(err, hoststmt.ErrCmdReplayed) {
		t.Errorf("same store: err = %v", err)
	}
	reopened := hoststmt.NewFileNonceStore(dir, "https://my.nofire.ai")
	if _, err := hoststmt.Check(st, sig, pub, cmdExpect, now, reopened); !errors.Is(err, hoststmt.ErrCmdReplayed) {
		t.Errorf("reopened store: err = %v", err)
	}
}

func TestNonceAlphabet(t *testing.T) {
	k := compsigtest.GenerateKey(t)
	pub, _ := compsig.ParsePublicKey(k.Public)
	for _, n := range []string{"has space 0000000", "has/slash0000000", strings.Repeat("a", 65), strings.Repeat("a", 15)} {
		f := validCommand()
		f.Nonce = n
		st := buildCmd(f)
		if _, err := hoststmt.Check(st, k.Sign(st), pub, cmdExpect, testNow, hoststmt.NewMemoryNonceStore()); !errors.Is(err, hoststmt.ErrCmdBadNonce) {
			t.Errorf("nonce %q: err = %v", n, err)
		}
	}
}
