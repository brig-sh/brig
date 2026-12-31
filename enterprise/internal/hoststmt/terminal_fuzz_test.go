// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hoststmt

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// fuzzTerminal feeds parse the bytes behind the signature check, which no
// fuzzer gets past. The seeds are the signed statements of the vectors. What
// parses must encode to the same bytes, so a statement has one spelling.
func fuzzTerminal[T any](f *testing.F, parse func([]byte) (T, bool), encode func(T) any) {
	files, err := filepath.Glob("../termwire/testdata/v1/statements/*.statement")
	if err != nil || len(files) == 0 {
		f.Fatalf("no statement to start from: %v", err)
	}
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		terminalType(b)
		v, ok := parse(b)
		if !ok {
			return
		}
		again, err := json.Marshal(encode(v))
		if err != nil || !bytes.Equal(again, b) {
			t.Errorf("%q encodes to %q, %v", b, again, err)
		}
	})
}

// A map encodes with its keys sorted, so it needs no code of the signer's.
func attachmentFields(a TerminalAttachment, typ string) map[string]any {
	return map[string]any{
		"attachment": a.Attachment, "boot_id": a.BootID, "connector": a.Connector, "epoch": a.Epoch,
		"role": a.Role, "sandbox": a.Sandbox, "session": a.Session, "type": typ,
	}
}

func FuzzTerminalGrant(f *testing.F) {
	fuzzTerminal(f, typed(TerminalGrantType, parseTerminalGrant), func(g TerminalGrant) any {
		m := attachmentFields(g.TerminalAttachment, TerminalGrantType)
		m["serial"], m["client_share"] = g.Serial, g.ClientShare
		m["issued_at"], m["not_after"] = g.IssuedAt.Format(time.RFC3339), g.NotAfter.Format(time.RFC3339)
		return m
	})
}

func FuzzTerminalHostConnect(f *testing.F) {
	fuzzTerminal(f, typed(TerminalHostConnectType, parseTerminalHostConnect), func(c TerminalHostConnect) any {
		return map[string]any{
			"audience": c.Audience, "boot_id": c.BootID, "connector": c.Connector, "nonce": c.Nonce,
			"issued_at": c.IssuedAt.Format(time.RFC3339), "session": c.Session, "type": TerminalHostConnectType,
		}
	})
}

func FuzzTerminalHostHello(f *testing.F) {
	fuzzTerminal(f, typed(TerminalHostHelloType, parseTerminalHostHello), func(h TerminalHostHello) any {
		m := attachmentFields(h.TerminalAttachment, TerminalHostHelloType)
		m["generation"], m["grant_sha256"], m["host_share"] = h.Generation, h.GrantSHA256, h.HostShare
		return m
	})
}

// typed is parse behind the check of the type, as checkTerminal calls it.
func typed[T any](want string, parse func([]byte) (T, bool)) func([]byte) (T, bool) {
	return func(b []byte) (T, bool) {
		if typ, ok := terminalType(b); !ok || typ != want {
			var none T
			return none, false
		}
		return parse(b)
	}
}
