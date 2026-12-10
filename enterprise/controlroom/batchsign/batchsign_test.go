// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package batchsign

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

func writeKeyFile(t *testing.T, mode os.FileMode, edit func(*KeyFile)) (string, *compsig.PrivateKey) {
	t.Helper()
	key, err := compsig.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	s, err := key.MarshalString()
	if err != nil {
		t.Fatal(err)
	}
	k := KeyFile{Connector: "conn-w", MachineID: "machine-1", KeyID: key.KeyID(), PrivateKey: s}
	if edit != nil {
		edit(&k)
	}
	b, err := k.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "control-room-signing.key")
	if err := os.WriteFile(p, b, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p, key
}

type statement struct {
	Connector string `json:"connector"`
	MachineID string `json:"machine_id"`
	Route     string `json:"route"`
	Seq       int64  `json:"seq"`
	Prev      string `json:"prev"`
	Custody   string `json:"custody"`
	KeyID     string `json:"key_id"`
}

// open decodes a sealed body and checks its signature with pub.
func open(t *testing.T, body []byte, pub []byte) (statement, []byte) {
	t.Helper()
	var env struct{ Statement, Signature, Payload string }
	if err := json.Unmarshal(body, &env); err != nil {
		t.Fatal(err)
	}
	st, _ := base64.StdEncoding.DecodeString(env.Statement)
	sig, _ := base64.StdEncoding.DecodeString(env.Signature)
	payload, _ := base64.StdEncoding.DecodeString(env.Payload)
	pk, err := compsig.ParsePublicKey(pub)
	if err != nil || !pk.Verify(st, sig) {
		t.Fatalf("the sealed batch does not verify with the key file's key")
	}
	var s statement
	if err := json.Unmarshal(st, &s); err != nil {
		t.Fatal(err)
	}
	return s, payload
}

// A sealed batch names the key file's connector, machine and key, at
// user-readable custody, verifies with its key, and chains: the second batch
// follows the first only after Accept, and no second batch is signed while the
// first is pending.
func TestABatchIsSignedAndChained(t *testing.T) {
	p, key := writeKeyFile(t, 0o600, nil)
	b, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	body, ct, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`))
	if err != nil || ct != hoststmt.ContentType {
		t.Fatalf("seal: %v %q", err, ct)
	}
	s, payload := open(t, body, key.Public())
	if s.Connector != "conn-w" || s.MachineID != "machine-1" || s.KeyID != key.KeyID() ||
		s.Custody != hoststmt.CustodyUserReadable || s.Route != "events" || s.Seq != 1 || s.Prev != "" ||
		string(payload) != `{"events":[]}` {
		t.Fatalf("first statement %+v payload %s", s, payload)
	}
	if _, _, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`)); !errors.Is(err, hoststmt.ErrBatchPending) {
		t.Fatalf("a second seal while the first is pending: err = %v", err)
	}
	if path, again, _, ok := b.Pending(); !ok || path != "/agent/events" || string(again) != string(body) {
		t.Fatalf("the pending batch is not the one sealed: %q %v", path, ok)
	}
	if err := b.Accept(nil); err != nil {
		t.Fatal(err)
	}
	next, _, err := b.Seal("events", "/agent/events", []byte(`{"events":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	if s3, _ := open(t, next, key.Public()); s3.Seq != 2 || s3.Prev == "" {
		t.Fatalf("the accepted batch did not chain: %+v", s3)
	}
	// A restart continues the chain from the head kept beside the key, with
	// the pending batch kept there too, to resend as it was signed.
	b2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, kept, _, ok := b2.Pending(); !ok || string(kept) != string(next) {
		t.Fatal("a restart lost the pending batch")
	}
	if err := b2.Accept(nil); err != nil {
		t.Fatal(err)
	}
	cont, _, err := b2.Seal("events", "/agent/events", []byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if s4, _ := open(t, cont, key.Public()); s4.Seq != 3 {
		t.Fatalf("a restart forked the chain: seq %d", s4.Seq)
	}
}

// A key file others can read, a link in its place, a key that is not the
// one the file names, or an unknown field is refused, and nothing signs.
func TestAKeyFileThatCannotBeTrustedIsRefused(t *testing.T) {
	p, _ := writeKeyFile(t, 0o644, nil)
	if _, err := Open(p); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("mode 0644: %v", err)
	}
	other, _ := compsig.GenerateKey()
	p, _ = writeKeyFile(t, 0o600, func(k *KeyFile) { k.KeyID = other.KeyID() })
	if _, err := Open(p); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("another key id: %v", err)
	}
	p, _ = writeKeyFile(t, 0o600, func(k *KeyFile) { k.MachineID = "" })
	if _, err := Open(p); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("no machine id: %v", err)
	}
	real, _ := writeKeyFile(t, 0o600, nil)
	link := filepath.Join(t.TempDir(), "control-room-signing.key")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(link); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("a link in place of the key file: %v", err)
	}
	extra := filepath.Join(t.TempDir(), "k")
	if err := os.WriteFile(extra, []byte(`{"v":1,"connector":"c","machine_id":"m","key_id":"x","private_key":"y","token":"z"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(extra); !errors.Is(err, ErrKeyFile) {
		t.Fatalf("an unknown field: %v", err)
	}
}
