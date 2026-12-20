// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/cli"
)

// hostcmdHelperEnv makes the test binary of this package one run of brig host
// verify over a journal holding a good receipt and a forged one, or two runs
// of brig host leave over a managed record, so
// script/smoke.sh can exercise the real command without a keychain: the record,
// the pinned key and the journal live in this process. The Go tests cover the
// same ground with injected seams; this is the end-to-end check.
const hostcmdHelperEnv = "BRIG_TEST_HOSTCMD_HELPER"

var smokeTime = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

// TestMain hands the process to hostcmdHelper before any test runs.
func TestMain(m *testing.M) {
	if os.Getenv(hostcmdHelperEnv) == "1" {
		os.Exit(hostcmdHelper(os.Args[1:]))
	}
	os.Exit(m.Run())
}

func hostcmdHelper(args []string) int {
	if len(args) != 1 || (args[0] != "verify" && args[0] != "leave") {
		fmt.Fprintln(os.Stderr, "usage: BRIG_TEST_HOSTCMD_HELPER=1 helper verify|leave")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "hostcmd helper:", err); return 2 }

	key, err := compsig.GenerateKey()
	if err != nil {
		return fail(err)
	}
	forger, err := compsig.GenerateKey()
	if err != nil {
		return fail(err)
	}
	dep, err := nofireauth.ParseDeployment("https://smoke.nofire.ai")
	if err != nil {
		return fail(err)
	}
	depStr := dep.String()

	rec := hostlease.HostRecord{
		Deployment: depStr, ConnectorID: "c-smoke", Host: "smoke-host", MachineID: "m-smoke",
		HostKey: "smoke-host-key", SigningKeyID: key.KeyID(), SigningPublicKey: key.Public(),
		SigningAlgorithm: compsig.Algorithm,
	}
	if args[0] == "leave" {
		rec.Managed, rec.Contain = true, hostlease.ContainAccepted
	}
	store := hostlease.NewMemoryStore()
	if err := store.Save(rec); err != nil {
		return fail(err)
	}
	tmp, err := os.MkdirTemp("", "hostcmd-smoke")
	if err != nil {
		return fail(err)
	}
	defer os.RemoveAll(tmp)
	leases := hostlease.NewLeaseStore(tmp)

	openStore = func() (hostlease.Store, error) { return store, nil }
	openLeases = func() (*hostlease.LeaseStore, error) { return leases, nil }
	getenv = func(string) string { return "" }
	now = func() time.Time { return smokeTime }
	stdoutIsTerminal = func() bool { return false }

	sd := filepath.Dir(leases.Dir())
	if args[0] == "leave" {
		// The second run finds no record, says so, and exits 0 too.
		if err := hostCmd(os.Stdout, []string{"leave", depStr}); err != nil {
			return cli.ExitCode(err)
		}
		if _, err := store.Load(depStr); err == nil {
			return fail(fmt.Errorf("the record is still kept"))
		}
		return cli.ExitCode(hostCmd(os.Stdout, []string{"leave", depStr}))
	}
	path := hostlease.ReportFilesFor(sd, depStr).Receipts
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fail(err)
	}
	good := smokeReceiptLine(key, "c-smoke", "acct-smoke", 1, 10, 12)
	forged := smokeReceiptLine(forger, "c-smoke", "acct-smoke", 2, 13, 13)
	if err := writeChainedJournal(path, []hostagent.ReceiptLine{good, forged}); err != nil {
		return fail(err)
	}

	err = hostCmd(os.Stdout, []string{"verify", depStr})
	return cli.ExitCode(err)
}

// smokeReceiptLine is a journal line whose receipt signKey signed for the batch
// the line records.
func smokeReceiptLine(signKey *compsig.PrivateKey, connector, account string, seq, from, to int64) hostagent.ReceiptLine {
	digest := digestFor(seq)
	stmt := receiptStatementBytes(account, connector, seq, digest, from, to, smokeTime)
	sig, err := signKey.Sign(stmt)
	if err != nil {
		panic(err)
	}
	return hostagent.ReceiptLine{
		BatchDigest: digest, BatchSeq: seq, Route: "events",
		SentAt:  smokeTime.UTC().Format(time.RFC3339),
		Receipt: &hostagent.ReceiptBytes{Statement: b64(stmt), Signature: b64(sig)},
	}
}

// writeChainedJournal writes lines to path, chaining each by the digest of the
// one before.
func writeChainedJournal(path string, lines []hostagent.ReceiptLine) error {
	var buf bytes.Buffer
	prev := ""
	for _, l := range lines {
		l.Prev = prev
		l.Raw = nil
		raw, err := json.Marshal(l)
		if err != nil {
			return err
		}
		buf.Write(raw)
		buf.WriteByte('\n')
		sum := sha256.Sum256(raw)
		prev = "sha256:" + hex.EncodeToString(sum[:])
	}
	return os.WriteFile(path, buf.Bytes(), 0o600)
}
