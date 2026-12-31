// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/hoststmt"
)

// agentHelperEnv makes the test binary of this package one host agent run that
// takes a single containment command. script/smoke.sh runs it against the stub
// runtime, so a kill goes through the real runtime code and is read back from
// what the stub lists: the Go tests replace the ops, and an enrolled smoke host
// would need a keychain that is not the test's to fill.
//
// The first argument is "signed", a kill signed by the deployment's key, or
// "forged", the same kill signed by another key. BRIG_TEST_AGENT_STATE is the
// state directory and BRIG_TEST_AGENT_SANDBOX the sandbox to kill. The record,
// the deployment and its key live in this process; the journals, the lease and
// the nonces are written under the state directory as the agent writes them.
const agentHelperEnv = "BRIG_TEST_AGENT_HELPER"

// TestMain hands the process to agentHelper before any test runs, or to the
// exec or the terminal supervisor when it was started as one.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == ExecSupervisorCommand {
		if err := SuperviseExec(os.Args[2:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if len(os.Args) > 2 && os.Args[1] == "host" && os.Args[2] == TerminalSupervisorCommand {
		if err := SuperviseTerminal(os.Args[3:]); err != nil {
			os.Exit(1)
		}
		os.Exit(0)
	}
	if os.Getenv(agentHelperEnv) == "1" {
		os.Exit(agentHelper(os.Stdout, os.Args[1:]))
	}
	os.Exit(m.Run())
}

// agentHelper runs the agent until the deployment has the command's result,
// and the command_refused event of a forged one, and prints each as a line.
// It returns 1 when they do not arrive.
func agentHelper(out io.Writer, args []string) int {
	stateDir, sandbox := os.Getenv("BRIG_TEST_AGENT_STATE"), os.Getenv("BRIG_TEST_AGENT_SANDBOX")
	if len(args) != 1 || (args[0] != "signed" && args[0] != "forged") || stateDir == "" || sandbox == "" {
		fmt.Fprintln(os.Stderr, "usage: BRIG_TEST_AGENT_STATE=dir BRIG_TEST_AGENT_SANDBOX=name agent-helper signed|forged")
		return 2
	}
	fail := func(err error) int { fmt.Fprintln(os.Stderr, "agent helper:", err); return 1 }

	deploymentKey, err := compsig.GenerateKey()
	if err != nil {
		return fail(err)
	}
	reportKey, err := compsig.GenerateKey()
	if err != nil {
		return fail(err)
	}
	reportKeyStr, err := reportKey.MarshalString()
	if err != nil {
		return fail(err)
	}
	reportPub, err := compsig.ParsePublicKey(reportKey.Public())
	if err != nil {
		return fail(err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	stmt, _ := json.Marshal(map[string]any{
		"type": hoststmt.CommandType, "connector": testConnector, "machine_id": testMachine,
		"sandbox": sandbox, "boot_id": "smoke-boot", "op": hoststmt.OpKill, "issued_by": "smoke@example.com",
		"issued_at":  now.Format(time.RFC3339),
		"expires_at": now.Add(2 * time.Minute).Format(time.RFC3339),
		"nonce":      fmt.Sprintf("smoke-%d", now.UnixNano()),

		"command_issued_at": now.Format(time.RFC3339),
	})
	signer := deploymentKey
	if args[0] == "forged" {
		if signer, err = compsig.GenerateKey(); err != nil {
			return fail(err)
		}
	}
	sig, err := signer.Sign(stmt)
	if err != nil {
		return fail(err)
	}
	cmd := controlroom.Command{ID: "cmd-smoke-" + args[0],
		Statement: base64.StdEncoding.EncodeToString(stmt), Signature: base64.StdEncoding.EncodeToString(sig)}

	// The deployment: one poll answer with the command, then none. Every signed
	// request is verified against the host's reporting key, so a result the
	// deployment would not accept does not count as arrived.
	var (
		mu      sync.Mutex
		sent    bool
		lines   []string
		results int
		refused int
	)
	expect := batchExpect{Connector: testConnector, MachineID: testMachine, KeyID: reportKey.KeyID()}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.URL.Path == controlroom.Base+"/agent/commands/poll" {
			var cmds []controlroom.Command
			if !sent {
				cmds, sent = []controlroom.Command{cmd}, true
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"commands": append([]controlroom.Command{}, cmds...)})
			return
		}
		body, _ := io.ReadAll(r.Body)
		_, _, payload, err := openBatch(body, reportPub, expect)
		if err != nil {
			lines = append(lines, fmt.Sprintf("unverified %s: %v", r.URL.Path, err))
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if id, ok := commandResultID(r.URL.Path); ok {
			var res commandResult
			_ = json.Unmarshal(payload, &res)
			lines = append(lines, fmt.Sprintf("result %s confirmed=%t state=%s refused=%s",
				id, res.Confirmed, res.Result.State, res.Result.Refused))
			results++
			_, _ = w.Write([]byte(`{}`))
			return
		}
		switch r.URL.Path {
		case controlroom.Base + "/agent/events":
			var in struct {
				Events []controlroom.Event `json:"events"`
			}
			_ = json.Unmarshal(payload, &in)
			for _, ev := range in.Events {
				if ev.Kind == KindCommandRefused {
					lines = append(lines, fmt.Sprintf("event %s %s", ev.Kind, ev.Sandbox))
					refused++
				}
			}
			_, _ = w.Write([]byte(`{"accepted":` + itoa(len(in.Events)) + `}`))
		case controlroom.Base + "/agent/sandboxes":
			_, _ = w.Write([]byte(`{}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	rec := hostlease.HostRecord{
		Deployment: srv.URL, ConnectorID: testConnector, Host: "smoke-host", MachineID: testMachine,
		HostKey: testHostKey, Contain: hostlease.ContainAccepted,
		SigningKeyID: deploymentKey.KeyID(), SigningPublicKey: deploymentKey.Public(), SigningAlgorithm: compsig.Algorithm,
		ReportingKeyID: reportKey.KeyID(), ReportingKey: reportKeyStr, ReportingCustody: "user-readable",
	}
	store := hostlease.NewMemoryStore()
	if err := store.Save(rec); err != nil {
		return fail(err)
	}
	lease, _ := json.Marshal(map[string]any{
		"type": hostlease.LeaseType, "account": "a", "connector": rec.ConnectorID, "host": rec.Host,
		"machine_id": rec.MachineID, "user": "u",
		"issued_at":    now.Add(-time.Minute).Format(time.RFC3339),
		"expires_at":   now.Add(time.Hour).Format(time.RFC3339),
		"policy":       nil,
		"capabilities": []string{hostlease.CapabilityReport, hostlease.CapabilityContain},
	})
	leaseSig, err := deploymentKey.Sign(lease)
	if err != nil {
		return fail(err)
	}
	l, err := hostlease.VerifyLease(rec, lease, leaseSig, rec.SigningKeyID, now, nil, nil)
	if err != nil {
		return fail(err)
	}
	if err := hostlease.NewLeaseStore(stateDir).Accept(rec.Deployment, l); err != nil {
		return fail(err)
	}
	// The sandbox booted a minute ago for this deployment: its journal line and
	// its boot record name the same boot. The boot record is the helper's own,
	// since the stub runtime writes none.
	booted := now.Add(-time.Minute)
	if err := hostlease.AppendJournal(stateDir, hostlease.JournalEntry{V: 1, StartedAt: now.Format("2006-01-02T15:04:05Z"),
		Sandbox: sandbox, Deployment: rec.Deployment, BootedAt: hostlease.FormatBootedAt(booted), LeaseState: "current"}); err != nil {
		return fail(err)
	}

	cfg := Config{
		Deployment: rec.Deployment,
		StateDir:   func() (string, error) { return stateDir, nil },
		GatewayDir: func() (string, error) { return stateDir, nil },
		OpenStore:  func(context.Context) (hostlease.Store, error) { return store, nil },
		MachineID:  func() (string, error) { return testMachine, nil },
		Getenv:     func(string) string { return "" },
		// The runtime is the stub the smoke test put on PATH: the agent lists
		// the sandbox, kills it and reads it back through the real runtime
		// code.
		HTTPClient:     srv.Client(),
		Token:          func(string) hostlease.TokenResult { return hostlease.TokenResult{} },
		ReportInterval: 50 * time.Millisecond,
		boots:          func() map[string]bootInfo { return map[string]bootInfo{sandbox: {BootedAt: booted}} },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { cfg.run(ctx); close(done) }()
	arrived := func() bool {
		mu.Lock()
		defer mu.Unlock()
		return results > 0 && (args[0] == "signed" || refused > 0)
	}
	deadline := time.Now().Add(30 * time.Second)
	for !arrived() && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	fmt.Fprintln(out, strings.Join(lines, "\n"))
	if results == 0 || (args[0] == "forged" && refused == 0) {
		return fail(fmt.Errorf("the deployment has %d results and %d command_refused events", results, refused))
	}
	return 0
}
