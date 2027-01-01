// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig"
	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostagent"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
	"github.com/brig-sh/brig/enterprise/internal/nofireauth"
	"github.com/brig-sh/brig/internal/cli"
)

const (
	secretKey       = "hk-SECRET-host-key"
	pubBytes        = "PUBLIC-KEY-BYTES-0123"
	secretReportKey = "rk-SECRET-reporting-private-key"
	signedIn        = "https://my.nofire.ai"
	other           = "https://other.example.com"
)

// setup replaces the seams: a memory store holding recs, a terminal answer and
// BRIG_NOFIRE_URL empty.
func setup(t *testing.T, terminal bool, recs ...hostlease.HostRecord) {
	t.Helper()
	st := hostlease.NewMemoryStore()
	for _, r := range recs {
		if err := st.Save(r); err != nil {
			t.Fatal(err)
		}
	}
	oo, ot, og, ol, on, otpm := openStore, stdoutIsTerminal, getenv, openLeases, now, hostTPM
	t.Cleanup(func() { openStore, stdoutIsTerminal, getenv, openLeases, now, hostTPM = oo, ot, og, ol, on, otpm })
	// No test opens the real TPM; one that needs a TPM puts a fake here.
	hostTPM = nil
	leases := hostlease.NewLeaseStore(t.TempDir())
	openLeases = func() (*hostlease.LeaseStore, error) { return leases, nil }
	now = func() time.Time { return leaseNow }
	openStore = func() (hostlease.Store, error) { return st, nil }
	stdoutIsTerminal = func() bool { return terminal }
	getenv = func(string) string { return "" }
}

func rec(dep string, reportOnly bool, team string) hostlease.HostRecord {
	return hostlease.HostRecord{
		Deployment: dep, ConnectorID: "c-42", Host: "dev-laptop", MachineID: "m1",
		Team: team, ReportOnly: reportOnly, HostKey: secretKey,
		SigningKeyID: "k-7", SigningPublicKey: []byte(pubBytes), SigningAlgorithm: compsig.Algorithm,
		ReportingKeyID: "r-9", ReportingKey: secretReportKey, ReportingCustody: "user-readable",
		EnrolledAt: time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC),
	}
}

// ed25519Rec is rec as written before Brig pinned the signing algorithm.
func ed25519Rec(dep string) hostlease.HostRecord {
	r := rec(dep, true, "sre")
	r.SigningAlgorithm = ""
	return r
}

// noReportKey is rec as written before the host had its own signing key.
func noReportKey(dep string) hostlease.HostRecord {
	r := rec(dep, true, "sre")
	r.ReportingKeyID, r.ReportingKey, r.ReportingCustody = "", "", ""
	return r
}

// withTeams is rec as a login that kept the team list writes it. Team holds
// what the server sent as the one team, which the list supersedes.
func withTeams(dep string, teams ...string) hostlease.HostRecord {
	r := rec(dep, true, "")
	if len(teams) != 0 {
		r.Team = teams[0]
	}
	r.Teams = teams
	return r
}

func canon(t *testing.T, raw string) string {
	t.Helper()
	d, err := nofireauth.ParseDeployment(raw)
	if err != nil {
		t.Fatal(err)
	}
	return d.String()
}

func TestStatus(t *testing.T) {
	def, oth := canon(t, signedIn), canon(t, other)
	accepted := rec(def, true, "sre")
	accepted.Contain = hostlease.ContainAccepted
	declined := rec(def, true, "sre")
	declined.Contain = hostlease.ContainDeclined
	tests := []struct {
		name    string
		recs    []hostlease.HostRecord
		args    []string
		want    []string
		notWant []string
	}{
		{"enrolled", []hostlease.HostRecord{rec(def, true, "sre")}, []string{"status"},
			[]string{"Deployment:", def, "dev-laptop", "c-42", "sre", "can report and nothing else", "2026-03-04T05:06:07Z", "Signing key:      k-7 (mldsa87-ecdsa-p384)", "Reporting key:    r-9 (user-readable)", "Lease state:      none", "Lease expiry:     none"}, nil},
		{"no reporting key", []hostlease.HostRecord{noReportKey(def)}, []string{"status"},
			[]string{"Reporting key:    none; run brig login to mint one"}, nil},
		{"no team", []hostlease.HostRecord{rec(def, true, "")}, []string{"status"},
			[]string{"Teams:            none"}, []string{"Team:"}},
		{"two teams", []hostlease.HostRecord{withTeams(def, "sre", "payments")}, []string{"status"},
			[]string{"Teams:            sre, payments"}, nil},
		{"one team", []hostlease.HostRecord{withTeams(def, "sre")}, []string{"status"},
			[]string{"Teams:            sre\n"}, nil},
		{"no teams in the list", []hostlease.HostRecord{withTeams(def)}, []string{"status"},
			[]string{"Teams:            none"}, nil},
		{"an old record with only a team", []hostlease.HostRecord{rec(def, true, "sre")}, []string{"status"},
			[]string{"Teams:            sre\n"}, []string{"Team:"}},
		{"a team slug with a control character", []hostlease.HostRecord{withTeams(def, "sre\x1b[2J", "ops")}, []string{"status"},
			[]string{"Teams:            sre", ", ops"}, []string{"\x1b"}},
		{"enrolled before the composite key", []hostlease.HostRecord{ed25519Rec(def)}, []string{"status"},
			[]string{"Signing key:      k-7 (ed25519)"}, nil},
		{"not report only", []hostlease.HostRecord{rec(def, false, "sre")}, []string{"status"},
			[]string{"not limited to reporting"}, []string{"can report and nothing else"}},
		{"containment accepted", []hostlease.HostRecord{accepted}, []string{"status"},
			[]string{"report-only; takes a signed kill or credential revoke"}, []string{"can report and nothing else"}},
		{"containment declined", []hostlease.HostRecord{declined}, []string{"status"},
			[]string{"can report and nothing else"}, []string{"takes a signed kill"}},
		{"named deployment differs", []hostlease.HostRecord{rec(def, true, "sre"), rec(oth, true, "ops")}, []string{"status", other},
			[]string{oth, "ops"}, []string{"sre"}},
		{"not enrolled", nil, []string{"status"},
			[]string{"not enrolled", "brig login enrolls it"}, []string{"dev-laptop"}},
		{"named deployment not enrolled", []hostlease.HostRecord{rec(def, true, "sre")}, []string{"status", other},
			[]string{"not enrolled", oth}, []string{"dev-laptop"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup(t, true, tc.recs...)
			var out bytes.Buffer
			if err := hostCmd(&out, tc.args); err != nil {
				t.Fatal(err)
			}
			got := out.String()
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("output lacks %q:\n%s", w, got)
				}
			}
			for _, w := range append(tc.notWant, secretKey, pubBytes, secretReportKey) {
				if strings.Contains(got, w) {
					t.Errorf("output holds %q:\n%s", w, got)
				}
			}
		})
	}
}

// Status reports whether the agent runs, when it last reported, and why it
// stopped.
func TestStatusShowsAgentState(t *testing.T) {
	def := canon(t, signedIn)
	setup(t, true, rec(def, true, "sre"))
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	stateDir := filepath.Dir(ls.Dir())
	if err := os.MkdirAll(filepath.Join(stateDir, "host"), 0o700); err != nil {
		t.Fatal(err)
	}
	// A report state file stands in for a last report, and a stop marker for a
	// refusal; no lock is held, so the agent reads as not running.
	if err := os.WriteFile(hostlease.ReportFilesFor(stateDir, def).State, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := hostlease.WriteStopMarker(stateDir, def, "reporting_not_granted", leaseNow); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, w := range []string{"Agent:            not running", "Last reported:", "Agent stopped:    reporting_not_granted"} {
		if !strings.Contains(got, w) {
			t.Errorf("status lacks %q:\n%s", w, got)
		}
	}
}

// Status shows the containment answer and the last command, its text cleaned;
// a command for another deployment is not shown.
func TestStatusShowsTheLastCommand(t *testing.T) {
	def := canon(t, signedIn)
	r := rec(def, true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(ls.Dir()), "host")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := `{"time":"2026-11-29T12:00:00Z","deployment":"` + def + `","id":"c1","op":"kill","sandbox":"brig-a","issued_by":"alice@example.com","outcome":"confirmed","reason":"","state":"stopped"}
{"time":"2026-11-29T12:01:00Z","deployment":"` + def + `","id":"c2","op":"kill","sandbox":"brig-b","issued_by":"eve\u001b[2J","outcome":"refused","reason":"bad_signature"}
{"time":"2026-11-29T12:02:00Z","deployment":"https://other.example","id":"c3","op":"kill","sandbox":"brig-c","issued_by":"bob","outcome":"confirmed","reason":""}
`
	if err := os.WriteFile(filepath.Join(dir, hostagent.CommandsJournalName), []byte(journal), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, w := range []string{"Containment:      accepted", "Last command:     kill brig-b by eve", "at 2026-11-29T12:01:00Z: refused (bad_signature)"} {
		if !strings.Contains(got, w) {
			t.Errorf("status lacks %q:\n%s", w, got)
		}
	}
	if strings.ContainsRune(got, 0x1b) || strings.Contains(got, "brig-c") {
		t.Errorf("status shows an uncleaned issuer or another deployment's command:\n%s", got)
	}
}

// Status shows no last command when the command journal cannot be read, as a
// line past the failure may be the last one. It says that the journal could
// not be read and why, and still shows the rest.
func TestStatusShowsNoLastCommandWhenTheJournalCannotBeRead(t *testing.T) {
	def := canon(t, signedIn)
	r := rec(def, true, "sre")
	r.Contain = hostlease.ContainAccepted
	setup(t, true, r)
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	// A directory in the journal's place cannot be read, for root either.
	if err := os.MkdirAll(filepath.Join(filepath.Dir(ls.Dir()), "host", hostagent.CommandsJournalName), 0o700); err != nil {
		t.Fatal(err)
	}
	got := hostStatus(t)
	for _, w := range []string{"Containment:      accepted", "Last command:     not known: the host command journal could not be read: ", "Lease state:"} {
		if !strings.Contains(got, w) {
			t.Errorf("status lacks %q:\n%s", w, got)
		}
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var doc statusDocument
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Data.LastCommand != nil || doc.Data.LastCommandUnread == "" {
		t.Errorf("status --json shows %+v, unread %q; want no command and the reason", doc.Data.LastCommand, doc.Data.LastCommandUnread)
	}
}

// A command taken before this enrollment is not shown: the deployment at the
// same URL may be another one since the host last logged in, with its own
// commands.
func TestStatusHidesCommandsFromBeforeTheEnrollment(t *testing.T) {
	def := canon(t, signedIn)
	r := rec(def, true, "sre")
	r.Contain = hostlease.ContainAccepted
	r.EnrolledAt = time.Date(2026, 11, 29, 12, 1, 0, 0, time.UTC)
	setup(t, true, r)
	ls, err := openLeases()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(filepath.Dir(ls.Dir()), "host")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	journal := `{"time":"2026-11-29T12:00:00Z","deployment":"` + def + `","id":"c1","op":"kill","sandbox":"brig-a","issued_by":"alice@example.com","outcome":"confirmed","reason":"","state":"stopped"}
`
	path := filepath.Join(dir, hostagent.CommandsJournalName)
	if err := os.WriteFile(path, []byte(journal), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, "Last command") || strings.Contains(got, "brig-a") {
		t.Errorf("status shows a command from before the enrollment:\n%s", got)
	}

	// A command taken when the host enrolled is this enrollment's.
	journal += `{"time":"2026-11-29T12:01:00Z","deployment":"` + def + `","id":"c2","op":"kill","sandbox":"brig-b","issued_by":"bob@example.com","outcome":"confirmed","reason":"","state":"stopped"}
`
	if err := os.WriteFile(path, []byte(journal), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); !strings.Contains(got, "Last command:     kill brig-b by bob@example.com") {
		t.Errorf("status lacks the command taken at enrollment:\n%s", got)
	}
}

func TestStatusJSON(t *testing.T) {
	def := canon(t, signedIn)
	setup(t, false, rec(def, true, "sre"))
	for _, args := range [][]string{{"status", "--json"}, {"status", def, "--json"}, {"status", "--json", def}} {
		var out bytes.Buffer
		if err := hostCmd(&out, args); err != nil {
			t.Fatalf("%v: %v", args, err)
		}
		got := out.String()
		for _, w := range []string{secretKey, pubBytes, secretReportKey, "host_key", "signing_public_key", `"reporting_key"`} {
			if strings.Contains(got, w) {
				t.Errorf("%v: JSON holds %q:\n%s", args, w, got)
			}
		}
		var doc struct {
			APIVersion, Kind string
			Data             map[string]any
		}
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, got)
		}
		d := doc.Data
		if doc.Kind != "HostStatus" || d["deployment"] != def || d["host"] != "dev-laptop" || d["connector_id"] != "c-42" ||
			d["team"] != "sre" || d["report_only"] != true || d["signing_key_id"] != "k-7" || d["signing_algorithm"] != compsig.Algorithm ||
			d["reporting_key_id"] != "r-9" || d["reporting_custody"] != "user-readable" || d["enrolled_at"] != "2026-03-04T05:06:07Z" {
			t.Errorf("%v: unexpected data %v", args, d)
		}
		if l, _ := d["lease"].(map[string]any); l["state"] != "none" || l["expiry"] != "none" || l["policy_scope"] != "none" || l["policy_revision"] != "none" {
			t.Errorf("lease = %v", d["lease"])
		}
	}
	// The team list, and the one team of a record from before the list.
	for _, tc := range []struct {
		name string
		rec  hostlease.HostRecord
		team any
		want []any
	}{
		{"two teams", withTeams(def, "sre", "payments"), "sre", []any{"sre", "payments"}},
		{"an old record with only a team", rec(def, true, "sre"), "sre", []any{"sre"}},
		{"no team", rec(def, true, ""), nil, nil},
	} {
		setup(t, false, tc.rec)
		var out bytes.Buffer
		if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var doc struct{ Data map[string]any }
		if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got, has := doc.Data["teams"]
		if tc.want == nil {
			if has {
				t.Errorf("%s: teams = %v, want it omitted", tc.name, got)
			}
		} else if fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("%s: teams = %v, want %v", tc.name, got, tc.want)
		}
		if doc.Data["team"] != tc.team {
			t.Errorf("%s: team = %v, want %v", tc.name, doc.Data["team"], tc.team)
		}
	}
	// Not enrolled, in JSON.
	setup(t, false)
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), `"enrolled": false`) || strings.Contains(out.String(), "lease") {
		t.Errorf("not enrolled JSON:\n%s", out.String())
	}
}

func TestStatusErrors(t *testing.T) {
	setup(t, true)
	openStore = func() (hostlease.Store, error) { return nil, hostlease.ErrNoKeychain }
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err == nil || !strings.Contains(err.Error(), "keychain") {
		t.Errorf("no keychain: %v", err)
	}
	for _, args := range [][]string{{"status", "a", "b"}, {"status", "--nope"}, {"env", "--json"}, {"nope"}, {}} {
		if err := hostCmd(&out, args); err == nil {
			t.Errorf("%v: want an error", args)
		}
	}
}

func TestEnv(t *testing.T) {
	def, oth := canon(t, signedIn), canon(t, other)
	good := rec(def, true, "sre")
	badKey := rec(def, true, "sre")
	badKey.HostKey = "line1\nINJECT=1"
	tests := []struct {
		name     string
		terminal bool
		recs     []hostlease.HostRecord
		args     []string
		wantOut  string
		wantErr  string
	}{
		{"pipe", false, []hostlease.HostRecord{good}, []string{"env"}, EnvName + "=" + secretKey + "\n", ""},
		{"pipe named deployment", false, []hostlease.HostRecord{good, rec(oth, true, "")}, []string{"env", other}, EnvName + "=" + secretKey + "\n", ""},
		{"terminal", true, []hostlease.HostRecord{good}, []string{"env"}, "", `brig host env > "$TMPDIR/agent.env"`},
		{"terminal without record", true, nil, []string{"env"}, "", "terminal"},
		{"not enrolled", false, nil, []string{"env"}, "", "not enrolled"},
		{"named deployment not enrolled", false, []hostlease.HostRecord{good}, []string{"env", other}, "", "not enrolled"},
		{"unusable key", false, []hostlease.HostRecord{badKey}, []string{"env"}, "", "no usable host key"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			setup(t, tc.terminal, tc.recs...)
			var out bytes.Buffer
			err := hostCmd(&out, tc.args)
			if out.String() != tc.wantOut {
				t.Errorf("stdout = %q, want %q", out.String(), tc.wantOut)
			}
			if (err != nil) != (tc.wantErr != "") || (err != nil && !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
			}
			// The command returns its error and the program prints it on
			// stderr, so the error text is what stderr would carry.
			if err != nil {
				for _, w := range []string{secretKey, "INJECT"} {
					if strings.Contains(err.Error(), w) {
						t.Errorf("error holds the key: %v", err)
					}
				}
			}
			if tc.terminal && strings.Contains(out.String(), secretKey) {
				t.Error("a terminal got the key")
			}
		})
	}
}

// A store that fails with text that holds the key must not put it in the error.
func TestEnvStoreErrorHasNoKey(t *testing.T) {
	setup(t, false)
	openStore = func() (hostlease.Store, error) { return nil, errors.New("backend said " + secretKey) }
	var out bytes.Buffer
	err := hostCmd(&out, []string{"env"})
	if err == nil || out.Len() != 0 {
		t.Fatalf("err = %v, out = %q", err, out.String())
	}
}

func TestHostHelp(t *testing.T) {
	cmds := Commands()
	if len(cmds) != 1 || cmds[0].Verb != "host" {
		t.Fatalf("commands = %v", cmds)
	}
	c := cmds[0]
	for _, flag := range []string{"--help", "-h", "help"} {
		var out bytes.Buffer
		if err := c.Run(&out, []string{flag}); err != nil || out.String() != c.Usage {
			t.Errorf("%s: err %v, out %q", flag, err, out.String())
		}
	}
	for _, sub := range []string{"status", "env", "verify", "enroll", "serve", "leave"} {
		if !strings.Contains(c.Usage, "brig host "+sub) || !strings.Contains(c.Synopsis, "brig host "+sub) {
			t.Errorf("help does not list %s", sub)
		}
		var out bytes.Buffer
		if err := c.Run(&out, []string{sub, "--help"}); err != nil || out.String() != c.Usage {
			t.Errorf("%s --help: err %v", sub, err)
		}
	}
	if got := c.Complete(nil, ""); len(got) != 7 || got[0] != "status" || got[1] != "env" || got[2] != "verify" || got[3] != "introspection" || got[4] != "enroll" || got[5] != "serve" || got[6] != "leave" {
		t.Errorf("completion = %v", got)
	}
	if got := c.Complete([]string{"leave"}, "-"); len(got) != 1 || got[0] != "--unreadable" {
		t.Errorf("leave completion = %v", got)
	}
	for _, w := range []string{"--unreadable deletes such a record and\nnothing else: if it was a laptop's, that throws away the policy its runs\nobeyed and the signing key it pinned", "sends nothing to the deployment"} {
		if !strings.Contains(c.Usage, w) {
			t.Errorf("help lacks %q", w)
		}
	}
}

// The terminal check is a real one by default: this test's stdout is not a
// terminal when the suite runs under go test with output captured, so only
// the seam's presence is pinned.
func TestDefaultTerminalCheckIsSet(t *testing.T) {
	if stdoutIsTerminal == nil || os.Stdout == nil {
		t.Fatal("no terminal check")
	}
}

var leaseNow = time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)

const leaseDoc = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: team-egress
spec:
  egress:
    default: deny
`

// signedLease is a lease for r, signed with key, issued at issued and
// expiring after the lifetime given.
func signedLease(t *testing.T, r hostlease.HostRecord, key compsigtest.Key, issued time.Time, life time.Duration, policy any) hostlease.Signed {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"type": hostlease.LeaseType, "account": "a", "connector": r.ConnectorID, "host": r.Host,
		"machine_id": r.MachineID, "user": "u",
		"issued_at": issued.Format(time.RFC3339), "expires_at": issued.Add(life).Format(time.RFC3339),
		"policy": policy,
	})
	if err != nil {
		t.Fatal(err)
	}
	return hostlease.Signed{Statement: b, Signature: key.Sign(b), KeyID: r.SigningKeyID}
}

func keep(t *testing.T, r hostlease.HostRecord, sg hostlease.Signed) {
	t.Helper()
	l, err := hostlease.VerifyLease(r, sg.Statement, sg.Signature, sg.KeyID, leaseNow, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ls, _ := openLeases()
	if err := ls.Accept(r.Deployment, l); err != nil {
		t.Fatal(err)
	}
}

func TestStatusShowsTheVerifiedStoredLease(t *testing.T) {
	def := canon(t, signedIn)
	key := compsigtest.GenerateKey(t)
	r := rec(def, true, "sre")
	r.SigningPublicKey = key.Public
	policy := map[string]any{"scope": "team", "revision": 12, "digest": "ab", "head_seq": 5, "document": leaseDoc}

	for _, tc := range []struct {
		name   string
		issued time.Time
		life   time.Duration
		state  string
		expiry string
	}{
		{"current", leaseNow.Add(-time.Minute), 15 * time.Minute, "current", "2026-11-29T12:14:00Z"},
		{"expired", leaseNow.Add(-3 * time.Hour), time.Hour, "expired", "2026-11-29T10:00:00Z"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setup(t, false, r)
			keep(t, r, signedLease(t, r, key, tc.issued, tc.life, policy))
			var out bytes.Buffer
			if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
				t.Fatal(err)
			}
			var doc struct{ Data struct{ Lease LeaseFields } }
			if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
				t.Fatal(err)
			}
			want := LeaseFields{State: tc.state, Expiry: tc.expiry, PolicyScope: "team", PolicyRevision: "12"}
			if doc.Data.Lease != want {
				t.Errorf("lease = %+v, want %+v", doc.Data.Lease, want)
			}
			out.Reset()
			if err := hostCmd(&out, []string{"status"}); err != nil {
				t.Fatal(err)
			}
			for _, w := range []string{"Lease state:      " + tc.state, "Lease expiry:     " + tc.expiry, "Policy scope:     team", "Policy revision:  12"} {
				if !strings.Contains(out.String(), w) {
					t.Errorf("output lacks %q:\n%s", w, out.String())
				}
			}
		})
	}
}

// A stored lease whose policy is routes only binds nothing: a run under it goes
// under the local policies. Status shows the lease and no policy scope or
// revision, as for a lease with no policy, so it never names a policy no run
// is bound to.
func TestStatusNamesNoPolicyForALeasePolicyThatBindsNothing(t *testing.T) {
	def := canon(t, signedIn)
	key := compsigtest.GenerateKey(t)
	r := rec(def, true, "sre")
	r.SigningPublicKey = key.Public
	setup(t, false, r)
	doc := "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata:\n  name: p\nspec:\n  routes:\n    - preset: anthropic\n"
	policy := map[string]any{"scope": "team", "revision": 12, "digest": "ab", "head_seq": 5, "document": doc}
	keep(t, r, signedLease(t, r, key, leaseNow.Add(-time.Minute), 15*time.Minute, policy))
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var got struct{ Data struct{ Lease LeaseFields } }
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := LeaseFields{State: "current", Expiry: "2026-11-29T12:14:00Z", PolicyScope: "none", PolicyRevision: "none"}
	if got.Data.Lease != want {
		t.Errorf("lease = %+v, want %+v", got.Data.Lease, want)
	}
	out.Reset()
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Lease state:      current", "Policy scope:     none", "Policy revision:  none"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
}

// A stored lease that does not verify with the pinned key is never shown.
func TestStatusHidesALeaseThatDoesNotVerify(t *testing.T) {
	def := canon(t, signedIn)
	forgerKey := compsigtest.GenerateKey(t)
	r := rec(def, true, "sre")
	r.SigningPublicKey = compsigtest.GenerateKey(t).Public
	setup(t, false, r)
	// Accept takes only a verified lease, so verify the forgery against a
	// record that pins the forger's key, then store it for the real record.
	forger := r
	forger.SigningPublicKey = forgerKey.Public
	policy := map[string]any{"scope": "team", "revision": 12, "digest": "ab", "head_seq": 5, "document": leaseDoc}
	keep(t, forger, signedLease(t, r, forgerKey, leaseNow.Add(-time.Minute), 15*time.Minute, policy))
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Lease state:      none", "Policy scope:     none"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "team") {
		t.Errorf("an unverified lease was shown:\n%s", out.String())
	}
}

func TestStatusOfARevokedMarker(t *testing.T) {
	def := canon(t, signedIn)
	st := hostlease.NewMemoryStore()
	if err := hostlease.MarkRevoked(st, def, leaseNow); err != nil {
		t.Fatal(err)
	}
	setup(t, false)
	openStore = func() (hostlease.Store, error) { return st, nil }
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range []string{"Revoked:", "2026-11-29T12:00:00Z", "Lease state:      revoked"} {
		if !strings.Contains(out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, out.String())
		}
	}
	if strings.Contains(out.String(), "0001-01-01") {
		t.Errorf("an empty enrollment time was printed:\n%s", out.String())
	}
}

// A revoked marker wins over a stored lease that is still current.
func TestStatusRevokedMarkerWinsOverAKeptLease(t *testing.T) {
	def := canon(t, signedIn)
	key := compsigtest.GenerateKey(t)
	r := rec(def, true, "sre")
	r.SigningPublicKey = key.Public
	policy := map[string]any{"scope": "team", "revision": 12, "digest": "ab", "head_seq": 5, "document": leaseDoc}
	setup(t, false, r)
	keep(t, r, signedLease(t, r, key, leaseNow.Add(-time.Minute), 15*time.Minute, policy))
	st, err := openStore()
	if err != nil {
		t.Fatal(err)
	}
	if err := hostlease.MarkRevoked(st, def, leaseNow); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := hostCmd(&out, []string{"status", "--json"}); err != nil {
		t.Fatal(err)
	}
	var doc struct{ Data struct{ Lease LeaseFields } }
	if err := json.Unmarshal(out.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Data.Lease.State != "revoked" {
		t.Errorf("json lease = %+v, want state revoked", doc.Data.Lease)
	}
	out.Reset()
	if err := hostCmd(&out, []string{"status"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Lease state:      revoked") || strings.Contains(out.String(), "current") {
		t.Errorf("text status:\n%s", out.String())
	}
}

// A bad flag or a second URL is the same usage error, exit 2, whichever
// subcommand it is given to: status and env once exited 1 where verify
// exited 2.
func TestEverySubcommandGivesAUsageErrorTheSameExitCode(t *testing.T) {
	for _, args := range [][]string{
		{"status", "--bogus"}, {"env", "--bogus"}, {"verify", "--bogus"},
		{"status", "https://a.example", "https://b.example"},
		{"env", "https://a.example", "https://b.example"},
		{"verify", "https://a.example", "https://b.example"},
	} {
		var out bytes.Buffer
		if err := hostCmd(&out, args); cli.ExitCode(err) != 2 {
			t.Errorf("%q: exit = %d (%v), want 2", args, cli.ExitCode(err), err)
		}
	}
}
