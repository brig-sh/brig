// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// touchJournal creates an empty run journal, so an agent that scans it before a
// line is written starts at offset zero and later reads the line, rather than
// starting at a non-empty file's end and skipping it as history.
func touchJournal(t *testing.T, stateDir string) {
	t.Helper()
	dir := filepath.Join(stateDir, hostlease.HostDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, hostlease.JournalName), nil, 0o600); err != nil {
		t.Fatal(err)
	}
}

// testBoot is when the tests' sandboxes booted, unless a test says otherwise.
var testBoot = testNow.Add(-time.Hour)

// journal writes one run journal line under stateDir, for a run that booted
// the sandbox at testBoot.
func journal(t *testing.T, stateDir, sandbox, deployment string) {
	t.Helper()
	journalBoot(t, stateDir, sandbox, deployment, hostlease.FormatBootedAt(testBoot))
}

// journalBoot writes one run journal line under stateDir with bootedAt as its
// booted_at, or with none when bootedAt is empty.
func journalBoot(t *testing.T, stateDir, sandbox, deployment, bootedAt string) {
	t.Helper()
	e := hostlease.JournalEntry{V: 1, StartedAt: testNow.Format("2006-01-02T15:04:05Z"), Sandbox: sandbox,
		Deployment: deployment, BootedAt: bootedAt, LeaseState: "current", PolicyScope: relaxScope}
	if err := hostlease.AppendJournal(stateDir, e); err != nil {
		t.Fatal(err)
	}
}

// journalRef writes one run journal line like journalBoot, with ref as the run's
// ref, so a test can see which ref a bound boot reports.
func journalRef(t *testing.T, stateDir, sandbox, deployment, bootedAt, ref string) {
	t.Helper()
	e := hostlease.JournalEntry{V: 1, StartedAt: testNow.Format("2006-01-02T15:04:05Z"), Sandbox: sandbox,
		Deployment: deployment, BootedAt: bootedAt, Ref: ref, LeaseState: "current"}
	if err := hostlease.AppendJournal(stateDir, e); err != nil {
		t.Fatal(err)
	}
}

// bootsImage is boot records that say every sandbox rt lists booted at testBoot
// with the given digest, verification outcome and mode.
func bootsImage(rt sandboxRuntime, digest, outcome, mode string) func() map[string]bootInfo {
	return func() map[string]bootInfo {
		out := map[string]bootInfo{}
		if f, ok := rt.(*fakeRuntime); ok && f != nil {
			for _, l := range f.list {
				name, _, _ := strings.Cut(l, " ")
				out[name] = bootInfo{BootedAt: testBoot, ImageDigest: digest,
					VerificationOutcome: outcome, VerificationMode: mode}
			}
		}
		return out
	}
}

// snapshotOf returns the one sandbox the view's snapshot holds, failing the test
// when the snapshot is not fresh or does not hold exactly one.
func snapshotOf(t *testing.T, v *sandboxView) controlroom.Sandbox {
	t.Helper()
	sb, ok := v.Snapshot()
	if !ok {
		t.Fatal("Snapshot reported it could not read the runtime")
	}
	if len(sb) != 1 {
		t.Fatalf("snapshot = %+v, want exactly one sandbox", sb)
	}
	return sb[0]
}

// bootsListed is boot records that say every sandbox rt lists booted at
// testBoot.
func bootsListed(rt sandboxRuntime) func() map[string]bootInfo {
	return func() map[string]bootInfo {
		out := map[string]bootInfo{}
		if f, ok := rt.(*fakeRuntime); ok && f != nil {
			for _, l := range f.list {
				name, _, _ := strings.Cut(l, " ")
				out[name] = bootInfo{BootedAt: testBoot}
			}
		}
		return out
	}
}

// has reports whether the journal binds a boot to name.
func has(bound map[string]binding, name string) bool {
	_, ok := bound[name]
	return ok
}

// bootsOf is boot records that hold exactly boots.
func bootsOf(boots map[string]time.Time) func() map[string]bootInfo {
	return func() map[string]bootInfo {
		out := map[string]bootInfo{}
		for name, at := range boots {
			out[name] = bootInfo{BootedAt: at}
		}
		return out
	}
}

// The live sandboxes are those the runtime lists, not as stopped, that the
// run journal attributes to this deployment: not another deployment's, not
// one gone from the runtime, and not one the runtime lists as stopped, whose
// boot record once kept it live.
func TestRegistryHoldsOnlyThisDeploymentsLiveSandboxes(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	journal(t, dir, "brig-b", "https://other.example.com")
	journal(t, dir, "brig-gone", testDeployment)
	journal(t, dir, "brig-stopped", testDeployment)
	journal(t, dir, "brig-booting", testDeployment)
	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running", "brig-stopped Exited (0) 1 minute ago", "brig-booting Created"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	got := v.Running()
	if len(got) != 2 || got["brig-a"] != "brig-a" || got["brig-booting"] != "brig-booting" {
		t.Fatalf("running = %v, want brig-a and brig-booting: not another deployment's, a removed or a stopped one", got)
	}
}

// RunningScopes names the policy scope each live sandbox booted under, from
// the journal line that bound its boot. A line of a run that attached binds
// nothing and leaves it, and a boot under no lease policy has none.
func TestRunningScopesIsThePolicyEachBootRanUnder(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	e := hostlease.JournalEntry{V: 1, StartedAt: testNow.Format(time.RFC3339), Sandbox: "brig-b",
		Deployment: testDeployment, BootedAt: hostlease.FormatBootedAt(testBoot), LeaseState: "none"}
	if err := hostlease.AppendJournal(dir, e); err != nil {
		t.Fatal(err)
	}
	e.BootedAt, e.PolicyScope = "", "policy:other"
	if err := hostlease.AppendJournal(dir, e); err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	got := v.RunningScopes()
	if len(got) != 2 || got["brig-a"] != relaxScope || got["brig-b"] != "" {
		t.Errorf("scopes = %v, want brig-a under %s and brig-b under none", got, relaxScope)
	}
}

// A runtime that cannot be listed for a moment is not news that a sandbox has
// gone: the live sandboxes stay as last listed, and there is no snapshot.
func TestARuntimeThatCannotBeReadKeepsTheLastListing(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	rt := &fakeRuntime{list: []string{"brig-a running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	rt.listErr = errors.New("ps failed")
	v.refresh()
	if got := v.Running(); got["brig-a"] != "brig-a" {
		t.Errorf("running = %v after a failed listing, want brig-a still live", got)
	}
	if _, ok := v.Snapshot(); ok {
		t.Error("a snapshot from a listing that failed")
	}
}

// A command for a sandbox that started since the last tick finds it: the view
// is listed again before the sandbox is called unknown.
func TestASandboxStartedSinceTheTickIsLive(t *testing.T) {
	dir := t.TempDir()
	rt := &fakeRuntime{}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	journal(t, dir, "brig-new", testDeployment)
	rt.list = []string{"brig-new running"}
	if _, ok := v.Live("brig-new"); !ok {
		t.Error("a sandbox that started after the last listing is not live")
	}
	if _, ok := v.Live("brig-other"); ok {
		t.Error("a sandbox no runtime lists is live")
	}
}

// The journal is read from where the last read stopped, and from the start
// again when it is shorter than that.
func TestTheRunJournalIsReadOnceFromWhereItStopped(t *testing.T) {
	dir := t.TempDir()
	j := runJournal{stateDir: dir, deployment: testDeployment}
	journal(t, dir, "brig-a", testDeployment)
	if got := j.read(); !has(got, "brig-a") {
		t.Fatalf("set = %v, want brig-a", got)
	}
	off := j.off
	journal(t, dir, "brig-b", testDeployment)
	if got := j.read(); !has(got, "brig-a") || !has(got, "brig-b") || j.off <= off {
		t.Fatalf("set = %v at offset %d, want brig-a and brig-b past %d", got, j.off, off)
	}
	touchJournal(t, dir)
	journal(t, dir, "brig-c", testDeployment)
	if got := j.read(); has(got, "brig-a") || !has(got, "brig-c") {
		t.Fatalf("set = %v after the journal was cut short, want only brig-c", got)
	}
}

// A line that names another deployment's sandbox is in no batch; one that names
// this deployment's is kept, and one that names no sandbox is kept.
func TestFilterDropsAnotherDeploymentsSandbox(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	f := &deploymentFilter{}
	v := newSandboxView(dir, testDeployment, nil, bootsOf(map[string]time.Time{"brig-a": testBoot}))
	v.refresh()
	f.refresh(v.Mine())

	if !f.allows("brig-a") {
		t.Error("dropped this deployment's sandbox")
	}
	if f.allows("brig-b") {
		t.Error("kept another deployment's sandbox")
	}
	if !f.allows("") {
		t.Error("dropped a line that names no sandbox")
	}

	// The run journal source is dropped by the line's own deployment field.
	src := f.wrap(controlroom.RunJournalSource(dir), testDeployment)
	mine := `{"v":1,"sandbox":"brig-a","deployment":"` + testDeployment + `"}`
	theirs := `{"v":1,"sandbox":"brig-b","deployment":"https://other.example.com"}`
	if _, ok := src.Parse(mine, "", ""); !ok {
		t.Error("dropped a journal line for this deployment")
	}
	if _, ok := src.Parse(theirs, "", ""); ok {
		t.Error("sent a journal line for another deployment")
	}
}

// A run journal line written after the tick read the journal is still sent when
// it binds this deployment's sandbox. The reporter reads the journal after the
// tick's set is taken, so the line must be judged afresh: a line dropped here
// would move the journal's offset past it, and the sandbox would never be sent.
func TestAJournalLineWrittenAfterTheTickSetIsSent(t *testing.T) {
	e := newEnv(t)
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	c := e.config(srv, func() map[string]bool { return map[string]bool{} })
	touchJournal(t, e.stateDir)
	v := newSandboxView(e.stateDir, testDeployment, nil, bootsOf(map[string]time.Time{"brig-a": testBoot}))
	// The filter is built the way the agent builds it, with the tick's view.
	p, ok, reason := e.gate().check()
	if !ok {
		t.Fatalf("the test host did not pass the gate: %s", reason)
	}
	files := hostlease.ReportFilesFor(e.stateDir, testDeployment)
	_, f, err := c.build(e.stateDir, e.stateDir, files, p, v, func(string, ...any) {})
	if err != nil {
		t.Fatal(err)
	}
	// The tick takes its set before the run writes its line.
	v.refresh()
	f.refresh(v.Mine())
	journal(t, e.stateDir, "brig-a", testDeployment)

	src := f.wrap(controlroom.RunJournalSource(e.stateDir), testDeployment)
	line := `{"v":1,"sandbox":"brig-a","deployment":"` + testDeployment + `"}`
	if _, ok := src.Parse(line, "", ""); !ok {
		t.Error("dropped a journal line that binds this deployment's sandbox")
	}
}

// A snapshot lists the runtime's sandboxes that the run journal attributes to
// this deployment, each with the state the runtime reads back in hull's words,
// a stopped one included; another deployment's sandbox is left out.
func TestASnapshotListsThisDeploymentsSandboxesWithTheirStates(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	journal(t, dir, "brig-b", testDeployment)
	journal(t, dir, "brig-c", testDeployment)
	journal(t, dir, "brig-other", "https://other.example.com")
	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b stopped", "brig-c Exited (137) 2 minutes ago", "brig-other running", "brig-x running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	sb, ok := v.Snapshot()
	if !ok {
		t.Fatal("Snapshot reported it could not read the runtime")
	}
	var got []string
	for _, x := range sb {
		got = append(got, x.Sandbox+"="+x.State)
	}
	sort.Strings(got)
	if fmt.Sprint(got) != "[brig-a=running brig-b=stopped brig-c=stopped]" {
		t.Fatalf("snapshot = %q", got)
	}
}

// With no runtime, or a list that cannot be read, there is no snapshot.
func TestNoSnapshotWithoutARuntime(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	for _, rt := range []sandboxRuntime{nil, &fakeRuntime{listErr: errors.New("ps failed")}} {
		v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
		v.refresh()
		if _, ok := v.Snapshot(); ok {
			t.Fatal("a snapshot with no readable runtime")
		}
	}
}

// The latest journal line for a name decides whose the sandbox is. A sandbox
// run for this deployment and then run again for another, or for none, is not
// this deployment's: kept, it let one deployment kill another's sandbox and
// receive its refusals.
func TestASandboxNameRunForAnotherDeploymentIsNoLongerThisOnes(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-claude-code", testDeployment)
	journal(t, dir, "brig-codex", testDeployment)
	rt := &fakeRuntime{list: []string{"brig-claude-code running", "brig-codex running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	if len(v.Running()) != 2 {
		t.Fatalf("running = %v before the name moved", v.Running())
	}
	journal(t, dir, "brig-claude-code", "https://other.example.com")
	journal(t, dir, "brig-codex", "")
	v.refresh()
	if got := v.Running(); len(got) != 0 {
		t.Fatalf("running = %v, want neither sandbox once a later run named another deployment or none", got)
	}
	if _, ok := v.Live("brig-claude-code"); ok {
		t.Fatal("a command for the other deployment's sandbox would pass the live check")
	}
}

// A sandbox is this deployment's only for the boot a run of this deployment
// started: the latest journal line for the name carries this deployment, the
// line that bound the boot carries its booted_at, and brig's boot record holds
// that boot now. A name alone proves nothing, since names repeat and some runs
// write no journal line, so each case below that is not this deployment's
// boot is out of the live set, the command check, the snapshot and the event
// filter alike.
func TestASandboxIsThisDeploymentsOnlyForTheBootItsRunStarted(t *testing.T) {
	const other = "https://other.example.com"
	newBoot := testBoot.Add(time.Minute)
	at := hostlease.FormatBootedAt
	type line struct{ deployment, bootedAt string }
	tests := []struct {
		name  string
		lines []line
		boot  time.Time // the boot record now; zero for none
		want  bool
	}{
		{"booted for this deployment", []line{{testDeployment, at(testBoot)}}, testBoot, true},
		{"a run of this deployment attached to its own boot",
			[]line{{testDeployment, at(testBoot)}, {testDeployment, ""}}, testBoot, true},
		{"rebooted for another deployment", []line{{testDeployment, at(testBoot)}, {other, at(newBoot)}}, newBoot, false},
		{"rebooted with no journal line", []line{{testDeployment, at(testBoot)}}, newBoot, false},
		{"a line with no boot time", []line{{testDeployment, ""}}, testBoot, false},
		{"a line for another boot", []line{{testDeployment, at(newBoot)}}, testBoot, false},
		{"a boot time that does not read", []line{{testDeployment, testBoot.Format(time.RFC3339)}}, testBoot, false},
		{"no boot record", []line{{testDeployment, at(testBoot)}}, time.Time{}, false},
		{"a run attached to a boot started for another deployment",
			[]line{{other, at(testBoot)}, {testDeployment, ""}}, testBoot, false},
		{"a run attached to a boot started for no deployment",
			[]line{{"", at(testBoot)}, {testDeployment, ""}}, testBoot, false},
		{"a run attached to a boot no run journaled", []line{{testDeployment, ""}}, testBoot, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for _, l := range tc.lines {
				journalBoot(t, dir, "brig-a", l.deployment, l.bootedAt)
			}
			boots := map[string]time.Time{}
			if !tc.boot.IsZero() {
				boots["brig-a"] = tc.boot
			}
			rt := &fakeRuntime{list: []string{"brig-a running"}}
			v := newSandboxView(dir, testDeployment, rt, bootsOf(boots))
			v.refresh()
			f := &deploymentFilter{}
			f.refresh(v.Mine())

			if _, ok := v.Running()["brig-a"]; ok != tc.want {
				t.Errorf("running = %v, want brig-a live %t", v.Running(), tc.want)
			}
			got, ok := v.Live("brig-a")
			if ok != tc.want || (ok && !got.Equal(tc.boot)) {
				t.Errorf("Live = %v, %t; want %t for the boot of %v", got, ok, tc.want, tc.boot)
			}
			sb, fresh := v.Snapshot()
			if !fresh || (len(sb) == 1) != tc.want {
				t.Errorf("snapshot = %v (fresh %t), want brig-a in it %t", sb, fresh, tc.want)
			}
			if f.allows("brig-a") != tc.want {
				t.Errorf("the filter lets brig-a's events through: %t, want %t", f.allows("brig-a"), tc.want)
			}
			src := f.wrap(controlroom.GatewaySource(dir), testDeployment)
			if _, ok := src.Parse("egress: refused the request to evil.example.com", "", "brig-a"); ok != tc.want {
				t.Errorf("an egress refusal of brig-a was sent: %t, want %t", ok, tc.want)
			}
		})
	}
}

// kindedRuntime is a fakeRuntime that names its kind, as brig's runtimes do.
type kindedRuntime struct {
	*fakeRuntime
	kind string
}

func (k kindedRuntime) Kind() string { return k.kind }

// A sandbox is reported under the runtime the agent lists it with, whatever
// the platform: hull on a Linux host that carries it was reported as nerdctl,
// and nerdctl on a Mac as hull. With no runtime the platform's default stands.
func TestSandboxesAreReportedUnderTheRuntimeThatListsThem(t *testing.T) {
	for _, kind := range []string{"hull", "nerdctl", "docker"} {
		dir := t.TempDir()
		journal(t, dir, "brig-a", testDeployment)
		rt := kindedRuntime{&fakeRuntime{list: []string{"brig-a running"}}, kind}
		v := newSandboxView(dir, testDeployment, rt, bootsListed(rt.fakeRuntime))
		v.refresh()
		got, ok := v.Snapshot()
		if !ok || len(got) != 1 || got[0].Runtime != kind {
			t.Errorf("%s: snapshot = %+v (%t), want brig-a under %s", kind, got, ok, kind)
		}
	}
	want := "nerdctl"
	if runtime.GOOS == "darwin" {
		want = "hull"
	}
	if got := runtimeName(nil); got != want {
		t.Errorf("with no runtime the sandboxes are reported under %q, want %q", got, want)
	}
}

// A reported sandbox carries the ref its run journal line bound, the agent and
// label that ref parses to, and the boot record of the boot it is bound to: the
// signal that a boot was reported, the image digest, and the outcome and mode of
// the image signature check. Without these the Control Room shows the sandbox
// with no ref and its image as not reported.
func TestASandboxReportsItsRefAndBootRecord(t *testing.T) {
	dir := t.TempDir()
	journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(testBoot), "claude-code@refactor")
	rt := &fakeRuntime{list: []string{"brig-a running"}}
	v := newSandboxView(dir, testDeployment, rt,
		bootsImage(rt, "sha256:"+strings.Repeat("a", 64), "verified", "warn"))
	v.refresh()
	sb := snapshotOf(t, v)
	if sb.Ref != "claude-code@refactor" || sb.Agent != "claude-code" || sb.Label != "refactor" {
		t.Errorf("ref/agent/label = %q/%q/%q, want claude-code@refactor/claude-code/refactor", sb.Ref, sb.Agent, sb.Label)
	}
	if !sb.BootReported {
		t.Error("BootReported = false, want true for a sandbox the journal binds a boot to")
	}
	if sb.ImageDigest != "sha256:"+strings.Repeat("a", 64) ||
		sb.ImageVerificationOutcome != "verified" || sb.ImageVerificationMode != "warn" {
		t.Errorf("boot values = %q/%q/%q, want the record's digest, verified and warn",
			sb.ImageDigest, sb.ImageVerificationOutcome, sb.ImageVerificationMode)
	}
}

// A ref with no label gives the agent and an empty label, so a sandbox started
// as `claude-code` reports that agent and no label.
func TestASandboxRefWithNoLabelReportsNoLabel(t *testing.T) {
	dir := t.TempDir()
	journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(testBoot), "claude-code")
	rt := &fakeRuntime{list: []string{"brig-a running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	sb := snapshotOf(t, v)
	if sb.Ref != "claude-code" || sb.Agent != "claude-code" || sb.Label != "" {
		t.Errorf("ref/agent/label = %q/%q/%q, want claude-code/claude-code/empty", sb.Ref, sb.Agent, sb.Label)
	}
}

// A journal ref that does not parse or is outside the server's shape leaves the
// ref, agent and label empty, and the sandbox is still reported with its boot
// record. A ref the server would refuse, if sent, would drop the whole sandbox
// from the report.
func TestASandboxWithAnUnreportableRefIsStillReportedRefLess(t *testing.T) {
	long := "claude-code@" + strings.Repeat("a", 130) // over 128 and slug-clean otherwise
	for _, ref := range []string{"a@b@c", long, "Brig Space", ".leading-dot"} {
		t.Run(ref, func(t *testing.T) {
			dir := t.TempDir()
			journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(testBoot), ref)
			rt := &fakeRuntime{list: []string{"brig-a running"}}
			v := newSandboxView(dir, testDeployment, rt,
				bootsImage(rt, "sha256:"+strings.Repeat("b", 64), "verified", "require"))
			v.refresh()
			sb := snapshotOf(t, v)
			if sb.Ref != "" || sb.Agent != "" || sb.Label != "" {
				t.Errorf("ref/agent/label = %q/%q/%q, want all empty for an unreportable ref", sb.Ref, sb.Agent, sb.Label)
			}
			if !sb.BootReported || sb.ImageVerificationOutcome != "verified" {
				t.Errorf("sandbox = %+v, want it still reported with its boot record", sb)
			}
		})
	}
}

// A later line of another deployment removes the sandbox, and a line of this
// deployment after it, with a new boot and a new ref, reports the new ref and
// never the old one: the ref moves with the boot the latest line binds.
func TestARebootReportsTheNewRefNotTheOld(t *testing.T) {
	const other = "https://other.example.com"
	newBoot := testBoot.Add(time.Minute)
	dir := t.TempDir()
	rt := &fakeRuntime{list: []string{"brig-a running"}}

	journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(testBoot), "claude-code@old")
	v := newSandboxView(dir, testDeployment, rt, bootsOf(map[string]time.Time{"brig-a": testBoot}))
	v.refresh()
	if sb := snapshotOf(t, v); sb.Ref != "claude-code@old" {
		t.Fatalf("ref = %q before the reboot, want claude-code@old", sb.Ref)
	}

	// Another deployment takes the name, then this deployment reboots it.
	journalRef(t, dir, "brig-a", other, hostlease.FormatBootedAt(newBoot), "stranger@theirs")
	v.boots = bootsOf(map[string]time.Time{"brig-a": newBoot})
	v.refresh()
	if sb, ok := v.Snapshot(); !ok || len(sb) != 0 {
		t.Fatalf("snapshot = %+v (%t), want empty while another deployment holds the name", sb, ok)
	}

	journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(newBoot), "claude-code@new")
	v.refresh()
	if sb := snapshotOf(t, v); sb.Ref != "claude-code@new" {
		t.Fatalf("ref = %q after the reboot, want claude-code@new, never the old ref", sb.Ref)
	}
}

// A line of this deployment with no booted_at and a different ref attaches to
// the boot and does not change the ref reported for it: the ref moves only with
// a line that moves the boot.
func TestAnAttachLineDoesNotChangeTheBoundRef(t *testing.T) {
	dir := t.TempDir()
	rt := &fakeRuntime{list: []string{"brig-a running"}}
	journalRef(t, dir, "brig-a", testDeployment, hostlease.FormatBootedAt(testBoot), "claude-code@first")
	journalRef(t, dir, "brig-a", testDeployment, "", "claude-code@second")
	v := newSandboxView(dir, testDeployment, rt, bootsOf(map[string]time.Time{"brig-a": testBoot}))
	v.refresh()
	if sb := snapshotOf(t, v); sb.Ref != "claude-code@first" {
		t.Fatalf("ref = %q, want claude-code@first: an attach line with no booted_at keeps the bound ref", sb.Ref)
	}
}

// RunningRelaxations is each live sandbox whose boot line names a
// relaxation, with that boot. A sandbox whose line names none is left out.
func TestRunningRelaxationsIsWhatEachBootLineNames(t *testing.T) {
	dir := t.TempDir()
	journal(t, dir, "brig-a", testDeployment)
	e := hostlease.JournalEntry{V: 1, StartedAt: testNow.Format(time.RFC3339), Sandbox: "brig-b",
		Deployment: testDeployment, BootedAt: hostlease.FormatBootedAt(testBoot), LeaseState: "current",
		PolicyScope: relaxScope, RelaxationID: relaxID}
	if err := hostlease.AppendJournal(dir, e); err != nil {
		t.Fatal(err)
	}
	rt := &fakeRuntime{list: []string{"brig-a running", "brig-b running"}}
	v := newSandboxView(dir, testDeployment, rt, bootsListed(rt))
	v.refresh()
	got := v.RunningRelaxations()
	if len(got) != 1 || got["brig-b"].ID != relaxID || !got["brig-b"].Boot.Equal(testBoot) {
		t.Errorf("relaxations = %v, want brig-b's %s only", got, relaxID)
	}
}
