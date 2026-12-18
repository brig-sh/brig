package wrap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/profile"
)

// isolationEnv is an Env for profile name that reads vars alone.
func isolationEnv(name string, vars map[string]string) Env {
	return NewEnv(name, func(k string) (string, bool) {
		v, ok := vars[k]
		return v, ok
	})
}

// The isolation is decided by the flag, then BRIG_ISOLATION (the agent's own
// name first), then the profile, then what the sandbox was booted with, and
// the setting names whichever decided it.
func TestResolveIsolationPrefersTheFlagThenTheVariableThenTheProfileThenTheRecord(t *testing.T) {
	plain := profile.Profile{Name: "codex"}
	asks := profile.Profile{Name: "codex", Isolation: profile.IsolationProcess}
	cases := []struct {
		name        string
		flag        string
		env         map[string]string
		p           profile.Profile
		recorded    string
		mode, says  string
		needMicroVM bool
	}{
		{"nothing", "", nil, plain, "", "", "", false},
		{"a microVM record", "", nil, plain, IsolationMicroVM, "", "", false},
		{"the record", "", nil, plain, IsolationProcess, IsolationProcess, settingFromRecord, false},
		{"the profile", "", nil, asks, "", IsolationProcess, "isolation: process in profile codex", false},
		{"the variable", "", map[string]string{"BRIG_ISOLATION": "process"}, plain, "", IsolationProcess,
			"BRIG_ISOLATION=process", false},
		{"the agent's variable", "", map[string]string{"BRIG_ISOLATION": "x", "BRIG_CODEX_ISOLATION": "process"},
			plain, "", IsolationProcess, "BRIG_CODEX_ISOLATION=process", false},
		{"the variable over the profile", "", map[string]string{"BRIG_ISOLATION": "process"}, asks, "",
			IsolationProcess, "BRIG_ISOLATION=process", false},
		{"the flag", IsolationProcess, nil, plain, "", IsolationProcess, "--isolation process", false},
		{"the flag over the rest", IsolationProcess, map[string]string{"BRIG_ISOLATION": "process"}, asks,
			IsolationProcess, IsolationProcess, "--isolation process", false},
		{"the requirement over the rest", IsolationMicroVM, map[string]string{"BRIG_ISOLATION": "process"}, asks,
			IsolationProcess, "", "", true},
	}
	for _, c := range cases {
		mode, says, need, err := resolveIsolation(c.flag, isolationEnv("codex", c.env), c.p, c.recorded)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if mode != c.mode || says != c.says || need != c.needMicroVM {
			t.Errorf("%s: mode %q from %q, microVM required %v; want %q from %q, %v", c.name, mode, says, need,
				c.mode, c.says, c.needMicroVM)
		}
	}
}

// BRIG_ISOLATION takes process alone. microvm there would be a requirement a
// shell profile could set, and a typo read as nothing would boot a sandbox
// the reader did not choose, so both are refused naming the value and the
// variable. Load refuses them before anything boots.
func TestResolveIsolationRefusesAnUnknownVariableValue(t *testing.T) {
	for _, v := range []string{"microvm", "proces", "container"} {
		_, _, _, err := resolveIsolation("", isolationEnv("codex", map[string]string{"BRIG_ISOLATION": v}),
			profile.Profile{Name: "codex"}, "")
		if err == nil || !strings.Contains(err.Error(), `"`+v+`"`) || !strings.Contains(err.Error(), "BRIG_ISOLATION") ||
			!strings.Contains(err.Error(), "--isolation microvm") {
			t.Errorf("BRIG_ISOLATION=%s: %v", v, err)
		}
	}
	if _, _, _, err := resolveIsolation("vm", isolationEnv("codex", nil), profile.Profile{Name: "codex"}, ""); err == nil {
		t.Error("--isolation vm was accepted")
	}

	isolateHome(t)
	t.Setenv("BRIG_ISOLATION", "microvm")
	id := ProjectIdentity("/src/a", "dev", "", "")
	if _, err := Load(repoClaude(t), Options{Identity: &id, Target: repoTarget(), Policies: &PolicySet{}}, nil); err == nil ||
		!strings.Contains(err.Error(), "BRIG_ISOLATION") {
		t.Errorf("Load with BRIG_ISOLATION=microvm: %v", err)
	}
}

// Nothing but the command line sets the microVM requirement: not the
// variable, not the profile, not the record. And --isolation microvm holds
// over all three of them asking for a process.
func TestTheMicroVMRequirementStaysFlagOnly(t *testing.T) {
	asks := profile.Profile{Name: "codex", Isolation: profile.IsolationProcess}
	for _, c := range []struct {
		env      map[string]string
		p        profile.Profile
		recorded string
	}{
		{nil, profile.Profile{Name: "codex"}, IsolationMicroVM},
		{map[string]string{"BRIG_ISOLATION": "process"}, asks, IsolationProcess},
	} {
		_, _, need, err := resolveIsolation("", isolationEnv("codex", c.env), c.p, c.recorded)
		if err != nil || need {
			t.Errorf("%+v set the microVM requirement (%v)", c, err)
		}
	}
	if err := (profile.Profile{Name: "p", Image: "i", GuestHome: "/root", Binary: "b", Mem: 1, CPUs: 1,
		Isolation: IsolationMicroVM}).Validate(); err == nil {
		t.Error("a profile set isolation: microvm")
	}

	isolateHome(t)
	p := repoClaude(t)
	p.Isolation = profile.IsolationProcess
	id := ProjectIdentity("/src/a", "dev", "", "")
	c, err := Load(p, Options{Identity: &id, Target: repoTarget(), Policies: &PolicySet{},
		Isolation: IsolationMicroVM}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !c.needMicroVM || c.processIsolation() {
		t.Errorf("--isolation microvm over isolation: process: requires a microVM %v, process %v",
			c.needMicroVM, c.processIsolation())
	}
}

// approvalOf is the approval subject of the dev target of /src/a on p, loaded
// with the isolation flag given.
func approvalOf(t *testing.T, p profile.Profile, flag string) ApprovalSubject {
	t.Helper()
	id := ProjectIdentity("/src/a", "dev", "", "")
	tg := repoTarget()
	tg.Root, tg.Brigfile = "/src/a", "/src/a/Brigfile"
	c, err := Load(p, Options{Identity: &id, Target: tg, Policies: &PolicySet{}, Isolation: flag}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return subjectOf(t, c)
}

// An approval given to a microVM run does not cover a process run of the same
// target, whichever of the flag, the variable or the profile chose it, and
// the subject says which isolation and which setting.
func TestTheApprovalDigestChangesWhenProcessIsolationIsChosen(t *testing.T) {
	digestHost(t)
	base := approvalOf(t, repoClaude(t), "")
	if base.Runtime.Isolation != "" {
		t.Errorf("a microVM run's subject names isolation %q", base.Runtime.Isolation)
	}
	if blob, _ := json.Marshal(base.Runtime); strings.Contains(string(blob), "isolation") {
		t.Errorf("a microVM run's subject carries the isolation key, so its digest moved: %s", blob)
	}
	if again := approvalOf(t, repoClaude(t), IsolationMicroVM); ApprovalDigest(again) != ApprovalDigest(base) {
		t.Error("requiring a microVM changed the digest of a run that gets one")
	}

	byFlag := approvalOf(t, repoClaude(t), IsolationProcess)
	asks := repoClaude(t)
	asks.Isolation = profile.IsolationProcess
	byProfile := approvalOf(t, asks, "")
	t.Setenv("BRIG_ISOLATION", "process")
	byVariable := approvalOf(t, repoClaude(t), "")
	for name, s := range map[string]ApprovalSubject{"flag": byFlag, "profile": byProfile, "variable": byVariable} {
		if s.Runtime.Isolation != IsolationProcess {
			t.Errorf("by the %s: the subject's runtime is %+v", name, s.Runtime)
		}
		if ApprovalDigest(s) == ApprovalDigest(base) {
			t.Errorf("process isolation by the %s kept the microVM run's digest", name)
		}
	}
	if !slices.ContainsFunc(byVariable.Settings, func(s ApprovalSetting) bool {
		return s.Name == "BRIG_ISOLATION" && s.Value == "process"
	}) {
		t.Errorf("BRIG_ISOLATION took effect and the settings are %v", byVariable.Settings)
	}
	changes := ApprovalChanges(base, byFlag)
	if !slices.ContainsFunc(changes, func(c string) bool { return strings.Contains(c, "process isolation") }) {
		t.Errorf("the changes do not name the isolation: %v", changes)
	}
}

// A microVM boot, and every record an older release wrote, keeps its bytes:
// no isolation key and no agent binary. A process boot's record carries both
// through boots.json, and a later Load reads the isolation back from it.
func TestABootRecordKeepsItsBytesWithoutAnIsolation(t *testing.T) {
	booted := time.Date(2026, 12, 11, 9, 0, 0, 0, time.UTC)
	plain := BootRecord{BootedAt: booted, Image: BootImage{Ref: "img"}, Policies: []BootPolicy{}}
	blob, err := json.Marshal(plain)
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"bootedAt":"2026-12-11T09:00:00Z","image":{"ref":"img","verification":{"mode":"","outcome":""}},` +
		`"policies":[]}`; string(blob) != want {
		t.Errorf("a microVM record is\n%s\nwant\n%s", blob, want)
	}

	isolateHome(t)
	proc := plain
	proc.Isolation = IsolationProcess
	proc.AgentBinary = &BootAgentBinary{Path: "/usr/local/bin/codex", SHA256: strings.Repeat("ab", 32)}
	if err := updateBoots(func(all map[string]BootRecord) bool {
		all["brig-old"] = plain
		all["brig-proc"] = proc
		return true
	}); err != nil {
		t.Fatal(err)
	}
	all := BootRecords()
	if got := all["brig-proc"]; got.Isolation != IsolationProcess || got.AgentBinary == nil ||
		*got.AgentBinary != *proc.AgentBinary {
		t.Errorf("the process record read back as %+v", got)
	}
	if got := all["brig-old"]; got.Isolation != "" || got.AgentBinary != nil {
		t.Errorf("the microVM record read back as %+v", got)
	}
	raw, err := os.ReadFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), bootRecordName))
	if err != nil {
		t.Fatal(err)
	}
	var stored map[string]map[string]json.RawMessage
	if err := json.Unmarshal(raw, &stored); err != nil {
		t.Fatal(err)
	}
	if _, ok := stored["brig-old"]["isolation"]; ok {
		t.Errorf("the microVM record was written with an isolation: %s", raw)
	}
}

// The accessors read the isolation Load resolved and the record it found:
// which host a process run is on, its home, the binary brig execs, and
// whether a join is refused for the isolation the running sandbox has. A
// sandbox that is not running is never refused for it: the next boot takes
// the isolation this run resolved.
func TestTheAccessorsReadTheResolvedIsolation(t *testing.T) {
	p := profile.Profile{Name: "codex", Binary: "codex", GuestHome: "/root", Isolation: profile.IsolationProcess,
		Process: &profile.ProcessSpec{ExecHost: "/usr/local/bin/codex"}}
	c := &Config{Profile: p, VMName: "brig-codex", isolationMode: IsolationProcess}
	if !c.processIsolation() || !c.macProcess() || c.linuxProcess() {
		t.Errorf("a process run on a fake runtime: process %v, macOS %v, Linux %v", c.processIsolation(),
			c.macProcess(), c.linuxProcess())
	}
	// The workspace is the home of a process sandbox on macOS, at its own
	// path, before the instance exists and after.
	c.Workspace = "/Users/x/.brig/homes/brig-codex"
	if c.guestHome() != c.Workspace || c.AgentBinary() != "/usr/local/bin/codex" {
		t.Errorf("home %q, agent %q", c.guestHome(), c.AgentBinary())
	}
	vm := &Config{Profile: p, VMName: "brig-codex"}
	if vm.guestHome() != "/root" || vm.AgentBinary() != "codex" || vm.macProcess() {
		t.Errorf("a microVM run: home %q, agent %q, process %v", vm.guestHome(), vm.AgentBinary(), vm.macProcess())
	}

	for _, s := range []struct {
		asked, recorded string
		refused         bool
	}{
		{"", "", false},
		{IsolationProcess, "", false},
		{"", IsolationMicroVM, false},
		{IsolationProcess, IsolationProcess, false},
		{IsolationProcess, IsolationMicroVM, true},
		{"", IsolationProcess, true},
	} {
		for _, up := range []bool{true, false} {
			c := &Config{VMName: "brig-codex", isolationMode: s.asked, recordedIsolation: s.recorded,
				Runtime: &livenessRuntime{running: up}}
			err := c.isolationMismatch()
			if want := s.refused && up; (err != nil) != want || want && !strings.Contains(err.Error(), "brig-codex") {
				t.Errorf("asked %q over a record of %q, running %v: %v", s.asked, s.recorded, up, err)
			}
		}
	}
}
