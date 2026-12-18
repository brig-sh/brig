package wrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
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
	if c.privateRoot() != "" {
		t.Errorf("a private directory %q before the instance exists", c.privateRoot())
	}
	c.instanceTmp = "/store/instances/brig-codex/tmp"
	if c.guestHome() != c.Workspace || c.privateRoot() != c.instanceTmp+"/"+macPrivateDir {
		t.Errorf("home %q, private directory %q", c.guestHome(), c.privateRoot())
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

// processRuntime is hull as far as a process sandbox goes: it reports the
// boundary the spec asks for, reads back what the running sandbox is, says
// where the instance's home and tmp are, and runs the commands brig hands the
// sandbox on this machine, the way a process sandbox on macOS does. Each Feed
// and Output is kept, and record leaves them unrun, for a case whose paths
// are the guest's own.
type processRuntime struct {
	livenessRuntime
	// runningIsolation is what SandboxIsolation reads back for the sandbox
	// that is up.
	runningIsolation runtime.Isolation
	home, tmp        string
	record           bool
	feeds, outputs   []runtime.ExecSpec
	probes           [][]string
	replaced         int
	// execs is every spec Replace and Attach received.
	execs    []runtime.ExecSpec
	resolved int
	// caps is what ProcessCaps reports, none by default, and rec the record
	// ProcessRecord reads back for the running sandbox.
	caps runtime.ProcessCaps
	rec  runtime.ProcessRecord
	// lastSpec is the spec the last Run received, which a case asserts on
	// rather than on what wrap meant to hand it.
	lastSpec runtime.RunSpec
}

func (r *processRuntime) Bin() string { return "hull" }

func (r *processRuntime) Run(spec runtime.RunSpec) error {
	r.lastSpec = spec
	return r.livenessRuntime.Run(spec)
}

func (r *processRuntime) ProcessCaps() runtime.ProcessCaps { return r.caps }

func (r *processRuntime) ProcessRecord(string) (runtime.ProcessRecord, error) { return r.rec, nil }

func (r *processRuntime) Isolation(spec runtime.RunSpec) runtime.Isolation {
	if spec.Isolation == runtime.IsolationModeProcess {
		return runtime.Isolation{Boundary: runtime.BoundaryProcess, Setting: spec.IsolationSetting,
			Detail: "hull, a host process under Seatbelt (sandbox-exec): the process shares the host kernel"}
	}
	return runtime.Isolation{Boundary: runtime.BoundaryVM, Detail: "hull, hvi backend"}
}

func (r *processRuntime) SandboxIsolation(string) (runtime.Isolation, error) {
	return r.runningIsolation, nil
}

func (r *processRuntime) InstanceDirs(name string) (string, string, error) {
	if r.home == "" {
		return "", "", fmt.Errorf("the instance %s has no home directory", name)
	}
	return r.home, r.tmp, nil
}

func (r *processRuntime) Probe(spec runtime.ExecSpec) bool {
	r.probes = append(r.probes, spec.Cmd)
	return true
}

func (r *processRuntime) Output(spec runtime.ExecSpec) (string, error) {
	r.outputs = append(r.outputs, spec)
	if r.record {
		return "", nil
	}
	return r.livenessRuntime.Output(spec)
}

func (r *processRuntime) Feed(spec runtime.ExecSpec) error {
	body, err := io.ReadAll(spec.Stdin)
	if err != nil {
		return err
	}
	spec.Stdin = nil
	r.feeds = append(r.feeds, spec)
	if r.record {
		return nil
	}
	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	cmd.Stdin = strings.NewReader(string(body))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, out)
	}
	return nil
}

func (r *processRuntime) Replace(spec runtime.ExecSpec) error {
	r.replaced++
	r.execs = append(r.execs, spec)
	return nil
}

func (r *processRuntime) Attach(spec runtime.ExecSpec) (int, error) {
	r.replaced++
	r.execs = append(r.execs, spec)
	return 0, nil
}

func (r *processRuntime) ResolveBootAssets(runtime.BootFetch, io.Writer, io.Writer) (runtime.BootAssets, error) {
	r.resolved++
	return runtime.BootAssets{Kernel: "/k", Initrd: "/i"}, nil
}

// newProcessRuntime is a processRuntime whose instance has a home and a tmp
// of its own, as hull makes them.
func newProcessRuntime(t *testing.T) *processRuntime {
	t.Helper()
	dir := t.TempDir()
	r := &processRuntime{home: filepath.Join(dir, "home"), tmp: filepath.Join(dir, "tmp")}
	for _, d := range []string{r.home, r.tmp} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

// onLinux makes rt stand for hull on Linux for the rest of the case.
func onLinux(t *testing.T, rt runtime.Runtime) {
	t.Helper()
	prev := processOnLinux
	processOnLinux = func(r runtime.Runtime) bool { return r == rt }
	t.Cleanup(func() { processOnLinux = prev })
}

// loadProcess loads p on rt with its own workspace and state, quiet, and the
// image check off, so a case sees what it asked about.
// refusedProcess loads the run and returns what it refuses as a process
// sandbox: a Load error, or the refusal Load recorded for the boot to return,
// which leaves stop, rm and info able to reach the sandbox.
func refusedProcess(t *testing.T, p profile.Profile, o Options, rt runtime.Runtime) error {
	t.Helper()
	c, err := loadProcess(t, p, o, rt)
	if err != nil {
		return err
	}
	return c.sessionRefusal()
}

func loadProcess(t *testing.T, p profile.Profile, o Options, rt runtime.Runtime) (*Config, error) {
	t.Helper()
	if o.Workspace == "" {
		o.Workspace = t.TempDir()
	}
	if o.Policies == nil {
		o.Policies = &PolicySet{}
	}
	c, err := Load(p, o, rt)
	if err != nil {
		return nil, err
	}
	c.Out, c.Err, c.Progress = &bytes.Buffer{}, &bytes.Buffer{}, io.Discard
	c.Verify = verify.Off
	if lr, ok := rt.(*processRuntime); ok {
		lr.workspace = c.Workspace
	}
	return c, nil
}

// mustLoadProcess is loadProcess that fails the case on a refusal.
func mustLoadProcess(t *testing.T, p profile.Profile, o Options, rt runtime.Runtime) *Config {
	t.Helper()
	c, err := loadProcess(t, p, o, rt)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// recordBootOf writes a boot record for sandbox name with the isolation
// given, as a boot by this or an older release leaves it.
func recordBootOf(t *testing.T, name, isolation string) {
	t.Helper()
	if err := updateBoots(func(all map[string]BootRecord) bool {
		all[name] = BootRecord{BootedAt: time.Now().UTC(), Image: BootImage{Ref: "i"},
			Policies: []BootPolicy{}, Isolation: isolation}
		return true
	}); err != nil {
		t.Fatal(err)
	}
}

// rowsOf is a block's rows by label, the first of each.
func rowsOf(rows []envelopeRow) map[string]string {
	out := map[string]string{}
	for _, r := range rows {
		if _, ok := out[r.label]; !ok && r.label != "" {
			out[r.label] = r.value
		}
	}
	return out
}

// The flag, then the variable, then the profile, and the setting names the
// one that chose process, so the ISOLATION row and a refusal say what to
// change.
func TestProcessIsolationIsChosenByFlagVariableOrProfileInThatOrder(t *testing.T) {
	isolateHome(t)
	plain := testProfile(t, "")
	asks := testProfile(t, "isolation: process\n")
	for _, tc := range []struct {
		name    string
		p       profile.Profile
		flag    string
		env     string
		setting string
	}{
		{"the flag", plain, IsolationProcess, "", "--isolation process"},
		{"the variable", plain, "", "process", "BRIG_ISOLATION=process"},
		{"the profile", asks, "", "", "isolation: process in profile x"},
		{"the variable over the profile", asks, "", "process", "BRIG_ISOLATION=process"},
		{"the flag over both", asks, IsolationProcess, "process", "--isolation process"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv("BRIG_ISOLATION", tc.env)
			}
			c := mustLoadProcess(t, tc.p, Options{Isolation: tc.flag}, newProcessRuntime(t))
			if !c.processIsolation() || c.isolationSetting != tc.setting || c.needMicroVM {
				t.Errorf("mode %q from %q, microVM required %v; want process from %q", c.isolationMode,
					c.isolationSetting, c.needMicroVM, tc.setting)
			}
			if spec := c.backendSpec(c.hypervisor()); spec.Isolation != IsolationProcess || spec.IsolationSetting != tc.setting {
				t.Errorf("the runtime is asked for %q from %q", spec.Isolation, spec.IsolationSetting)
			}
		})
	}
	c := mustLoadProcess(t, plain, Options{}, newProcessRuntime(t))
	if c.processIsolation() || c.isolationSetting != "" {
		t.Errorf("a run that chose nothing is a process run from %q", c.isolationSetting)
	}
}

// --isolation microvm is a requirement, and a profile that asks for a process
// does not lift it: the run requires a microVM and asks hull for no process.
func TestTheFlagRequirementBeatsAProfileThatAsksForProcess(t *testing.T) {
	isolateHome(t)
	t.Setenv("BRIG_ISOLATION", "process")
	c := mustLoadProcess(t, testProfile(t, "isolation: process\n"), Options{Isolation: IsolationMicroVM},
		newProcessRuntime(t))
	if !c.needMicroVM || c.processIsolation() {
		t.Errorf("microVM required %v, process %v", c.needMicroVM, c.processIsolation())
	}
	if spec := c.backendSpec(c.hypervisor()); spec.Isolation != "" || spec.Hypervisor == "" {
		t.Errorf("the runtime is asked for isolation %q on hypervisor %q", spec.Isolation, spec.Hypervisor)
	}
}

// BRIG_ISOLATION takes process alone: microvm there is a requirement a shell
// profile could set, and a typo is a boot nobody chose. Both are refused at
// Load by name.
func TestLoadRefusesBRIGISOLATIONMicroVMOrATypo(t *testing.T) {
	isolateHome(t)
	for _, v := range []string{"microvm", "proces"} {
		t.Run(v, func(t *testing.T) {
			t.Setenv("BRIG_ISOLATION", v)
			_, err := loadProcess(t, testProfile(t, ""), Options{}, newProcessRuntime(t))
			if err == nil || !strings.Contains(err.Error(), "BRIG_ISOLATION") || !strings.Contains(err.Error(), `"`+v+`"`) {
				t.Errorf("BRIG_ISOLATION=%s: %v", v, err)
			}
		})
	}
	t.Run("the agent's own name", func(t *testing.T) {
		t.Setenv("BRIG_X_ISOLATION", "microvm")
		_, err := loadProcess(t, testProfile(t, ""), Options{}, newProcessRuntime(t))
		if err == nil || !strings.Contains(err.Error(), "BRIG_X_ISOLATION") {
			t.Errorf("BRIG_X_ISOLATION=microvm: %v", err)
		}
	})
}

// A line that names no isolation reads the record of the sandbox it joins,
// so `brig sh` after a process boot joins the process sandbox rather than
// restarting it as a microVM.
func TestALineNamingNoIsolationInheritsTheSandboxsRecord(t *testing.T) {
	isolateHome(t)
	recordBootOf(t, "brig-x", IsolationProcess)
	rt := newProcessRuntime(t)
	rt.running = true
	c := mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	if !c.processIsolation() || c.isolationSetting != "the isolation sandbox brig-x was booted with" {
		t.Fatalf("mode %q from %q, want the record's process", c.isolationMode, c.isolationSetting)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("the process sandbox was not joined: %v", err)
	}
	if rt.boots != 0 || rt.stops != 0 || rt.removes != 0 {
		t.Errorf("joined with %d boots, %d stops and %d removes", rt.boots, rt.stops, rt.removes)
	}
	if c.instanceTmp != rt.tmp {
		t.Errorf("the join found tmp %q", c.instanceTmp)
	}
}

// The record of a process sandbox that is not running chooses nothing: Load
// resolves the microVM a plain line boots, and a sandbox that stopped
// between Load and the boot, whose record chose process while it was up, is
// refused rather than booted as a process by nothing on the line.
func TestABootNeverTakesItsIsolationFromARecord(t *testing.T) {
	isolateHome(t)
	recordBootOf(t, "brig-x", IsolationProcess)
	rt := newProcessRuntime(t)
	c := mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	if c.processIsolation() || c.isolationSetting != "" {
		t.Errorf("a stopped process sandbox's record chose %q from %q", c.isolationMode, c.isolationSetting)
	}
	rt.running = true
	c = mustLoadProcess(t, testProfile(t, ""), Options{}, rt)
	if !c.processIsolation() || !c.isolationFromRecord {
		t.Fatalf("a running process sandbox's record was not taken: %q", c.isolationMode)
	}
	rt.running = false
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "stopped after brig looked") ||
		!strings.Contains(err.Error(), "--isolation process") {
		t.Errorf("EnsureRunning = %v, want the refusal of a boot the record chose", err)
	}
	if rt.boots != 0 {
		t.Errorf("%d boots", rt.boots)
	}
}

// The isolation a run resolves, flag over BRIG_ISOLATION over the profile
// over the boot record of a running sandbox, decides what a fresh boot is. A sandbox that is up
// is never restarted for it: a join to one booted with the other isolation
// is refused as exit 7's IsolationMismatchError, which names what the
// sandbox runs as, what chose this run's isolation, and the brig stop that
// lets the next run boot it. The combinations of the four settings are here,
// over a sandbox that is up and one that is not.
func TestTheIsolationAJoinGetsIsTheOneTheSandboxRunsAs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		recorded string // "" is a microVM record, "none" no record at all
		live     runtime.Boundary
		flag     string
		env      string
		profile  bool
		running  bool
		// refused is the setting the refusal names, or "" for a run that
		// joins or boots; records is what the boot that follows records.
		refused, records string
	}{
		{name: "the flag asks process of a microVM", flag: IsolationProcess, running: true,
			refused: "--isolation process"},
		{name: "the variable asks process of a microVM", env: "process", running: true,
			refused: "BRIG_ISOLATION=process"},
		{name: "the profile asks process of a microVM", profile: true, running: true,
			refused: "isolation: process in profile x"},
		{name: "the flag asks a microVM of a process", recorded: IsolationProcess, flag: IsolationMicroVM,
			running: true, refused: "--isolation microvm"},
		{name: "the flag asks a microVM over the variable and the profile", recorded: IsolationProcess,
			flag: IsolationMicroVM, env: "process", profile: true, running: true, refused: "--isolation microvm"},
		{name: "the variable agrees with a process record", recorded: IsolationProcess, env: "process",
			running: true},
		{name: "the record keeps a process", recorded: IsolationProcess, running: true},
		{name: "the record keeps a microVM", running: true},
		{name: "hull says process with no record, and the flag asks a microVM", recorded: "none",
			live: runtime.BoundaryProcess, flag: IsolationMicroVM, running: true, refused: "--isolation microvm"},
		{name: "hull says microVM with no record, and the profile asks process", recorded: "none",
			live: runtime.BoundaryVM, profile: true, running: true, refused: "isolation: process in profile x"},
		{name: "hull says process with no record, and the profile asks process", recorded: "none",
			live: runtime.BoundaryProcess, profile: true, running: true},
		{name: "a stopped process boots a microVM for the flag", recorded: IsolationProcess,
			flag: IsolationMicroVM, records: ""},
		{name: "a stopped process boots a microVM for the flag over the variable", recorded: IsolationProcess,
			flag: IsolationMicroVM, env: "process", profile: true, records: ""},
		{name: "a stopped process boots a microVM when nothing names one", recorded: IsolationProcess,
			records: ""},
		{name: "a stopped microVM boots a process for the variable", env: "process", records: IsolationProcess},
		{name: "a stopped microVM boots a process for the profile", profile: true, records: IsolationProcess},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			if tc.recorded != "none" {
				recordBootOf(t, "brig-x", tc.recorded)
			}
			if tc.env != "" {
				t.Setenv("BRIG_ISOLATION", tc.env)
			}
			p := testProfile(t, "")
			if tc.profile {
				p = testProfile(t, "isolation: process\n")
			}
			rt := newProcessRuntime(t)
			rt.running = tc.running
			rt.runningIsolation = runtime.Isolation{Boundary: tc.live, Detail: "up"}
			c := mustLoadProcess(t, p, Options{Isolation: tc.flag}, rt)
			err := c.EnsureRunning(creds.Set{})
			if tc.refused != "" {
				var mismatch *IsolationMismatchError
				if !errors.As(err, &mismatch) {
					t.Fatalf("EnsureRunning = %v, want the isolation mismatch refusal", err)
				}
				for _, want := range []string{"sandbox brig-x is running as a", tc.refused, "brig stop",
					"does not restart a running sandbox"} {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not say %q: %v", want, err)
					}
				}
				if rt.boots != 0 || rt.stops != 0 || rt.removes != 0 {
					t.Errorf("a refused join made %d boots, %d stops and %d removes", rt.boots, rt.stops, rt.removes)
				}
				return
			}
			if err != nil {
				t.Fatalf("EnsureRunning = %v", err)
			}
			if tc.running {
				if rt.boots != 0 || rt.stops != 0 || rt.removes != 0 {
					t.Errorf("a join made %d boots, %d stops and %d removes", rt.boots, rt.stops, rt.removes)
				}
				return
			}
			if rt.boots != 1 {
				t.Errorf("%d boots of a sandbox that was not up", rt.boots)
			}
			if got := BootRecords()["brig-x"].Isolation; got != tc.records {
				t.Errorf("the new boot is recorded as %q, want %q", got, tc.records)
			}
		})
	}
}

// brig info --isolation microvm refuses the join a run would refuse, with the
// same error, and passes over a stopped sandbox whose next boot is a microVM.
func TestInfoRefusesTheJoinARunWouldRefuse(t *testing.T) {
	isolateHome(t)
	recordBootOf(t, "brig-x", IsolationProcess)
	rt := newProcessRuntime(t)
	rt.running = true
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationMicroVM}, rt)
	var mismatch *IsolationMismatchError
	if err := c.IsolationRefusal(); !errors.As(err, &mismatch) {
		t.Errorf("IsolationRefusal = %v, want the isolation mismatch refusal", err)
	}
	rt.running = false
	if err := c.IsolationRefusal(); err != nil {
		t.Errorf("a stopped process sandbox refused the microVM its next boot is: %v", err)
	}
}

// A sandbox with no boot record is joined when hull cannot say what it runs
// as: brig does not know what it was booted as, and a join must not cost a
// boot.
func TestAnUnrecordedSandboxHullCannotPlaceIsJoined(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	rt.running = true
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.boots != 0 || rt.stops != 0 {
		t.Errorf("%d boots and %d stops for a sandbox with no record", rt.boots, rt.stops)
	}
}

// A fresh process run resolves its posture for the process boundary: the
// shared posture recorded for the microVM the session ran before is not
// its own, and would refuse it. A process sandbox's own record is kept, and
// so is a microVM's for a microVM run.
func TestAProcessRunDoesNotInheritAMicroVMsPosture(t *testing.T) {
	for _, tc := range []struct {
		name, recorded, posture string
		flag                    string
		want                    Network
	}{
		{"a microVM's shared", "", "shared", IsolationProcess, NetIsolated},
		{"a microVM's shared with no boot record", "none", "shared", IsolationProcess, NetIsolated},
		{"a process sandbox's offline", IsolationProcess, "none", IsolationProcess, NetOffline},
		{"a microVM's offline for a microVM run", "", "none", "", NetOffline},
		{"a microVM's offline for a process run", "", "none", IsolationProcess, NetOffline},
		{"a process sandbox's offline for a microVM run", IsolationProcess, "none", IsolationMicroVM, NetOffline},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			if tc.recorded != "none" {
				recordBootOf(t, "brig-x", tc.recorded)
			}
			ws := t.TempDir()
			if err := writeSessionIndex(map[string]sessionEntry{"x": {Home: ws, Sandbox: "brig-x"}}); err != nil {
				t.Fatal(err)
			}
			if err := runtime.RecordBootedNet("brig-x", tc.posture); err != nil {
				t.Fatal(err)
			}
			c, err := loadProcess(t, testProfile(t, ""), Options{Isolation: tc.flag, Workspace: ws},
				newProcessRuntime(t))
			if err != nil {
				t.Fatal(err)
			}
			if err := c.sessionRefusal(); err != nil {
				t.Fatalf("the run was refused: %v", err)
			}
			if c.Network != tc.want {
				t.Errorf("posture %q from %q, want %q", c.Network, c.networkSource, tc.want)
			}
		})
	}
}

// On macOS hull mounts a volume at its own path, so the workspace and the
// project are where they are on the host, HOME is hull's instance home and
// brig sets none, and the rows say so.
func TestAMacOSProcessRunMountsHomeAndProjectAtTheirOwnPaths(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	project := t.TempDir()
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess, Project: project}, rt)
	resolved := c.ProjectReal
	if c.GuestProject != resolved || c.GuestCwd != resolved {
		t.Errorf("the project is at %q and the agent starts in %q, want %q", c.GuestProject, c.GuestCwd, resolved)
	}
	shares := c.shares(c.Workspace, project, []runtime.Share{{Host: "/v", Guest: "/v"}})
	want := []runtime.Share{{Host: c.Workspace, Guest: c.Workspace}, {Host: project, Guest: project}}
	if !slices.Equal(shares, want) {
		t.Errorf("shares %+v, want %+v", shares, want)
	}
	rows := rowsOf(c.envelope(creds.Set{}))
	if got, want := rows["WORKSPACE"], c.Workspace+" (read-write, mounted at its own path, which is HOME)"; got != want {
		t.Errorf("WORKSPACE %q, want %q", got, want)
	}
	if got := rows["PROJECT"]; got != resolved+" (read-write, mounted at "+resolved+")" {
		t.Errorf("PROJECT %q", got)
	}
	if got := rows["NETWORK"]; !strings.Contains(got, "no IP network") {
		t.Errorf("NETWORK %q", got)
	}
	if got := rowsOf(c.planRows(c.Plan()))["HOME"]; got != rows["WORKSPACE"] {
		t.Errorf("the plan's HOME %q is not the envelope's %q", got, rows["WORKSPACE"])
	}
	// HOME is the workspace, handed to hull over its instance home.
	if env := c.guestEnv(creds.Set{}); len(env) == 0 || env[0] != (runtime.Var{Name: "HOME", Value: c.Workspace}) {
		t.Errorf("a process sandbox on macOS is handed %+v, want HOME=%s first", env, c.Workspace)
	}
	c.routePorts = []int{40123}
	spec := c.backendSpec(c.hypervisor())
	if spec.Isolation != IsolationProcess || spec.Net != "none" || !slices.Equal(spec.LoopbackPorts, []int{40123}) {
		t.Errorf("the spec asks for %q on %q reaching %v", spec.Isolation, spec.Net, spec.LoopbackPorts)
	}

	// With no project the agent starts in the workspace, never in hull's
	// instance home, which goes with the instance.
	none := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, rt)
	if none.GuestCwd != none.Workspace {
		t.Errorf("a process run with no project starts in %q, want the workspace %q", none.GuestCwd, none.Workspace)
	}
}

// The instance's tmp is a host path that differs per sandbox, and the
// profile's digest is what a target's approval covers. So it is never
// written into the profile, and two runs of one profile on two hosts share a
// digest.
func TestAMacOSProcessRunKeepsTheProfileDigestFreeOfHostPaths(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	a := mustLoadProcess(t, p, Options{Isolation: IsolationProcess}, newProcessRuntime(t))
	before := a.ConfigDigest()
	if err := a.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	if a.ConfigDigest() != before || a.Profile.GuestHome != "/home/x" {
		t.Errorf("the instance home moved the digest, or the profile's home is %q", a.Profile.GuestHome)
	}
	b := mustLoadProcess(t, p, Options{Isolation: IsolationProcess}, newProcessRuntime(t))
	if err := b.fillInstanceDirs(); err != nil {
		t.Fatal(err)
	}
	if b.ConfigDigest() != before {
		t.Error("two hosts' instance homes gave one profile two digests")
	}
}

// hull on Linux mounts the workspace into a process sandbox at the guest
// home, as for a microVM, and the project beside it, so the run carries both
// as shares, the host's agent configuration goes into the workspace as it
// does for a microVM, and the rows say so. The volumes a microVM shares are
// not shares here: a process sandbox lays them out as directories and links.
func TestALinuxProcessRunMountsTheWorkspaceAtTheGuestHome(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	p := testProfile(t, "")
	project := t.TempDir()
	for _, o := range []Options{{Isolation: IsolationProcess, Project: project},
		{Isolation: IsolationProcess, Skills: true}} {
		if err := refusedProcess(t, p, o, rt); err != nil {
			t.Errorf("%+v on Linux: %v", o, err)
		}
	}
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess, Project: project}, rt)
	if !c.linuxProcess() {
		t.Fatal("the case is not a Linux process run")
	}
	shares := c.shares(c.Workspace, c.Project, []runtime.Share{{Host: "/pin", Guest: "/home/x/.claude"}})
	want := []runtime.Share{{Host: c.Workspace, Guest: "/home/x"}, {Host: c.Project, Guest: c.GuestProject}}
	if !slices.Equal(shares, want) {
		t.Errorf("shares %+v, want %+v", shares, want)
	}
	if got := rowsOf(c.envelope(creds.Set{}))["WORKSPACE"]; got != c.Workspace+" (read-write)" {
		t.Errorf("WORKSPACE %q", got)
	}
	if got := c.guestHome(); got != "/home/x" {
		t.Errorf("the workspace is at %q in the sandbox", got)
	}
}

// A process sandbox cannot show a window, on either host.
func TestAProcessRunRefusesAGUIProfile(t *testing.T) {
	isolateHome(t)
	gui, ok := profile.Lookup("claude-desktop")
	if !ok || !gui.IsGUI() {
		t.Fatal("claude-desktop is not the graphical profile this case needs")
	}
	err := refusedProcess(t, gui, Options{Isolation: IsolationProcess}, newProcessRuntime(t))
	if err == nil || !strings.Contains(err.Error(), "graphical window") || !strings.Contains(err.Error(), "--isolation process") {
		t.Errorf("a graphical profile as a process: %v", err)
	}
}

// A process sandbox on macOS has no IP network, so shared, which names one,
// is refused naming what asked for it. On Linux the process joins a gateway
// and shared is a posture it can have.
func TestAProcessRunRefusesASharedNetworkOnMacOS(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "")
	err := refusedProcess(t, p, Options{Isolation: IsolationProcess, Network: "shared"}, newProcessRuntime(t))
	if err == nil || !strings.Contains(err.Error(), "has no IP network") || !strings.Contains(err.Error(), "--network") {
		t.Errorf("shared on macOS: %v", err)
	}
	for _, n := range []string{"isolated", "offline"} {
		if _, err := loadProcess(t, p, Options{Isolation: IsolationProcess, Network: n}, newProcessRuntime(t)); err != nil {
			t.Errorf("%s on macOS: %v", n, err)
		}
	}
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	if _, err := loadProcess(t, p, Options{Isolation: IsolationProcess, Network: "shared"}, rt); err != nil {
		t.Errorf("shared on Linux: %v", err)
	}
}

// process.execHost is what a process sandbox runs, so a run that requires a
// microVM cannot take it: refused by name, not dropped.
func TestAProcessRunRefusesExecHostUnderAMicroVMRequirement(t *testing.T) {
	isolateHome(t)
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: /usr/local/bin/x\n")
	err := refusedProcess(t, p, Options{Isolation: IsolationMicroVM}, newProcessRuntime(t))
	if err == nil || !strings.Contains(err.Error(), "process.execHost applies to process isolation only") {
		t.Errorf("execHost under --isolation microvm: %v", err)
	}
	c := mustLoadProcess(t, p, Options{}, newProcessRuntime(t))
	if c.AgentBinary() != "/usr/local/bin/x" || c.backendSpec("").ExecHost != "/usr/local/bin/x" {
		t.Errorf("the agent is %q and the spec runs %q", c.AgentBinary(), c.backendSpec("").ExecHost)
	}
}

// A process sandbox boots on no hypervisor, so neither BRIG_HYPERVISOR nor
// the profile's names one, and the shared default of vz is not applied to a
// run that has no network for it.
func TestAProcessRunNamesNoHypervisorAndHandsHullNoNetwork(t *testing.T) {
	isolateHome(t)
	t.Setenv("BRIG_HYPERVISOR", "vz")
	p := testProfile(t, "hypervisor: qemu\n")
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess}, nil)
	if c.hypervisor() != "" || c.netFallback != "" || c.Network != NetIsolated {
		t.Errorf("hypervisor %q, fallback %q, posture %s", c.hypervisor(), c.netFallback, c.Network)
	}
	spec := c.backendSpec(c.hypervisor())
	if spec.Hypervisor != "" || spec.Net != "none" {
		t.Errorf("the spec names hypervisor %q and network %q", spec.Hypervisor, spec.Net)
	}
	if line := c.profileIsolationOnFallback("vz"); line != "" {
		t.Errorf("a process run is told about a backend fallback: %s", line)
	}
}

// A process sandbox boots no kernel: a genericBoot profile asks the runtime
// for no boot assets, checks none, and records none.
func TestAProcessRunAsksForNoBootAssets(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	p := testProfile(t, "genericBoot: true\n")
	c := mustLoadProcess(t, p, Options{Isolation: IsolationProcess}, rt)
	c.Verify = verify.Require
	if err := c.verifyBootAssets(); err != nil {
		t.Errorf("the boot assets of a process run were checked: %v", err)
	}
	if err := c.checkBootDigests(runtime.BootAssets{}); err != nil {
		t.Errorf("the digests of a process run were checked: %v", err)
	}
	if a, err := c.resolveBootAssets(); err != nil || a != (runtime.BootAssets{}) || rt.resolved != 0 {
		t.Errorf("resolved %+v (%v), asked %d times", a, err, rt.resolved)
	}
	c.Verify = verify.Off
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if rt.resolved != 0 || rt.spec.BootAssets != (runtime.BootAssets{}) || rt.spec.Isolation != IsolationProcess {
		t.Errorf("the boot asked for %+v (%d resolves) on isolation %q", rt.spec.BootAssets, rt.resolved,
			rt.spec.Isolation)
	}
	if rt.spec.Hostname != "" || rt.spec.Hypervisor != "" || rt.spec.IsolationSetting != "--isolation process" {
		t.Errorf("the boot names hostname %q, hypervisor %q, setting %q", rt.spec.Hostname, rt.spec.Hypervisor,
			rt.spec.IsolationSetting)
	}
	rec := BootRecords()[c.VMName]
	if rec.BootAssets != nil || rec.Isolation != IsolationProcess {
		t.Errorf("the record is %+v", rec)
	}
}

// A run that requires a microVM and finds a process sandbox up with no boot
// record, which it would join, is refused as exit 7's mismatch: hull says
// what the sandbox runs as, and the refusal says to stop it.
func TestARunRequiringAMicroVMIsRefusedWhenItJoinsAProcessSandbox(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	rt.running = true
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationMicroVM}, rt)
	rt.runningIsolation = runtime.Isolation{Boundary: runtime.BoundaryProcess,
		Detail: "hull, a host process under Seatbelt (sandbox-exec), in a sandbox that is already up"}
	err := c.EnsureRunning(creds.Set{})
	var refusal *IsolationMismatchError
	if !errors.As(err, &refusal) {
		t.Fatalf("EnsureRunning = %v, want the isolation mismatch refusal", err)
	}
	for _, want := range []string{"sandbox " + c.VMName + " is running as a process sandbox", "--isolation microvm",
		"brig stop"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if rt.boots != 0 || rt.stops != 0 {
		t.Errorf("a refused run made %d boots and %d stops", rt.boots, rt.stops)
	}
}

// The ISOLATION row is the runtime's answer for the spec brig hands it, and
// the spec asks for the process, so the row names the process boundary.
func TestTheIsolationRowNamesTheProcessBoundary(t *testing.T) {
	isolateHome(t)
	t.Setenv("BRIG_ISOLATION", "process")
	c := mustLoadProcess(t, testProfile(t, ""), Options{}, newProcessRuntime(t))
	row := rowsOf(c.envelope(creds.Set{}))["ISOLATION"]
	if !strings.HasPrefix(row, "process (hull, a host process under Seatbelt") {
		t.Errorf("ISOLATION %q", row)
	}
	if got := c.Plan().Isolation; got != row {
		t.Errorf("the plan says %q and the envelope %q", got, row)
	}
}

// A process sandbox runs on the host's userland, where true is not always at
// /bin/true, so readiness is probed with a true found on PATH. A guest image
// keeps the absolute path.
func TestWaitReadyProbesWithARelativeTrueOnProcess(t *testing.T) {
	rt := newProcessRuntime(t)
	c := &Config{VMName: "brig-x", Runtime: rt, isolationMode: IsolationProcess, Progress: io.Discard,
		ReadyTimeout: time.Second}
	if !c.waitReady() {
		t.Fatal("not ready")
	}
	c.isolationMode = ""
	if !c.waitReady() {
		t.Fatal("not ready")
	}
	if len(rt.probes) != 2 || !slices.Equal(rt.probes[0], []string{"true"}) || !slices.Equal(rt.probes[1], []string{"/bin/true"}) {
		t.Errorf("probes %q", rt.probes)
	}
}

// staleRuntime says every sandbox's network is stale.
type staleRuntime struct{ processRuntime }

func (*staleRuntime) NetworkStale(string, string, string, runtime.Egress) bool { return true }

// A process sandbox on macOS has no network and no gateway to fall out of
// step with, so it is never restarted for one.
func TestAMacOSProcessSandboxIsNeverNetworkStale(t *testing.T) {
	rt := &staleRuntime{}
	c := &Config{VMName: "brig-x", Runtime: rt, isolationMode: IsolationProcess, Network: NetIsolated,
		env: NewEnv("x", func(string) (string, bool) { return "", false })}
	if c.networkStale() {
		t.Error("a process sandbox on macOS is network stale")
	}
	c.isolationMode = ""
	if !c.networkStale() {
		t.Error("the runtime's answer for a microVM was not read")
	}
}

// The agent binary a process sandbox on macOS execs from the host is pinned
// at boot, and an exec into a sandbox whose binary changed since is refused
// naming the file, before the runtime is asked.
func TestTheExecRefusesAnAgentBinaryThatChanged(t *testing.T) {
	isolateHome(t)
	bin := filepath.Join(t.TempDir(), "agent")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho one\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	rt := newProcessRuntime(t)
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+bin+"\n")
	c := mustLoadProcess(t, p, Options{}, rt)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	rec := BootRecords()[c.VMName]
	if rec.AgentBinary == nil || rec.AgentBinary.Path != bin || len(rec.AgentBinary.SHA256) != 64 {
		t.Fatalf("the boot pinned %+v", rec.AgentBinary)
	}
	if rt.spec.ExecHost != bin {
		t.Errorf("the boot runs %q", rt.spec.ExecHost)
	}
	if err := c.Exec(creds.Set{}, []string{bin}, false); err != nil || rt.replaced != 1 {
		t.Fatalf("an exec of the pinned binary: %v, %d execs", err, rt.replaced)
	}

	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho two\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for name, run := range map[string]func() error{
		"exec":     func() error { return c.Exec(creds.Set{}, []string{bin}, false) },
		"attached": func() error { _, err := c.ExecAttached(creds.Set{}, []string{bin}, false); return err },
		"shell":    func() error { return c.Shell(creds.Set{}, nil) },
	} {
		err := run()
		if err == nil || !strings.Contains(err.Error(), bin) || !strings.Contains(err.Error(), "changed since the sandbox was booted") {
			t.Errorf("%s of a changed binary: %v", name, err)
		}
	}
	if rt.replaced != 1 {
		t.Errorf("the runtime was asked to exec %d times", rt.replaced)
	}
}

// A profile edited to name another agent binary since the boot does not run
// it unpinned: the record pinned the first, and the exec is refused until the
// sandbox is booted again.
func TestTheExecRefusesAnAgentBinaryTheBootDidNotPin(t *testing.T) {
	isolateHome(t)
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")
	for _, f := range []string{a, b} {
		if err := os.WriteFile(f, []byte("#!/bin/sh\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	rt := newProcessRuntime(t)
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: "+a+"\n")
	c := mustLoadProcess(t, p, Options{}, rt)
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	c.Profile.Process.ExecHost = b
	err := c.Exec(creds.Set{}, []string{b}, false)
	if err == nil || !strings.Contains(err.Error(), b) || !strings.Contains(err.Error(), a) {
		t.Fatalf("an exec of an unpinned binary: %v", err)
	}
	if rt.replaced != 0 {
		t.Errorf("the runtime was asked to exec %d times", rt.replaced)
	}
}

// hull on Linux runs the image with the directory that holds
// process.execHost shared read-only, and refuses a directory that would show
// the instance more than the tool. The run refuses it first, by hull's rule
// and naming the profile, and boots nothing: /usr/local/bin lies under /usr.
func TestALinuxProcessRunRefusesExecHost(t *testing.T) {
	isolateHome(t)
	rt := newProcessRuntime(t)
	onLinux(t, rt)
	p := testProfile(t, "isolation: process\nprocess:\n  execHost: /usr/local/bin/x\n")
	err := refusedProcess(t, p, Options{}, rt)
	if err == nil || !strings.Contains(err.Error(), "the x profile: process.execHost /usr/local/bin/x") ||
		!strings.Contains(err.Error(), "lies under /usr, a system directory") {
		t.Fatalf("execHost on Linux: %v", err)
	}
	c := mustLoadProcess(t, p, Options{}, rt)
	if err := c.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "lies under /usr") {
		t.Errorf("the boot: %v", err)
	}
	if rt.boots != 0 {
		t.Errorf("the runtime was asked to boot %d times", rt.boots)
	}
}

// A process refusal is the boot's to return: Load still hands stop and rm the
// sandbox, so BRIG_ISOLATION=process cannot lock a user out of the microVM
// sandboxes they already have.
func TestAProcessRefusalDoesNotStopLoadReachingTheSandbox(t *testing.T) {
	isolateHome(t)
	t.Setenv("BRIG_ISOLATION", "process")
	gui, ok := profile.Lookup("claude-desktop")
	if !ok {
		t.Fatal("no graphical profile")
	}
	c, err := loadProcess(t, gui, Options{}, newProcessRuntime(t))
	if err != nil {
		t.Fatalf("Load refused, so stop and rm cannot reach the sandbox: %v", err)
	}
	if err := c.sessionRefusal(); err == nil || !strings.Contains(err.Error(), "graphical window") {
		t.Errorf("the boot's refusal: %v", err)
	}
}

// A running process sandbox's Seatbelt profile allows the ports it booted
// with, so a route on another port restarts it.
func TestALoopbackPortTheBootDidNotAllowRestartsAProcessSandbox(t *testing.T) {
	isolateHome(t)
	c := mustLoadProcess(t, testProfile(t, ""), Options{Isolation: IsolationProcess}, newProcessRuntime(t))
	c.recordedIsolation = IsolationProcess
	c.routePorts = []int{4100}
	if c.loopbackStale() == "" {
		t.Error("a sandbox booted with no port was kept for a route on 4100")
	}
	c.recordedPorts = []int{4100}
	if got := c.loopbackStale(); got != "" {
		t.Errorf("a sandbox booted with 4100 was restarted: %s", got)
	}
	c.recordedIsolation = ""
	c.recordedPorts = nil
	if got := c.loopbackStale(); got != "" {
		t.Errorf("a sandbox with no boot record was restarted: %s", got)
	}
}
