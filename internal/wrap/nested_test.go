package wrap

import (
	"encoding/json"
	"errors"
	"os"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// clearNested unsets every setting a nested run reads, so a case starts from
// a shell that set none of them. It also stands in for an hvi that can nest,
// so a run on macOS stays on hvi whatever hvi the test host has.
func clearNested(t *testing.T) {
	t.Helper()
	saved := runtime.HviNests
	t.Cleanup(func() { runtime.HviNests = saved })
	runtime.HviNests = func(runtime.Runtime) runtime.NestedHost {
		return runtime.NestedHost{OK: true, Known: true, Detail: "Hypervisor.framework reports EL2"}
	}
	for _, key := range []string{"NESTED_IMAGE", "HYPERVISOR", "IMAGE", "MEM", "CPUS"} {
		for _, name := range []string{"BRIG_" + key, "BRIG_CLAUDE_CODE_" + key} {
			t.Setenv(name, "")
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func nestedEnv(m map[string]string) Env {
	return NewEnv("claude-code", func(k string) (string, bool) { v, ok := m[k]; return v, ok })
}

// nestedClaude is the built-in claude-code with nested: true, which is what
// brig agent new --from claude-code and one edited line give a user.
func nestedClaude(t *testing.T) profile.Profile {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("the claude-code profile is not loaded")
	}
	p.Nested = true
	return p
}

// mustLoadNested resolves one invocation of nestedClaude the way the command
// line does.
func mustLoadNested(t *testing.T, o Options) *Config {
	t.Helper()
	c, err := Load(nestedClaude(t), o, nil)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The profile's nested: true is the only thing that asks for a nested run,
// and it says so in the NESTED row's words.
func TestNestedRequest(t *testing.T) {
	if on, source := nestedRequest(testProfile(t, "")); on || source != "" {
		t.Errorf("a plain profile: nested %v from %q", on, source)
	}
	if on, source := nestedRequest(testProfile(t, "nested: true\n")); !on || source != "the profile's nested: true" {
		t.Errorf("nested: true: nested %v from %q", on, source)
	}
}

// A session label is a name. claude@nested is an ordinary session of a
// profile that is not nested: the agent's image, backend and limits, and no
// NESTED row. A profile with nested: true is nested under any label, and
// under none.
func TestTheNestedLabelIsASessionName(t *testing.T) {
	isolateState(t)
	clearNested(t)
	c := mustLoad(t, Options{Name: "nested"})
	if c.Nested || c.NestedSource != "" || c.Image != "ghcr.io/brig-sh/claude-code-stock:root" ||
		c.Mem != 4096 || c.backendSpec(c.hypervisor()).Nested || c.nestedLine() != "" {
		t.Errorf("claude@nested is nested: %v from %q, image %q, mem %d", c.Nested, c.NestedSource, c.Image, c.Mem)
	}
	for _, label := range []string{"", "nested", "refactor"} {
		c := mustLoadNested(t, Options{Name: label})
		if !c.Nested || c.NestedSource != "the profile's nested: true" || !c.backendSpec(c.hypervisor()).Nested {
			t.Errorf("label %q: a nested: true profile is not nested: %v from %q", label, c.Nested, c.NestedSource)
		}
	}
}

// A nested run keeps the run's backend where it nests. On macOS one that
// did not name hvi falls back to vz when the hvi cannot nest, and says why.
// A backend brig does not nest on is refused, by the setting or the profile
// that named it: on Linux every monitor but hvi.
func TestNestedHypervisor(t *testing.T) {
	claudeLike := testProfile(t, "hypervisor: hvi\n")
	nests := func() runtime.NestedHost { return runtime.NestedHost{OK: true, Known: true} }
	cannot := func() runtime.NestedHost { return runtime.NestedHost{Known: true, Detail: "no caps"} }
	unasked := func() runtime.NestedHost { t.Error("hvi was asked"); return runtime.NestedHost{} }
	env := func(hv string) Env {
		if hv == "" {
			return nestedEnv(nil)
		}
		return nestedEnv(map[string]string{"BRIG_HYPERVISOR": hv})
	}
	for _, tc := range []struct {
		name, goos, hv string
		prof           string
		ask            func() runtime.NestedHost
		want, note     string
		refused        string
	}{
		{name: "Linux keeps hvi", goos: "linux", ask: unasked, want: "hvi"},
		{name: "Linux takes no hypervisor as hvi", goos: "linux", prof: "x", ask: unasked, want: "hvi"},
		{name: "Linux refuses BRIG_HYPERVISOR=cloud-hypervisor", goos: "linux", hv: "cloud-hypervisor", ask: unasked,
			want: "cloud-hypervisor", refused: "does not boot nested on Linux yet"},
		{name: "Linux refuses BRIG_HYPERVISOR=qemu", goos: "linux", hv: "qemu", ask: unasked, want: "qemu",
			refused: "BRIG_HYPERVISOR=qemu"},
		{name: "Linux refuses a profile on qemu", goos: "linux", prof: "hypervisor: qemu\n", ask: unasked,
			want: "qemu", refused: "hypervisor: qemu"},
		{name: "Linux refuses BRIG_HYPERVISOR=firecracker", goos: "linux", hv: "firecracker", ask: unasked,
			want: "firecracker", refused: "BRIG_HYPERVISOR=firecracker"},
		{name: "macOS keeps an hvi that nests", goos: "darwin", ask: nests, want: "hvi"},
		{name: "macOS falls back to vz", goos: "darwin", ask: cannot, want: "vz", note: "on vz: this hvi cannot nest (no caps)"},
		{name: "macOS keeps BRIG_HYPERVISOR=vz", goos: "darwin", hv: "vz", ask: unasked, want: "vz"},
		{name: "macOS keeps BRIG_HYPERVISOR=hvi that nests", goos: "darwin", hv: "hvi", ask: nests, want: "hvi"},
		{name: "macOS refuses BRIG_HYPERVISOR=hvi that cannot", goos: "darwin", hv: "hvi", ask: cannot, want: "hvi",
			refused: "BRIG_HYPERVISOR=vz"},
		{name: "macOS refuses BRIG_HYPERVISOR=qemu", goos: "darwin", hv: "qemu", ask: unasked, want: "qemu",
			refused: "BRIG_HYPERVISOR=qemu"},
		{name: "macOS refuses a nested profile on qemu", goos: "darwin", prof: "nested: true\nhypervisor: qemu\n",
			ask: unasked, want: "qemu", refused: "hypervisor: qemu"},
	} {
		p := claudeLike
		if tc.prof != "" {
			p = testProfile(t, strings.TrimPrefix(tc.prof, "x"))
		}
		q, backend, note, err := nestedHypervisor(p, env(tc.hv), nil, tc.goos, tc.ask)
		if backend != tc.want || note != tc.note {
			t.Errorf("%s: backend %q note %q, want %q %q", tc.name, backend, note, tc.want, tc.note)
		}
		if tc.refused == "" && err != nil || tc.refused != "" && (err == nil || !strings.Contains(err.Error(), tc.refused)) {
			t.Errorf("%s: refusal %v, want %q", tc.name, err, tc.refused)
		}
		// Only the fallback changes the profile's hypervisor.
		if wantProfile := map[bool]string{true: "vz", false: p.Hypervisor}[tc.note != ""]; q.Hypervisor != wantProfile {
			t.Errorf("%s: profile hypervisor %q, want %q", tc.name, q.Hypervisor, wantProfile)
		}
	}
}

// --image, then BRIG_NESTED_IMAGE, then nestedImage, then what an ordinary
// run boots.
func TestNestedImage(t *testing.T) {
	base := Origins{Image: "profile"}
	p := testProfile(t, "nestedImage: localhost:5055/n:root\n")
	for _, tc := range []struct {
		name, flag string
		env        map[string]string
		noNested   bool
		want       string
	}{
		{name: "the profile's nestedImage", want: "localhost:5055/n:root"},
		{name: "the flag", flag: "flag:1", env: map[string]string{"BRIG_NESTED_IMAGE": "env:1"}, want: "flag:1"},
		{name: "the setting", env: map[string]string{"BRIG_NESTED_IMAGE": "env:1", "BRIG_IMAGE": "plain:1"}, want: "env:1"},
		{name: "BRIG_IMAGE does not beat nestedImage", env: map[string]string{"BRIG_IMAGE": "plain:1"}, want: "localhost:5055/n:root"},
		{name: "no nestedImage takes BRIG_IMAGE", noNested: true, env: map[string]string{"BRIG_IMAGE": "plain:1"}, want: "plain:1"},
		{name: "no nestedImage takes the image", noNested: true, want: "i"},
	} {
		q := p
		if tc.noNested {
			q.NestedImage = ""
		}
		if got, _ := nestedImage(tc.flag, nestedEnv(tc.env), q, base); got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, got, tc.want)
		}
	}
}

// claude-code with nested: true, resolved as a command resolves it: the
// nested image, hvi, and at least 6 GiB and 4 vCPUs, raised from the 4096 MiB
// the profile carries. The profile without nested: true is the ordinary run,
// unchanged.
func TestLoadNestedClaude(t *testing.T) {
	isolateState(t)
	clearNested(t)
	c := mustLoadNested(t, Options{})
	if !c.Nested || c.NestedSource != "the profile's nested: true" {
		t.Fatalf("a nested: true claude-code is not nested: %v %q", c.Nested, c.NestedSource)
	}
	if c.Image != "localhost:5055/brig/claude-code-nested:root" {
		t.Errorf("image %q", c.Image)
	}
	want := "hvi"
	if c.hypervisor() != want || c.backendSpec(c.hypervisor()).Hypervisor != want {
		t.Errorf("backend %q, want %q", c.hypervisor(), want)
	}
	if !c.backendSpec(c.hypervisor()).Nested {
		t.Error("the spec handed to the runtime is not nested")
	}
	if c.Mem != nestedMinMem || c.CPUs != nestedMinCPUs || c.origins.Mem != "the nested floor" {
		t.Errorf("limits %d MiB %d vCPUs (mem from %q)", c.Mem, c.CPUs, c.origins.Mem)
	}

	plain := mustLoad(t, Options{})
	if plain.Nested || plain.Image != "ghcr.io/brig-sh/claude-code-stock:root" || plain.Mem != 4096 ||
		plain.backendSpec(plain.hypervisor()).Nested {
		t.Errorf("the ordinary run changed: nested %v, image %q, mem %d", plain.Nested, plain.Image, plain.Mem)
	}
	if plain.nestedLine() != "" || plain.infoNested() != nil {
		t.Error("the ordinary run reports a NESTED row")
	}
	if b, _ := json.Marshal(plain.Plan()); strings.Contains(string(b), `"nested"`) {
		t.Errorf("the plan of an ordinary run names nested: %s", b)
	}
}

// A limit the run names is the run's, whatever the floor.
func TestLoadNestedKeepsNamedLimits(t *testing.T) {
	isolateState(t)
	clearNested(t)
	c := mustLoadNested(t, Options{Mem: 3072, CPUs: 2})
	if c.Mem != 3072 || c.CPUs != 2 {
		t.Errorf("flags: %d MiB %d vCPUs", c.Mem, c.CPUs)
	}
	t.Setenv("BRIG_MEM", "5000")
	if c := mustLoadNested(t, Options{}); c.Mem != 5000 || c.CPUs != nestedMinCPUs {
		t.Errorf("BRIG_MEM: %d MiB %d vCPUs", c.Mem, c.CPUs)
	}
}

// BRIG_NESTED_IMAGE replaces the profile's nested image on a nested run, and
// leaves an ordinary run's image alone.
func TestLoadNestedSettings(t *testing.T) {
	isolateState(t)
	clearNested(t)
	t.Setenv("BRIG_NESTED_IMAGE", "localhost:5055/mine:1")
	if c := mustLoadNested(t, Options{}); c.Image != "localhost:5055/mine:1" {
		t.Errorf("BRIG_NESTED_IMAGE: image %q", c.Image)
	}
	if c := mustLoad(t, Options{Name: "nested"}); c.Nested || c.Image != "ghcr.io/brig-sh/claude-code-stock:root" {
		t.Errorf("BRIG_NESTED_IMAGE on an ordinary run: nested %v, image %q", c.Nested, c.Image)
	}
}

// The info and plan rows name the nested backend and what asked for it.
func TestNestedReported(t *testing.T) {
	isolateState(t)
	clearNested(t)
	c := mustLoadNested(t, Options{})
	want := "hvi"
	if line := c.nestedLine(); !strings.Contains(line, want) || !strings.Contains(line, "(from the profile's nested: true)") {
		t.Errorf("NESTED row %q", line)
	}
	if n := c.Plan().Nested; n == nil || n.Backend != want || n.Source != "the profile's nested: true" || n.Reason != "" {
		t.Errorf("plan nested %+v", n)
	}
	if n := c.InfoData(creds.Set{}).Nested; n == nil || n.Backend != want {
		t.Errorf("info nested %+v", n)
	}
	if b, _ := json.Marshal(c.Plan()); !strings.Contains(string(b), `"nested":{"backend":"hvi","source":"the profile's nested: true"}`) {
		t.Errorf("a run on its own backend gives a reason: %s", b)
	}
	// The vz fallback on macOS says why in the row and in the JSON.
	c.nestedBackend, c.nestedNote = "vz", "on vz: this hvi cannot nest (no caps)"
	if line := c.nestedLine(); !strings.HasPrefix(line, "yes, on vz") || !strings.HasSuffix(line, "; on vz: this hvi cannot nest (no caps)") {
		t.Errorf("fallback NESTED row %q", line)
	}
	if n := c.InfoData(creds.Set{}).Nested; n == nil || n.Backend != "vz" || n.Reason != c.nestedNote {
		t.Errorf("fallback info nested %+v", n)
	}
}

// A nested claude-code on macOS boots on vz, with the reason, when the hvi on the
// host cannot nest. Load reads the host's OS, so the case runs on a Mac.
func TestLoadNestedFallsBackToVz(t *testing.T) {
	if goruntime.GOOS != "darwin" {
		t.Skip("the vz fallback is macOS's")
	}
	isolateState(t)
	clearNested(t)
	runtime.HviNests = func(runtime.Runtime) runtime.NestedHost {
		return runtime.NestedHost{Known: true, Detail: "no caps"}
	}
	c := mustLoadNested(t, Options{})
	if c.hypervisor() != "vz" || c.nestedNote != "on vz: this hvi cannot nest (no caps)" || c.nestedErr != nil {
		t.Errorf("backend %q, note %q, refusal %v", c.hypervisor(), c.nestedNote, c.nestedErr)
	}
}

// A setting that names a backend that cannot nest, and a host that cannot,
// refuse the run before anything starts. A host brig cannot read proceeds.
func TestNestedRefusal(t *testing.T) {
	isolateState(t)
	clearNested(t)
	t.Setenv("BRIG_HYPERVISOR", "qemu")
	c := mustLoadNested(t, Options{})
	if err := c.nestedRefusal(); err == nil || !strings.Contains(err.Error(), "BRIG_HYPERVISOR=qemu") {
		t.Errorf("BRIG_HYPERVISOR=qemu was not refused: %v", err)
	}
	clearNested(t)
	c = mustLoadNested(t, Options{})
	c.NestedHost = func() runtime.NestedHost {
		return runtime.NestedHost{Known: true, Detail: "nested virtualization needs an Apple M3 or later"}
	}
	if err := c.nestedRefusal(); err == nil || !strings.Contains(err.Error(), "Apple M3") {
		t.Errorf("a host that cannot nest was not refused: %v", err)
	}
	c.NestedHost = func() runtime.NestedHost { return runtime.NestedHost{Detail: "cannot tell"} }
	if err := c.nestedRefusal(); err != nil {
		t.Errorf("a host brig cannot read was refused: %v", err)
	}
	// An ordinary run never asks the host.
	plain := mustLoad(t, Options{})
	plain.NestedHost = func() runtime.NestedHost { t.Error("an ordinary run asked the host"); return runtime.NestedHost{} }
	if err := plain.nestedRefusal(); err != nil {
		t.Error(err)
	}
}

// The nested image is served by a local registry and carries no signature
// of brig's: it is a third party's image, which the default mode warns
// about and boots, and never one that claims to be brig's.
func TestNestedImageIsNotOurs(t *testing.T) {
	res := verify.DefaultPolicy().Image("localhost:5055/brig/claude-code-nested:root")
	if res.Outcome != verify.NotOurs {
		t.Errorf("the local nested image verifies as %v, not as a third party's", res.Outcome)
	}
}

// Only a generic boot on hull on Linux takes the nested kernel, and a host
// without it refuses with find's reason.
func TestNestedBootAssets(t *testing.T) {
	asked := 0
	find := func() (string, error) { asked++; return "/data/share/guest-nested", nil }
	if dir, err := nestedBootAssets(true, true, find); err != nil || dir != "/data/share/guest-nested" {
		t.Errorf("hull on Linux: %q %v", dir, err)
	}
	for _, c := range [][2]bool{{true, false}, {false, true}} {
		if dir, _ := nestedBootAssets(c[0], c[1], find); dir != "" {
			t.Errorf("generic %v, Linux hull %v: %q", c[0], c[1], dir)
		}
	}
	if asked != 1 {
		t.Errorf("find asked %d times, want once", asked)
	}
	missing := func() (string, error) { return "", errors.New("no guest-nested") }
	if _, err := nestedBootAssets(true, true, missing); err == nil {
		t.Error("a host with no nested kernel was not refused")
	}
}
