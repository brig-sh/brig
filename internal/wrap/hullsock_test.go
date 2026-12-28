package wrap

import (
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/brigsock"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/verify"
)

// hullHomeForLabel returns a HOME path whose length leaves room for a label of
// exactly want characters in a profile run's hull agent socket path: want fits
// and want+1 does not.
func hullHomeForLabel(t *testing.T, want int) string {
	t.Helper()
	const profile = "x"
	for n := 1; n < brigsock.MaxPath; n++ {
		home := "/" + strings.Repeat("h", n-1)
		if _, nameMax := hullSocketPath(home, NamePrefix+profile+"-"); nameMax-len(NamePrefix)-len(profile)-1 == want {
			return home
		}
	}
	t.Fatalf("no HOME length leaves room for a %d character label", want)
	return ""
}

// hullHomeForNameMax returns a HOME path that leaves room for a sandbox name
// of exactly want characters: want fits and want+1 does not.
func hullHomeForNameMax(t *testing.T, want int) string {
	t.Helper()
	for n := 1; n < brigsock.MaxPath; n++ {
		home := "/" + strings.Repeat("h", n-1)
		if _, nameMax := hullSocketPath(home, ""); nameMax == want {
			return home
		}
	}
	t.Fatalf("no HOME length leaves room for a %d character sandbox name", want)
	return ""
}

// A long HOME and a long label together push hull's agent socket past the
// kernel's limit. hull catches that inside its boot; brig refuses before
// anything starts, in plan and run alike, and says how long a label fits.
func TestALabelTooLongForHullSocketsIsRefusedInPlanAndRun(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	const labelMax = 4
	t.Setenv("HOME", hullHomeForLabel(t, labelMax))

	ok := strings.Repeat("a", labelMax)
	c := loadThroughHull(t, testProfile(t, ""), Options{Name: ok, Workspace: t.TempDir()}, absentHull)
	c.MacOSVersion = func() string { return "15.4" }
	if d := c.Plan(); d.Refused != nil {
		t.Errorf("a %d character label, the longest that fits under this HOME, is refused: %s", labelMax, d.Refused.Reason)
	}

	bad := ok + "b"
	refused := loadThroughHull(t, testProfile(t, ""), Options{Name: bad, Workspace: t.TempDir()}, absentHull)
	refused.MacOSVersion = func() string { return "15.4" }
	d := refused.Plan()
	if d.Refused == nil {
		t.Fatal("a label one character over the limit is not refused: the plan says nothing")
	}
	path, _ := hullSocketPath(os.Getenv("HOME"), refused.VMName)
	for _, want := range []string{
		fmt.Sprintf("hull's agent socket for sandbox %q is %s", refused.VMName, path),
		fmt.Sprintf("at most %d bytes", brigsock.MaxPath),
		fmt.Sprintf("a label can be at most %d characters", labelMax),
	} {
		if !strings.Contains(d.Refused.Reason, want) {
			t.Errorf("refusal = %q, want it to say %q", d.Refused.Reason, want)
		}
	}
	refused.Verify = verify.Off
	err := refused.EnsureRunning(creds.Set{})
	if err == nil {
		t.Fatal("the run was not refused, so the case tests nothing")
	}
	if err.Error() != d.Refused.Reason {
		t.Errorf("the plan says\n  %s\nand the run says\n  %s", d.Refused.Reason, err)
	}
}

// A name that carries no label, a BRIG_NAME, still gets the longest sandbox
// name that fits rather than a label budget it has no use for.
func TestALongSandboxNameWithoutALabelNamesTheLongestName(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	t.Setenv("HOME", hullHomeForLabel(t, 4))
	t.Setenv("BRIG_NAME", "brig-"+strings.Repeat("z", 40))

	c := loadThroughHull(t, testProfile(t, ""), Options{Workspace: t.TempDir()}, absentHull)
	c.MacOSVersion = func() string { return "15.4" }
	d := c.Plan()
	if d.Refused == nil {
		t.Fatal("an over-long sandbox name is not refused")
	}
	if !strings.Contains(d.Refused.Reason, "a sandbox name can be at most ") {
		t.Errorf("refusal = %q, want the longest sandbox name that fits", d.Refused.Reason)
	}
}

// A nerdctl run has no hull socket, so a long HOME and label must not refuse
// it.
func TestANerdctlRunIsNotRefusedForAHullSocketPath(t *testing.T) {
	isolateState(t)
	t.Setenv("HOME", hullHomeForLabel(t, 1))
	home := t.TempDir()
	rt := &networkDefaultRuntime{livenessRuntime: &livenessRuntime{workspace: home}, kind: "nerdctl"}
	c, err := Load(testProfile(t, "hypervisor: hvi\n"), Options{Name: strings.Repeat("n", 30), Workspace: home}, rt)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.hullSocketRefusal(); got != nil {
		t.Errorf("a nerdctl run is refused for a hull socket path: %s", got)
	}
}

// A Brigfile target's label is target or target.slug, so the budget it names
// is for the session slug after the target name and the dot.
func TestABrigfileTargetWithASessionReportsTheSessionLabelBudget(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	const labelMax = 12 // "dev.refactor"
	id := ProjectIdentity("/src/a", "dev", "refactor", "")
	nameMax := len(projectPrefix) + 1 + len(strings.TrimPrefix(id.Key, projectKeyPrefix)) + labelMax
	t.Setenv("HOME", hullHomeForNameMax(t, nameMax))

	tg := repoTarget()
	tg.Name, tg.Session = "dev", "refactor"
	fits := loadThroughHull(t, repoClaude(t), Options{Identity: &id, Target: tg, Policies: &PolicySet{}}, absentHull)
	if got := fits.hullSocketRefusal(); got != nil {
		t.Fatalf("a Brigfile target label at the limit is refused: %s", got)
	}

	idLong := ProjectIdentity("/src/a", "dev", "refactorx", "")
	tgLong := repoTarget()
	tgLong.Name, tgLong.Session = "dev", "refactorx"
	refused := loadThroughHull(t, repoClaude(t), Options{Identity: &idLong, Target: tgLong, Policies: &PolicySet{}}, absentHull)
	got := refused.hullSocketRefusal()
	if got == nil {
		t.Fatal("a session label one character over the limit is not refused")
	}
	if want := "a label can be at most 8 characters"; !strings.Contains(got.Error(), want) {
		t.Errorf("refusal = %q, want it to say %q", got, want)
	}
}

// A Brigfile target with no session has only the target name to shorten.
func TestABrigfileTargetWithoutASessionReportsTheTargetNameBudget(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	const targetMax = 4
	id := ProjectIdentity("/src/a", "dev", "", "")
	nameMax := len(projectPrefix) + 1 + len(strings.TrimPrefix(id.Key, projectKeyPrefix)) + targetMax
	t.Setenv("HOME", hullHomeForNameMax(t, nameMax))

	tg := repoTarget()
	tg.Name, tg.Session = "dev", ""
	fits := loadThroughHull(t, repoClaude(t), Options{Identity: &id, Target: tg, Policies: &PolicySet{}}, absentHull)
	if got := fits.hullSocketRefusal(); got != nil {
		t.Fatalf("a Brigfile target name at the limit is refused: %s", got)
	}

	idLong := ProjectIdentity("/src/a", "device", "", "")
	tgLong := repoTarget()
	tgLong.Name, tgLong.Session = "device", ""
	refused := loadThroughHull(t, repoClaude(t), Options{Identity: &idLong, Target: tgLong, Policies: &PolicySet{}}, absentHull)
	got := refused.hullSocketRefusal()
	if got == nil {
		t.Fatal("a Brigfile target name one character over the limit is not refused")
	}
	if want := "a target name can be at most 4 characters"; !strings.Contains(got.Error(), want) {
		t.Errorf("refusal = %q, want it to say %q", got, want)
	}
}

// BRIG_NAME can share a profile's prefix and can still carry a session slug;
// the budget must subtract the whole fixed part before the slug.
func TestABRIGNAMEWithASlugReportsTheSlugBudget(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	t.Setenv("BRIG_NAME", "brig-claude-code-foo")
	const slugMax = 4
	nameMax := len("brig-claude-code-foo-") + slugMax
	t.Setenv("HOME", hullHomeForNameMax(t, nameMax))

	fits := loadThroughHull(t, repoClaude(t), Options{Name: strings.Repeat("a", slugMax), Workspace: t.TempDir()}, absentHull)
	if got := fits.hullSocketRefusal(); got != nil {
		t.Fatalf("a BRIG_NAME slug at the limit is refused: %s", got)
	}

	refused := loadThroughHull(t, repoClaude(t), Options{Name: strings.Repeat("a", slugMax+1), Workspace: t.TempDir()}, absentHull)
	got := refused.hullSocketRefusal()
	if got == nil {
		t.Fatal("a BRIG_NAME slug one character over the limit is not refused")
	}
	if want := "a label can be at most 4 characters"; !strings.Contains(got.Error(), want) {
		t.Errorf("refusal = %q, want it to say %q", got, want)
	}
}

// A BRIG_NAME that happens to start with a profile's prefix but has no slug
// has no label to shorten; it reports the sandbox name budget.
func TestABRIGNAMEWithNoSlugReportsTheSandboxNameBudget(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	t.Setenv("BRIG_NAME", "brig-claude-code-"+strings.Repeat("z", 40))
	const nameMax = 20
	t.Setenv("HOME", hullHomeForNameMax(t, nameMax))

	c := loadThroughHull(t, repoClaude(t), Options{Workspace: t.TempDir()}, absentHull)
	got := c.hullSocketRefusal()
	if got == nil {
		t.Fatal("an over-long BRIG_NAME is not refused")
	}
	if strings.Contains(got.Error(), "label") {
		t.Errorf("refusal = %q, want no label advice for a BRIG_NAME with no slug", got)
	}
	if want := fmt.Sprintf("a sandbox name can be at most %d characters", nameMax); !strings.Contains(got.Error(), want) {
		t.Errorf("refusal = %q, want it to say %q", got, want)
	}
}

// Every sandbox name starts with NamePrefix, so a budget below that length
// fits no name at all.
func TestALongHomeWithNoRoomForASandboxNameSaysSo(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	t.Setenv("BRIG_NAME", "brig-"+strings.Repeat("z", 40))
	t.Setenv("HOME", hullHomeForNameMax(t, len(NamePrefix)-1))

	c := loadThroughHull(t, repoClaude(t), Options{Workspace: t.TempDir()}, absentHull)
	got := c.hullSocketRefusal()
	if got == nil {
		t.Fatal("an over-long sandbox name is not refused")
	}
	if want := "no sandbox name fits"; !strings.Contains(got.Error(), want) {
		t.Errorf("refusal = %q, want it to say %q", got, want)
	}
}
