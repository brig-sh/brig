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
