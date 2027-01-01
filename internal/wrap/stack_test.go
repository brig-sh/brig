package wrap

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/compose"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/stack"
	"github.com/brig-sh/brig/internal/verify"
)

// A service's sandbox can be no session's, and its name fits where the
// longest name of a target does.
func TestTheSandboxOfAServiceIsNoSession(t *testing.T) {
	long := ProjectIdentity("/src/a", strings.Repeat("t", 60), "s", "").Sandbox
	for _, service := range []string{"db", strings.Repeat("s", 63)} {
		name := stack.SandboxName(long, service)
		if IsProjectSandbox(name) || !stack.IsService(name) || len(name) > len(long) {
			t.Errorf("%s is %d bytes, a project's: %v, a service's: %v", name, len(name), IsProjectSandbox(name), stack.IsService(name))
		}
		// Load refuses a BRIG_NAME that starts so.
		if !strings.HasPrefix(name, projectPrefix) {
			t.Errorf("%s is a name BRIG_NAME could take", name)
		}
	}
	if stack.IsService(long) || !IsProjectSandbox(long) {
		t.Errorf("%s reads as a service", long)
	}
	if stack.SandboxName("a", "db") == stack.SandboxName("b", "db") {
		t.Error("two sessions share the sandbox of a service")
	}
}

func openStack(t *testing.T) *TargetStack {
	t.Helper()
	return &TargetStack{File: "compose.yaml", Doc: []byte("services: {}\n"),
		Stack: compose.Stack{Services: []compose.Service{{Name: "db", Image: "db:1", Ports: []int{5432}}}},
		Policies: []policy.Policy{mustPolicy(t, "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: open}\n"+
			"spec:\n  egress:\n    default: deny\n    allow: [{host: out.example}]\n")},
		Origins: []string{fromBrigfile}}
}

// The agent can reach out through a service, so under a supplied set that
// owns the egress a policy of the Brigfile opens nothing for the services.
func TestASuppliedEgressBoundsTheStack(t *testing.T) {
	for _, c := range []struct {
		name   string
		source PolicySource
		allow  int
	}{{"a lease with egress", leaseSource(leaseSet(true, false)), 0}, {"no lease", nil, 1}} {
		t.Run(c.name, func(t *testing.T) {
			id := ProjectIdentity("/src/a", "dev", "", "shipped")
			tg := &Target{Name: "dev", Root: "/src/a", Brigfile: "/src/a/Brigfile", Stack: openStack(t)}
			out := noteOf(t)
			cfg := loadMCP(t, targetLeaseHost(t, nil), Options{Identity: &id, Target: tg, Policies: &PolicySet{},
				PolicySource: c.source}, &mcpRuntime{livenessRuntime: &livenessRuntime{}})
			e, plan := cfg.stackSpec().Egress, cfg.planStack()
			if len(e.Allow) != c.allow || len(plan.Egress.Allow) != c.allow || plan.Egress.Default != "deny" ||
				len(plan.Policies) != c.allow {
				t.Errorf("the services may reach %+v, and the plan says %+v by %+v", e, plan.Egress, plan.Policies)
			}
			if said := strings.Contains(out.String(), "policies of the stack are not applied"); said != (c.allow == 0) {
				t.Errorf("Load said %q", out.String())
			}
			if cfg.Network != NetIsolated {
				t.Errorf("the sandbox is on the network %s", cfg.Network)
			}
		})
	}
}

// A service boots the kernel brig checked, so its signature counts even when
// the sandbox itself boots the kernel of its own image.
func TestTheKernelOfAServiceIsVerified(t *testing.T) {
	c := &Config{Verify: verify.Require, target: &Target{Stack: openStack(t)}, Runtime: &livenessRuntime{},
		Err: io.Discard, Progress: &bytes.Buffer{}}
	if c.Profile.GenericBoot || !c.bootsBundle() {
		t.Fatal("the run is not the one this test is about")
	}
	t.Setenv("BRIG_BOOT_ASSETS", "")
	_ = os.Unsetenv("BRIG_BOOT_ASSETS")
	was := checkDigest
	t.Cleanup(func() { checkDigest = was })
	checked := ""
	checkDigest = func(_ verify.Policy, ref, _ string) verify.Result {
		checked = ref
		return verify.Result{Outcome: verify.Failed}
	}
	if _, err := c.serviceAssets(); err == nil || checked == "" {
		t.Errorf("a kernel with a bad signature: %v, after a check of %q", err, checked)
	}
	c.target.Stack, checked = nil, ""
	if _, err := c.findBootAssets(); err != nil || checked != "" {
		t.Errorf("a run that boots no bundle checked %q: %v", checked, err)
	}
}

// Only what the sandbox is booted with asks for a recreate: the seats of the
// stack's network, and not the inside of a service.
func TestTheDigestOfASessionCoversTheSeatsOfTheStack(t *testing.T) {
	digest := func(edit func(*TargetStack)) string {
		ts := openStack(t)
		edit(ts)
		c := &Config{target: &Target{Root: "/src/a", Stack: ts}}
		return c.ConfigDigest()
	}
	same := digest(func(*TargetStack) {})
	if got := digest(func(s *TargetStack) { s.Services[0].Image = "db:2" }); got != same {
		t.Error("another image of a service asks for a recreate")
	}
	if got := digest(func(s *TargetStack) { s.Services[0].Ports = []int{1} }); got == same {
		t.Error("another port of a service does not ask for a recreate")
	}
	if got := digest(func(s *TargetStack) { s.Services = nil }); got == same {
		t.Error("a service less does not ask for a recreate")
	}
}
