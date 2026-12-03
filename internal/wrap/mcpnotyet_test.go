package wrap

import (
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/policy"
)

func TestRunRefusesMCPServersItCannotAttach(t *testing.T) {
	egress := policy.Policy{Metadata: v1alpha1.ObjectMeta{Name: "locked-down"}}
	if err := RefuseMCPServers([]policy.Policy{egress}); err != nil {
		t.Fatalf("a policy with no mcp servers: %v", err)
	}
	mcp := policy.Policy{Metadata: v1alpha1.ObjectMeta{Name: "nofire"}}
	mcp.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: v1alpha1.MCPPresetNofire}}
	err := RefuseMCPServers([]policy.Policy{egress, mcp})
	if err == nil || !strings.Contains(err.Error(), "policy nofire declares mcp servers") {
		t.Fatalf("got %v, want the refusal naming policy nofire", err)
	}
}

// The refusal is the run's, not Load's: stop, rm, info and plan load the same
// Config, and a bound policy with spec.mcp must not stop them.
func TestOnlyTheRunRefusesMCPServers(t *testing.T) {
	isolateHome(t)
	mcp := policy.Policy{Metadata: v1alpha1.ObjectMeta{Name: "nofire"}}
	mcp.Spec.MCP = []v1alpha1.MCPServer{{Name: "nofire", Preset: v1alpha1.MCPPresetNofire}}
	c, err := Load(repoClaude(t), Options{Policies: &PolicySet{Docs: []policy.Policy{mcp}}}, nil)
	if err != nil {
		t.Fatalf("Load refused a session whose policy declares mcp servers: %v", err)
	}
	err = c.sessionRefusal()
	if err == nil || !strings.Contains(err.Error(), "policy nofire declares mcp servers") {
		t.Fatalf("the run: got %v, want the refusal naming policy nofire", err)
	}
}
