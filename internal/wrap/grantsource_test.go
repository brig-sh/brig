package wrap

import (
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
)

// nofireGranted binds the nofire preset with its credential granted at run
// time.
const nofireGranted = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: nofire}
spec:
  mcp:
    - name: nofire
      preset: nofire
      credential: {grant: required}
      tools: {allow: [search]}
`

// An MCP server whose credential is granted never takes the credential a
// build supplies, with the build's hook installed and offering one. The hook
// is told the server is granted, the registration carries no source, and the
// plan names the grant and the preset's own URL, not the source's.
func TestAGrantedMCPServerTakesNoBuildSuppliedSource(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := mcpSession(t, nofireGranted)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, rt)
	c.OpenStore = func() (creds.SecretReader, error) {
		t.Error("the secret store was opened for a run whose only credential is granted")
		return fakeSecretStore{}, nil
	}
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 || len(runs[0].Servers) != 1 || !runs[0].Servers[0].Granted || runs[0].Servers[0].SecretRef != "" {
		t.Fatalf("the hook was asked about %+v, want the nofire server marked granted", runs)
	}
	if len(broker.mcpRegistered) != 1 || len(broker.mcpRegistered[0].Servers) != 1 {
		t.Fatalf("registered %+v, want one nofire server", broker.mcpRegistered)
	}
	sv := broker.mcpRegistered[0].Servers[0]
	if sv.Source != nil {
		t.Errorf("the granted server was registered with the build's source %+v", sv.Source)
	}
	if !sv.Server.Credential.Granted() {
		t.Errorf("the registered credential is %+v, want the grant", sv.Server.Credential)
	}
	if len(c.routeSkipped) != 0 || len(c.storeSecrets()) != 0 {
		t.Errorf("kept on the host %q and read from the store %q, want neither", c.routeSkipped, c.storeSecrets())
	}
	// The plan is of the same run with no runtime, as the other plan tests
	// load it.
	d := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, nil).Plan()
	if d.Refused != nil || len(d.MCP) != 1 {
		t.Fatalf("the plan is refused (%+v) or lists %+v", d.Refused, d.MCP)
	}
	if d.Broker == nil || !slices.Equal(d.Broker.Granted, []string{"mcp nofire"}) {
		t.Errorf("the plan's broker is %+v, want the nofire server granted", d.Broker)
	}
	m := d.MCP[0]
	if !m.Granted || m.Source != "" || m.SourceArgs != nil || m.URL != "https://mcp.nofire.ai/mcp" || len(m.Secrets) != 0 {
		t.Errorf("the plan's granted server is %+v", m)
	}
	if text := mcpText(m); !strings.Contains(text, "with a credential granted at run time, and no secret of yours") ||
		strings.Contains(text, src.Label) || strings.Contains(text, src.URL) {
		t.Errorf("the plan line of a granted server reads %q", text)
	}
}

// Without the grant the same hook does supply the server, so the test above
// fails for the grant and not for a hook that offers nothing.
func TestTheSameHookSuppliesAServerThatIsNotGranted(t *testing.T) {
	var runs []MCPCredentialRun
	src := testSource("https://my.example.com")
	p, home := mcpSession(t, nofireNoCredential)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, MCPCredential: sourceHook(&src, &runs)}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if len(broker.mcpRegistered) != 1 || broker.mcpRegistered[0].Servers[0].Source == nil {
		t.Fatalf("registered %+v, want the nofire server with the build's source", broker.mcpRegistered)
	}
	if len(runs) != 1 || runs[0].Servers[0].Granted {
		t.Errorf("the hook was asked about %+v, want a server that is not granted", runs)
	}
}
