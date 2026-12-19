package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/policy"
)

// grantedBody is a policy with a route and an MCP server whose credentials
// are granted at run time, beside a route that names a secret.
const grantedBody = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata:
  name: granted
spec:
  routes:
    - name: anthropic
      preset: anthropic-api-key
      credential:
        grant: required
    - name: github
      preset: github-token
      credential:
        secretRef:
          name: gh-token
  mcp:
    - name: nofire
      preset: nofire
      credential:
        grant: required
      tools:
        allow: [search]
`

// show says that a granted credential comes at run time and names no secret
// for it, in YAML and in JSON, and what it prints loads again as the same
// policy.
func TestShowPolicySaysACredentialIsGrantedAndNamesNoSecret(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("BRIG_POLICY_DIR", dir)
	writePolicyFile(t, dir, "granted", grantedBody)

	out, err := captureStdout(t, func() error { return showPolicy([]string{"granted"}) })
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "# grant: the credential is granted at run time on the broker's control socket; "+
		"no secret is named, and none is read\n      grant: required\n"); n != 2 {
		t.Errorf("show marks %d credentials as granted, want the route and the MCP server:\n%s", n, out)
	}
	if n := strings.Count(out, "secretRef:"); n != 1 || !strings.Contains(out, "name: gh-token") {
		t.Errorf("show names %d secrets, want gh-token alone:\n%s", n, out)
	}
	back, err := policy.Parse([]byte(out))
	if err != nil {
		t.Fatalf("what show printed does not load: %v\n%s", err, out)
	}
	if !back.Spec.Routes[0].Credential.Granted() || !back.Spec.MCP[0].Credential.Granted() ||
		back.Spec.Routes[1].Credential.Granted() {
		t.Errorf("what show printed loads as %+v", back.Spec)
	}

	out, err = captureStdout(t, func() error { return showPolicy([]string{"granted", "--json"}) })
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Spec struct {
			Routes []struct {
				Credential map[string]any `json:"credential"`
			} `json:"routes"`
			MCP []struct {
				Credential map[string]any `json:"credential"`
			} `json:"mcp"`
		} `json:"spec"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("show --json did not print valid JSON: %v\n%s", err, out)
	}
	for where, cred := range map[string]map[string]any{"the route": doc.Spec.Routes[0].Credential,
		"the mcp server": doc.Spec.MCP[0].Credential} {
		if len(cred) != 1 || cred["grant"] != "required" {
			t.Errorf("show --json prints the credential of %s as %v, want the grant alone", where, cred)
		}
	}
}

// check prints a row for the granted credential of a route and of an MCP
// server, and names a secret only where the policy names one.
func TestCheckSaysACredentialIsGrantedAndNamesNoSecret(t *testing.T) {
	p, err := policy.Parse([]byte(grantedBody))
	if err != nil {
		t.Fatal(err)
	}
	rows := captureStderr(t, func() {
		printRoutes(p)
		printMCP(p)
	})
	for _, want := range []string{
		"  route anthropic  preset anthropic-api-key  mode endpoint\n" +
			"    credential  granted at run time on the broker's control socket; no secret is read\n",
		"  mcp nofire  https://mcp.nofire.ai/mcp  credential granted at run time  tools: search\n",
	} {
		if !strings.Contains(rows, want) {
			t.Errorf("check does not print %q:\n%s", want, rows)
		}
	}
	if n := strings.Count(rows, "granted at run time"); n != 2 {
		t.Errorf("check marks %d credentials as granted, want two: the github route names a secret:\n%s", n, rows)
	}
	if strings.Contains(rows, "secret \n") || strings.Contains(rows, "secret  ") {
		t.Errorf("check prints a secret with no name:\n%s", rows)
	}
}
