package wrap

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// grantedRoutes binds claude-code to a route whose credential is granted at
// run time, beside one that names a secret.
const grantedRoutes = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: anthropic
      preset: anthropic-api-key
      credential: {grant: required}
    - name: github
      preset: github-token
      credential: {secretRef: {name: gh-token}}
`

// The plan says that a granted credential comes at run time, and names no
// secret for it. Nothing is withheld from the guest for the route and the
// store is asked for nothing: there is no secret a profile could bind.
func TestPlanSaysARouteCredentialIsGrantedAndNamesNoSecret(t *testing.T) {
	c := routedConfig(t, grantedRoutes, nil)
	if !slices.Equal(c.routeSkipped, []string{"gh-token"}) {
		t.Errorf("kept on the host %q, want gh-token alone: a grant names no secret", c.routeSkipped)
	}
	if got := c.storeSecrets(); !slices.Equal(got, []string{"gh-token"}) {
		t.Errorf("the store must hold %q, want gh-token alone", got)
	}
	d := c.Plan()
	if d.Broker == nil || !slices.Equal(d.Broker.Granted, []string{"route anthropic"}) ||
		!slices.Equal(d.Broker.KeptOnHost, []string{"gh-token"}) {
		t.Fatalf("the plan's broker is %+v, want the anthropic route granted and gh-token kept on the host", d.Broker)
	}
	if line := c.planBrokerLine(d.Broker); !strings.Contains(line,
		"credential granted at run time, with no secret of yours: route anthropic") {
		t.Errorf("the BROKER row does not say the credential is granted: %q", line)
	}
	routes := c.planRoutes()
	if len(routes) != 2 {
		t.Fatalf("the plan's routes are %+v", routes)
	}
	r := routes[0]
	if r.Name != "anthropic" || !r.Granted || len(r.Secrets) != 0 {
		t.Fatalf("the plan's granted route is %+v", r)
	}
	text := routeText(r)
	if !strings.Contains(text, "with a credential granted at run time, and no secret of yours") ||
		strings.Contains(text, "with no secret,") || strings.Contains(text, "your secret ") {
		t.Errorf("the plan line of a granted route reads %q", text)
	}
	blob, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"secrets":[]`) || !strings.Contains(string(blob), `"granted":true`) {
		t.Errorf("the plan JSON of a granted route is %s", blob)
	}
	// A route that names a secret reads as it always did, in text and JSON.
	other := routes[1]
	if other.Granted || !strings.Contains(routeText(other), "with your secret gh-token") {
		t.Errorf("the plan's other route is %+v", other)
	}
	if blob, _ := json.Marshal(other); strings.Contains(string(blob), "granted") {
		t.Errorf("the plan JSON of a route with a secret names a grant: %s", blob)
	}
}

// An approval that covered a route with a secret does not cover the same
// route once its credential is granted: who can place the credential moved.
func TestAnApprovalNamesAChangeToAGrantedCredential(t *testing.T) {
	was := ApprovalSubject{Routes: []PlanRoute{{Name: "anthropic", Secrets: []string{"anthropic-key"}}},
		MCP: []PlanMCP{{Name: "nofire", Secrets: []string{"nofire-token"}}}}
	now := ApprovalSubject{Routes: []PlanRoute{{Name: "anthropic", Secrets: []string{}, Granted: true}},
		MCP: []PlanMCP{{Name: "nofire", Secrets: []string{}, Granted: true}}}
	changes := strings.Join(ApprovalChanges(was, now), "\n")
	for _, want := range []string{"route anthropic now takes a credential granted at run time",
		"mcp nofire now takes a credential granted at run time"} {
		if !strings.Contains(changes, want) {
			t.Errorf("the changes do not say %q:\n%s", want, changes)
		}
	}
}
