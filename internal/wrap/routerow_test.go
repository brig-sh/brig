package wrap

import (
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// The row and the digest a deployment holds for the same route, as literals:
// both sides are held to them, and neither is generated here.
const (
	vectorRow = `{"gitInsteadOf":["https://github.com/"],"guestEnv":[],"mode":"endpoint","name":"github",` +
		`"policy":"repo","preset":"github",` +
		`"routeDigest":"` + vectorRoute + `","secrets":["gh-token"],"services":[],` +
		`"upstream":"https://api.github.com","vends":false}`
	vectorDigest = "sha256:b869f083b4cf3862555201a088fa3c20761a894ec71bec3330030a0e7c0dda51"
	// vectorRoute stands for the digest of a route, which the row only carries.
	vectorRoute = "sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
)

func TestTheRouteRowMatchesTheSharedVector(t *testing.T) {
	// Nil lists on purpose: a list is present in the row even when empty.
	row := PlanRoute{Name: "github", Policy: "repo", Preset: "github", Mode: "endpoint",
		Upstream: "https://api.github.com", Secrets: []string{"gh-token"},
		GitInsteadOf: []string{"https://github.com/"}}.Row(vectorRoute)
	if got := string(row.Canonical()); got != vectorRow {
		t.Errorf("canonical = %s\nwant        %s", got, vectorRow)
	}
	if got := row.Digest(); got != vectorDigest {
		t.Errorf("digest = %s, want %s", got, vectorDigest)
	}
}

// An empty row still has its eleven keys, and <, > and & stay as they are.
func TestTheRouteRowKeepsEmptyKeysAndHTML(t *testing.T) {
	want := `{"gitInsteadOf":[],"guestEnv":["B","A"],"mode":"","name":"<a&b>","policy":"","preset":"",` +
		`"routeDigest":"","secrets":[],"services":[],"upstream":"","vends":true}`
	row := PlanRoute{Name: "<a&b>", GuestEnv: []string{"B", "A"}, Vends: true}.Row("")
	if got := string(row.Canonical()); got != want {
		t.Errorf("canonical = %s\nwant        %s", got, want)
	}
}

// What no relaxation applies, and one plain route it can.
func TestRowRefusal(t *testing.T) {
	secret := &v1alpha1.CredentialRef{SecretRef: v1alpha1.SecretRef{Name: "s"}}
	for name, tc := range map[string]struct {
		route   v1alpha1.Route
		refused bool
	}{
		"plain":     {v1alpha1.Route{Name: "a", Credential: secret}, false},
		"host mode": {v1alpha1.Route{Name: "a", Credential: secret, Mode: v1alpha1.ModeHost}, false},
		"vends":     {v1alpha1.Route{Name: "a", Credential: secret, Preset: v1alpha1.PresetAWS}, true},
		"granted": {v1alpha1.Route{Name: "a",
			Credential: &v1alpha1.CredentialRef{Grant: v1alpha1.GrantRequired}}, true},
		"passthrough": {v1alpha1.Route{Name: "a", Passthrough: true}, true},
		"other mode":  {v1alpha1.Route{Name: "a", Credential: secret, Mode: "elsewhere"}, true},
	} {
		if got := RowRefusal(tc.route); (got != "") != tc.refused {
			t.Errorf("%s: RowRefusal = %q, want refused %v", name, got, tc.refused)
		}
	}
}
