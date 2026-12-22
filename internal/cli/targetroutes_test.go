package cli

import (
	"slices"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// What a build files for approval and what `brig run` compares come from one
// Brigfile by two paths, and an approval applies only while both give the
// same digest. The routes are the ones most likely to differ between the
// two: one that a preset fills in, and one with maps and lists of its own.
func TestTheFiledRowIsTheRowTheRunCompares(t *testing.T) {
	targetHost(t, map[string]string{
		brigfile.FileName: "apiVersion: brig.sh/v1alpha1\n" +
			"profiles:\n  shipped: {from: builtin:claude-code}\n" +
			"policies:\n  repo: {file: .brig/repo.yaml}\n" +
			"targets:\n  dev: {profile: shipped, policies: [repo]}\n",
		".brig/repo.yaml": claudeRouteDoc("repo") + `    - name: api
      upstream: https://api.example.com
      credential: {secretRef: {name: api-token}}
      inject: {headers: {set: [{name: X-Api-Key, value: "{value}"}], remove: [X-Trace]}}
      guest: {env: {Z_URL: "{route.url}", A_TOKEN: "{session.token}"}}
      request: {allow: {methods: [GET], paths: ["/v1/*"]}}
`,
	})
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return nil, nil })

	filed, err := TargetRoutes("dev")
	if err != nil {
		t.Fatal(err)
	}
	set := suppliedSet(true)
	set.Relaxation = &wrap.Relaxation{ID: "r1", NotAfter: time.Now().Add(time.Hour)}
	for _, r := range filed {
		set.Relaxation.Routes = append(set.Relaxation.Routes, r.Digest())
	}
	// The run applies a route only when the digest it computes is one of
	// those that were filed.
	d, said := runTargetUnder(t, set)
	if d.Broker == nil || len(d.Broker.Detail) != 2 {
		t.Fatalf("the plan's broker row is %+v, want both filed routes; the run said %q", d.Broker, said)
	}
	var names []string
	for _, r := range d.Broker.Detail {
		names = append(names, r.Name)
	}
	if !slices.Equal(names, []string{"anthropic", "api"}) {
		t.Errorf("the run applied %v, want anthropic and api", names)
	}
}
