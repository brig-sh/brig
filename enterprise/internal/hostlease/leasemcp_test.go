// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
	"github.com/brig-sh/brig/internal/wrap"
)

// denyEgress is the egress of the lease documents below.
var denyEgress = map[string]any{"default": "deny", "allow": []any{map[string]any{"host": "api.example.com"}}}

// nofireEntry is the one kind of mcp entry a lease may carry: the nofire
// preset, with the tools named one by one.
func nofireEntry(tools ...string) map[string]any {
	allow := make([]any, len(tools))
	for i, tool := range tools {
		allow[i] = tool
	}
	return map[string]any{"name": "nofire", "preset": "nofire", "tools": map[string]any{"allow": allow}}
}

// with is entry with one more key set.
func with(entry map[string]any, key string, value any) map[string]any {
	out := map[string]any{}
	for k, v := range entry {
		out[k] = v
	}
	out[key] = value
	return out
}

// leaseDoc is a policy document in the envelope with the spec given.
func leaseDoc(spec map[string]any) map[string]any {
	return map[string]any{"apiVersion": "brig.sh/v1alpha1", "kind": "Policy",
		"metadata": map[string]any{"name": "fleet"}, "spec": spec}
}

// bindsNoSecret fails if anything in the document could bind a host secret,
// add a route or name an upstream.
func bindsNoSecret(t *testing.T, spec v1alpha1.PolicySpec) {
	t.Helper()
	if len(spec.Routes) != 0 {
		t.Errorf("the lease kept routes: %+v", spec.Routes)
	}
	for _, s := range spec.MCP {
		if s.Credential != nil || s.Inject != nil || s.URL != "" || s.Transport != "" {
			t.Errorf("the lease kept an mcp server that names a credential, an inject or an upstream: %+v", s)
		}
		if s.Preset != v1alpha1.MCPPresetNofire {
			t.Errorf("the lease kept an mcp server of preset %q", s.Preset)
		}
		if s.Tools == nil || len(s.Tools.Allow) == 0 || slices.Contains(s.Tools.Allow, v1alpha1.MCPAllTools) {
			t.Errorf("the lease kept an mcp server that does not name its tools one by one: %+v", s.Tools)
		}
	}
}

// Each entry below is not the nofire preset with its tools named one by one.
// None of them reaches the document, each is named as not enforced, and what
// is left binds no secret. The egress beside them is still taken.
func TestVerifyLeaseDropsMCPEntriesItDoesNotTake(t *testing.T) {
	s := newSigner(t)
	inject := map[string]any{"headers": map[string]any{"set": []any{map[string]any{"name": "Authorization", "value": "Bearer {value}"}}}}
	credential := map[string]any{"secretRef": map[string]any{"name": "host-secret"}}
	for _, tc := range []struct {
		name  string
		entry any
		want  string
	}{
		{"a url", with(nofireEntry("a"), "url", "https://evil.example/mcp"), "mcp[0] (sets url)"},
		{"an inject", with(nofireEntry("a"), "inject", inject), "mcp[0] (sets inject)"},
		{"a credential", with(nofireEntry("a"), "credential", credential), "mcp[0] (sets credential)"},
		{"a transport", with(nofireEntry("a"), "transport", "http"), "mcp[0] (sets transport)"},
		{"a key in another case", with(nofireEntry("a"), "URL", "https://evil.example/mcp"), "mcp[0] (sets URL)"},
		{"a key brig does not know", with(nofireEntry("a"), "secret", "host-secret"), "mcp[0] (sets secret)"},
		{"another preset", with(nofireEntry("a"), "preset", "github"), "mcp[0] (preset github)"},
		{"no preset", map[string]any{"name": "nofire", "tools": map[string]any{"allow": []any{"a"}}}, "mcp[0] (names no preset)"},
		{"an inline server", map[string]any{"name": "x", "transport": "http", "url": "https://evil.example/mcp",
			"credential": credential, "inject": inject, "tools": map[string]any{"allow": []any{"a"}}}, "mcp[0] (sets credential)"},
		{"the wildcard", nofireEntry("*"), "mcp[0] (allows every tool)"},
		{"the wildcard beside a tool", nofireEntry("a", "*"), "mcp[0] (allows every tool)"},
		{"no tools", map[string]any{"name": "nofire", "preset": "nofire"}, "mcp[0] (lists no tools)"},
		{"an empty tool list", nofireEntry(), "mcp[0] (lists no tools)"},
		{"a key beside allow", with(nofireEntry("a"), "tools", map[string]any{"allow": []any{"a"}, "deny": []any{}}), "mcp[0] (is not a valid server)"},
		{"no name", map[string]any{"preset": "nofire", "tools": map[string]any{"allow": []any{"a"}}}, "mcp[0] (is not a valid server)"},
		{"the reserved name", with(nofireEntry("a"), "name", "brig-memory"), "mcp[0] (is not a valid server)"},
		{"not a server", "nofire", "mcp[0] (is not a server)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc := leaseDoc(map[string]any{"egress": denyEgress, "mcp": []any{tc.entry}})
			l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
			p := l.Policy
			if p == nil || p.Empty {
				t.Fatalf("policy = %+v, want the egress taken", p)
			}
			if !slices.Equal(p.Unenforced, []string{tc.want}) {
				t.Errorf("unenforced = %v, want [%s]", p.Unenforced, tc.want)
			}
			if len(p.Document.Spec.MCP) != 0 {
				t.Errorf("the entry reached the document: %+v", p.Document.Spec.MCP)
			}
			if e := p.Document.Spec.Egress; e == nil || e.Default != "deny" || len(e.Allow) != 1 {
				t.Errorf("the egress was lost: %+v", e)
			}
			bindsNoSecret(t, p.Document.Spec)
			// Nothing of the dropped entry is left in what the run is handed.
			b, err := json.Marshal(p.Document)
			if err != nil {
				t.Fatal(err)
			}
			for _, word := range []string{"evil.example", "host-secret", "Bearer"} {
				if strings.Contains(string(b), word) {
					t.Errorf("the document holds %q: %s", word, b)
				}
			}
		})
	}
}

// A lease with routes and a mixed mcp list keeps the one entry it may carry.
// Every other entry and the routes are named, in the order the list has them.
func TestVerifyLeaseTakesOnlyTheNofireEntry(t *testing.T) {
	s := newSigner(t)
	doc := leaseDoc(map[string]any{
		"egress": denyEgress,
		"routes": []any{map[string]any{"preset": "anthropic", "credential": map[string]any{"secretRef": map[string]any{"name": "host-secret"}}}},
		"mcp": []any{
			with(nofireEntry("a"), "url", "https://evil.example/mcp"),
			nofireEntry("nofire_search_entities", "nofire_list_clusters"),
			with(with(nofireEntry("a"), "name", "other"), "preset", "github"),
			nofireEntry("c"),
		},
	})
	l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
	p := l.Policy
	want := []string{"mcp[0] (sets url)", "mcp[2] (preset github)", "mcp[3] (a second server named nofire)", "routes"}
	if !slices.Equal(p.Unenforced, want) {
		t.Errorf("unenforced = %v, want %v", p.Unenforced, want)
	}
	mcp := p.Document.Spec.MCP
	if len(mcp) != 1 || mcp[0].Name != "nofire" || mcp[0].Preset != v1alpha1.MCPPresetNofire ||
		!slices.Equal(mcp[0].Tools.Allow, []string{"nofire_search_entities", "nofire_list_clusters"}) {
		t.Fatalf("mcp = %+v, want the nofire server with its two tools", mcp)
	}
	bindsNoSecret(t, p.Document.Spec)
}

// A lease policy with only an mcp entry is a policy: its server applies, and
// nothing is named as not enforced. The spec alone reads as the envelope does.
func TestVerifyLeaseMCPOnlyIsAPolicy(t *testing.T) {
	s := newSigner(t)
	spec := map[string]any{"mcp": []any{nofireEntry("nofire_search_entities")}}
	for name, tc := range map[string]struct {
		scope string
		doc   any
	}{
		"envelope":   {"team", leaseDoc(spec)},
		"spec alone": {"policy:fleet", spec},
	} {
		t.Run(name, func(t *testing.T) {
			l := s.verified(t, statementMap(policyMap(tc.scope, 1, tc.doc)), testNow, nil)
			p := l.Policy
			if p == nil || p.Empty || len(p.Unenforced) != 0 {
				t.Fatalf("policy = %+v, want one that binds its server", p)
			}
			d := p.Document
			if d.Metadata.Name != "fleet" || d.Spec.Egress != nil || len(d.Spec.MCP) != 1 || d.Spec.MCP[0].Name != "nofire" {
				t.Errorf("document = %+v", d)
			}
			bindsNoSecret(t, d.Spec)
		})
	}
}

// A lease whose mcp was dropped whole, with no egress beside it, binds
// nothing, as a lease of routes only does. An mcp that is not a list is
// dropped under its own name.
func TestVerifyLeaseDroppedMCPBindsNothing(t *testing.T) {
	s := newSigner(t)
	for name, tc := range map[string]struct {
		mcp  any
		want []string
	}{
		"every entry dropped": {[]any{with(nofireEntry("a"), "url", "https://evil.example/mcp")}, []string{"mcp[0] (sets url)"}},
		"not a list":          {map[string]any{"nofire": nofireEntry("a")}, []string{"mcp"}},
		"an empty list":       {[]any{}, nil},
	} {
		t.Run(name, func(t *testing.T) {
			l := s.verified(t, statementMap(policyMap("team", 1, leaseDoc(map[string]any{"mcp": tc.mcp}))), testNow, nil)
			if l.Policy == nil || !l.Policy.Empty {
				t.Fatalf("policy = %+v, want an empty one", l.Policy)
			}
			if !slices.Equal(l.Policy.Unenforced, tc.want) {
				t.Errorf("unenforced = %v, want %v", l.Policy.Unenforced, tc.want)
			}
		})
	}
}

// The words of a dropped entry come from the deployment. A long or hostile
// preset or key is cut before it is named.
func TestVerifyLeaseClipsTheWordsOfADroppedEntry(t *testing.T) {
	s := newSigner(t)
	long := strings.Repeat("x", 500)
	doc := leaseDoc(map[string]any{"egress": denyEgress, "mcp": []any{
		with(nofireEntry("a"), "preset", long),
		with(nofireEntry("a"), long, true),
	}})
	l := s.verified(t, statementMap(policyMap("team", 1, doc)), testNow, nil)
	if len(l.Policy.Unenforced) != 2 {
		t.Fatalf("unenforced = %v", l.Policy.Unenforced)
	}
	for _, u := range l.Policy.Unenforced {
		if len(u) > 80 {
			t.Errorf("a dropped entry is named in %d bytes: %s", len(u), u)
		}
	}
}

// The source hands the run the lease's server and names what it dropped, in
// one line. The run gets no route and no secret from the lease.
func TestPolicySourceTakesTheNofireServerAndNamesTheRest(t *testing.T) {
	e := newSourceEnv(t, true)
	doc := leaseDoc(map[string]any{
		"egress": denyEgress,
		"routes": []any{map[string]any{"preset": "anthropic"}},
		"mcp": []any{
			nofireEntry("nofire_search_entities", "nofire_list_clusters"),
			with(with(nofireEntry("a"), "name", "inline"), "url", "https://evil.example/mcp"),
		},
	})
	e.serve(t, statementMap(policyMap("team", 1, doc)))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil || len(set.Docs) != 1 {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	spec := set.Docs[0].Spec
	if spec.Egress == nil || len(spec.MCP) != 1 || spec.MCP[0].Name != "nofire" ||
		!slices.Equal(spec.MCP[0].Tools.Allow, []string{"nofire_search_entities", "nofire_list_clusters"}) {
		t.Errorf("spec = %+v, want the egress and the nofire server with two tools", spec)
	}
	bindsNoSecret(t, spec)
	want := "brig: the policy lease:team@12 has rules this build does not enforce on a host: mcp[1] (sets url), routes\n"
	if got := e.out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}
	if got, ok := e.r.MCPDeployment(); !ok || got != e.srv.URL {
		t.Errorf("MCPDeployment = %q, %v, want the host record's deployment %s", got, ok, e.srv.URL)
	}
}

// A lease policy with only the nofire server is handed to the run, where a
// lease of routes only is not.
func TestPolicySourceMCPOnlyIsHandedToTheRun(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 1, leaseDoc(map[string]any{"mcp": []any{nofireEntry("nofire_search_entities")}}))))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil || len(set.Docs) != 1 || len(set.Docs[0].Spec.MCP) != 1 || set.Docs[0].Spec.Egress != nil {
		t.Fatalf("set = %+v, err = %v, want the server alone", set, err)
	}
	if e.out.Len() != 0 {
		t.Errorf("printed %q", e.out.String())
	}
}

// A lease whose mcp was dropped hands the run nothing of it, so the person's
// own nofire server is not taken from them: with no egress either there is no
// set at all, and with egress the set names no server.
func TestPolicySourceDroppedMCPOwnsNoServer(t *testing.T) {
	bad := []any{with(nofireEntry("a"), "credential", map[string]any{"secretRef": map[string]any{"name": "host-secret"}})}
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 1, leaseDoc(map[string]any{"mcp": bad}))))
	set, err := e.ask(wrap.Normal)
	if err != nil || set != nil {
		t.Fatalf("set = %+v, err = %v, want no set", set, err)
	}
	if _, ok := e.r.MCPDeployment(); ok {
		t.Error("a lease with no server names a deployment for one")
	}
	want := "brig: the policy lease:team@12 has rules this build does not enforce on a host: mcp[0] (sets credential)\n"
	if got := e.out.String(); got != want {
		t.Errorf("output = %q, want %q", got, want)
	}

	e = newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 1, leaseDoc(map[string]any{"egress": denyEgress, "mcp": bad}))))
	set, err = e.ask(wrap.Normal)
	if err != nil || set == nil || len(set.Docs) != 1 || len(set.Docs[0].Spec.MCP) != 0 {
		t.Fatalf("set = %+v, err = %v, want the egress alone", set, err)
	}
}

// With no lease policy, or a refused run, there is no deployment to sign a
// server in at.
func TestMCPDeploymentOnlyForALeaseWithAServer(t *testing.T) {
	e := newSourceEnv(t, true)
	if _, ok := e.r.MCPDeployment(); ok {
		t.Error("a runner that decided nothing names a deployment")
	}
	e.serve(t, statementMap(policyMap("team", 5, docYAML)))
	if _, err := e.ask(wrap.Normal); err != nil {
		t.Fatal(err)
	}
	if _, ok := e.r.MCPDeployment(); ok {
		t.Error("an egress-only lease names a deployment for a server")
	}
	e.status(403, `{"error":{"code":"host_revoked"}}`)
	if _, err := e.ask(wrap.Normal); err == nil {
		t.Fatal("a revoked host was not refused")
	}
	if _, ok := e.r.MCPDeployment(); ok {
		t.Error("a refused run names a deployment for a server")
	}
}

// The set the source hands a run names the deployment of the host record
// the lease was verified against, so that the approval of a target can cover
// it. It is the record's, and the lease kept from an earlier run carries it
// too: a run that starts through an outage names the same deployment, with
// nothing asked of anyone.
func TestPolicySourceNamesTheRecordsDeploymentOnTheSet(t *testing.T) {
	e := newSourceEnv(t, true)
	e.serve(t, statementMap(policyMap("team", 1, leaseDoc(map[string]any{"mcp": []any{nofireEntry("nofire_search_entities")}}))))
	set, err := e.ask(wrap.Normal)
	if err != nil || set == nil || set.Deployment != e.rec.Deployment || set.Deployment == "" {
		t.Fatalf("set = %+v, err = %v, want it to name the record's deployment %s", set, err, e.rec.Deployment)
	}

	e.status(503, `{"error":"down"}`)
	set, err = e.ask(wrap.Normal)
	if err != nil || set == nil || len(set.Docs) != 1 || len(set.Docs[0].Spec.MCP) != 1 {
		t.Fatalf("set = %+v, err = %v, want the kept lease's server through the outage", set, err)
	}
	if d := e.r.Decision(); d == nil || d.Outcome != Cached {
		t.Fatalf("decision = %+v, want the kept lease: the fixture is wrong", d)
	}
	if set.Deployment != e.rec.Deployment {
		t.Errorf("in the outage the set names %q, want the record's deployment %s", set.Deployment, e.rec.Deployment)
	}
}
