// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

// extrasBlock is a relaxation block with routes and tools in the form the
// deployment signs, byte for byte. The digest of its egress is the
// deployment's, and extras_digest was computed apart from this code, with
// SHA-256 over the canonical JSON of the two lists: the test computes neither.
const extrasBlock = `{"digest":"sha256:2aa192d79c85ad2e34966365887fdc3039c4b12a53d5b15bdbf6df71cc155e17","egress":{"allow":[{"host":"api.anthropic.com"},{"host":"pypi.org"}],"default":"deny"},"extras_digest":"sha256:e5a53dc4b482d46a0b1e9c59de3b4d8e6e7e978f8f846f872764438b8c29e36b","id":"7e1a0000-0000-4000-8000-000000000041","mcp_tools":["nofire_list_services","nofire_search_docs"],"not_after":"2026-11-29T12:30:00Z","routes":["sha256:b869f083b4cf3862555201a088fa3c20761a894ec71bec3330030a0e7c0dda51","sha256:c02ae8f11b46727596b6dbd3cb4398186ccdd32fe35308af57a92e40b0285952"]}`

const (
	extrasRouteA = "sha256:b869f083b4cf3862555201a088fa3c20761a894ec71bec3330030a0e7c0dda51"
	extrasRouteB = "sha256:c02ae8f11b46727596b6dbd3cb4398186ccdd32fe35308af57a92e40b0285952"
	extrasTools  = `"mcp_tools":["nofire_list_services","nofire_search_docs"]`
	extrasRoutes = `"routes":["` + extrasRouteA + `","` + extrasRouteB + `"]`
	extrasDigest = `"extras_digest":"sha256:e5a53dc4b482d46a0b1e9c59de3b4d8e6e7e978f8f846f872764438b8c29e36b",`
)

// verifyBlock signs a lease whose relaxation block is block and verifies it
// whole, so the egress digest is checked beside the extras digest.
func verifyBlock(t *testing.T, block string) (Lease, error) {
	t.Helper()
	m := statementMap(policyMap("policy:team-egress", 1, docObject))
	m["relaxation"] = json.RawMessage(block)
	return verifyBytes(t, newSigner(t), []byte(mustJSON(m)))
}

func TestTheRelaxationWithRoutesAndToolsVerifies(t *testing.T) {
	l, err := verifyBlock(t, extrasBlock)
	if err != nil {
		t.Fatalf("the deployment's block did not verify: %v", err)
	}
	r := l.ActiveRelaxation(testNow)
	if r == nil {
		t.Fatal("the relaxation is not active")
	}
	if !slices.Equal(r.Routes, []string{extrasRouteA, extrasRouteB}) ||
		!slices.Equal(r.MCPTools, []string{"nofire_list_services", "nofire_search_docs"}) {
		t.Errorf("routes %v and tools %v", r.Routes, r.MCPTools)
	}
	if len(r.Egress.Allow) != 2 || !r.NotAfter.Equal(time.Date(2026, 11, 29, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("relaxation = %+v", r)
	}
}

// Anything of the two lists that is not what the deployment signed refuses
// the whole lease: a changed entry, a list with no digest, a digest with no
// list, a list in another order, and an entry of another form.
func TestARelaxationWithBadRoutesOrToolsRefusesTheLease(t *testing.T) {
	for name, repl := range map[string][2]string{
		"one character of a tool":  {"nofire_search_docs", "nofire_search_doc5"},
		"one character of a route": {"c02ae8f1", "c02ae8f2"},
		"no egress":                {`"egress":{"allow":[{"host":"api.anthropic.com"},{"host":"pypi.org"}],"default":"deny"},`, ""},
		"no extras digest":         {extrasDigest, ""},
		"a null extras digest":     {extrasDigest, `"extras_digest":null,`},
		"a digest and no list":     {extrasTools + `,`, ""},
		"the routes left out":      {`,` + extrasRoutes, ""},
		"tools out of order":       {extrasTools, `"mcp_tools":["nofire_search_docs","nofire_list_services"]`},
		"a tool twice":             {extrasTools, `"mcp_tools":["nofire_list_services","nofire_list_services"]`},
		"routes out of order":      {extrasRoutes, `"routes":["` + extrasRouteB + `","` + extrasRouteA + `"]`},
		"an empty list":            {extrasTools, `"mcp_tools":[]`},
		"a null list":              {extrasTools, `"mcp_tools":null`},
		"not a list":               {extrasTools, `"mcp_tools":"nofire_list_services"`},
		"an unknown key":           {extrasTools, extrasTools + `,"secrets":["x"]`},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(extrasBlock, repl[0]) {
				t.Fatalf("the block has no %s", repl[0])
			}
			b := strings.Replace(extrasBlock, repl[0], repl[1], 1)
			if name == "a digest and no list" {
				b = strings.Replace(b, `,`+extrasRoutes, "", 1)
			}
			if _, err := verifyBlock(t, b); !errors.Is(err, ErrPolicy) {
				t.Errorf("err = %v, want ErrPolicy", err)
			}
		})
	}
}

// An entry of the wrong form is refused though the digest covers it. Each
// digest here was computed apart from this code, with sha256sum over the
// canonical JSON.
func TestARelaxationEntryOfTheWrongFormIsRefused(t *testing.T) {
	const egressPart = `{"digest":"sha256:2aa192d79c85ad2e34966365887fdc3039c4b12a53d5b15bdbf6df71cc155e17","egress":{"allow":[{"host":"api.anthropic.com"},{"host":"pypi.org"}],"default":"deny"},"id":"r1","not_after":"2026-11-29T12:30:00Z",`
	for name, tc := range map[string]struct {
		rest string
		ok   bool
	}{
		"a tool alone":     {`"mcp_tools":["nofire_x"],"extras_digest":"sha256:9c9b1b0b752e22429aebc05039d1e8b663d4de8962d4b9210ab50b485c99ff76"}`, true},
		"a wildcard":       {`"mcp_tools":["*"],"extras_digest":"sha256:1e86c2d786459743b67fa63aaaf5d357f0b7f48b868a5496dbde927f8687b989"}`, false},
		"upper case route": {`"routes":["sha256:` + strings.Repeat("A", 64) + `"],"extras_digest":"sha256:2387981a59bc9431eceb0989b987b34d807d3b550ec19443dfb74390b9d2cc4f"}`, false},
		"a route name":     {`"routes":["github"],"extras_digest":"sha256:32d2a4f493bcffa0efb060dbe451703e70215d923a94619fd3dbd85936eed0b2"}`, false},
	} {
		if _, err := verifyBlock(t, egressPart+tc.rest); (err == nil) != tc.ok {
			t.Errorf("%s: err = %v, want accepted %v", name, err, tc.ok)
		}
	}
}
