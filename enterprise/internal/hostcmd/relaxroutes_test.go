// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostcmd

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/compsig/compsigtest"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// forgeRow is the row of the route forge of routesBrigfile, written out by
// hand, and forgeRowDigest its digest. That and the routeDigest in the row, of
// the expanded route written out by hand, were computed apart from this code.
const (
	forgeRow = `{"gitInsteadOf":["https://git.example.com/"],"guestEnv":[],"mode":"endpoint","name":"forge",` +
		`"policy":"brigfile repo (file:.brig/repo.yaml)","preset":"",` +
		`"routeDigest":"sha256:c85a360a3f04a5eac3ef7ecb3724b8b71c8a7dc5663631ed5921b0ed378e9ec4","secrets":["forge-token"],"services":[],` +
		`"upstream":"https://git.example.com","vends":false}`
	forgeRowDigest = "sha256:e06f53311c083948534f223d2f5eb4e3de9c1f335524b55e63e7e9b88b9ae95d"
)

const routesBrigfile = `apiVersion: brig.sh/v1alpha1
profiles:
  shipped: {from: builtin:claude-code}
policies:
  repo: {file: .brig/repo.yaml}
  none: {file: .brig/none.yaml}
targets:
  dev: {profile: shipped, policies: [repo]}
  bare: {profile: shipped, policies: [none]}
`

const forgeRoute = `    - name: forge
      upstream: https://git.example.com
      credential: {secretRef: {name: forge-token}}
      inject: {basicAuth: {username: x-access-token}}
      guest: {git: {insteadOf: ["https://git.example.com/"]}}
`

// manyTools is n --allow-tool flags.
func manyTools(n int) (args []string) {
	for i := range n {
		args = append(args, "--allow-tool", fmt.Sprintf("nofire_%d", i))
	}
	return args
}

// routesProject is a checkout with brigfile and the routes of its policy
// repo, and makes it the working directory.
func routesProject(t *testing.T, brigfile, routes string) {
	t.Helper()
	dir := t.TempDir()
	// No policy of the person who runs the tests is read.
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	policy := func(name, routes string) string {
		return "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: " + name + "}\nspec:\n" + routes
	}
	for name, body := range map[string]string{
		"Brigfile":        brigfile,
		".git/HEAD":       "ref: refs/heads/main\n",
		".brig/repo.yaml": policy("repo", "  routes:\n"+routes),
		".brig/none.yaml": policy("none", "  egress: {default: deny}\n"),
	} {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
}

// --routes sends the row and the digest of each route of the target, and the
// build that sends them, and prints what it asks for.
func TestRelaxFilesTheRoutesOfTheTarget(t *testing.T) {
	for name, args := range map[string][]string{
		"named":          {"--target", "dev"},
		"default target": nil,
	} {
		t.Run(name, func(t *testing.T) {
			s, url, _ := relaxSetup(t)
			s.fileState = "active"
			deps := relaxDeps()
			deps.Version = "v1.2.3"
			relaxDeps = func() hostlease.Deps { return deps }
			routesProject(t, routesBrigfile+"defaultTarget: dev\n", forgeRoute)
			var out bytes.Buffer
			if err := policyCmd(&out, append([]string{"relax", "--routes", "--allow-tool", "nofire_search_docs", "--reason", "r", url}, args...)); err != nil {
				t.Fatalf("relax: %v\n%s", err, out.String())
			}
			want := `{"ttl_s":3600,"reason":"r","routes":[{"row":` + forgeRow + `,"digest":"` + forgeRowDigest +
				`"}],"allow_tools":["nofire_search_docs"],"brig_version":"v1.2.3"}`
			if len(s.filed) != 1 || s.filed[0] != want {
				t.Errorf("filed %q\nwant  %q", s.filed, want)
			}
			for _, line := range []string{"Route:       forge to https://git.example.com (" + forgeRowDigest + ")", "Tool:        nofire_search_docs"} {
				if !strings.Contains(out.String(), line) {
					t.Errorf("output lacks %q:\n%s", line, out.String())
				}
			}
		})
	}
}

// What cannot be asked for is refused with nothing sent.
func TestRelaxRefusesRoutesBeforeFiling(t *testing.T) {
	aws := "    - name: aws\n      preset: aws\n      credential: {secretRef: {name: aws-ptr}}\n"
	var many strings.Builder
	for i := range 17 {
		fmt.Fprintf(&many, "    - name: r%d\n      upstream: https://r%d.example.com\n      credential: {secretRef: {name: s}}\n"+
			"      inject: {basicAuth: {username: u}}\n      guest: {env: {R%d_TOKEN: \"{session.token}\"}}\n", i, i, i)
	}
	for name, tc := range map[string]struct {
		routes string
		args   []string
		want   string
	}{
		"vends":             {forgeRoute + aws, []string{"--target", "dev"}, "route aws cannot be asked for: it vends cloud keys"},
		"too many":          {many.String(), []string{"--target", "dev"}, "17 routes, more than the 16"},
		"no route":          {forgeRoute, []string{"--target", "bare"}, "declare no route"},
		"no such target":    {forgeRoute, []string{"--target", "nope"}, `no target "nope"`},
		"no default target": {forgeRoute, nil, "name one with --target"},
	} {
		t.Run(name, func(t *testing.T) {
			s, url, _ := relaxSetup(t)
			routesProject(t, routesBrigfile, tc.routes)
			var out bytes.Buffer
			err := policyCmd(&out, append([]string{"relax", "--lift", "all", "--routes", "--reason", "r", url}, tc.args...))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("err = %v, want %q", err, tc.want)
			}
			if len(s.filed) != 0 {
				t.Errorf("filed %q", s.filed)
			}
		})
	}
}

// status shows the routes and tools, with the server's text cleaned.
func TestRelaxStatusShowsRoutesAndTools(t *testing.T) {
	s, url, _ := relaxSetup(t)
	s.extra = `{"routes":[{"row":` + strings.Replace(forgeRow, `"name":"forge"`, `"name":"for\u001b[31mge"`, 1) +
		`,"digest":"` + forgeRowDigest + `"}],"allow_tools":["nofire_search_docs"]}`
	var out bytes.Buffer
	if err := policyCmd(&out, []string{"relax", "status", testRelaxID, url}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"to https://git.example.com (" + forgeRowDigest + ")", "Tool:        nofire_search_docs"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "\x1b") {
		t.Errorf("the server's text reached the terminal as it is: %q", out.String())
	}
}

// A lease whose policy sets no egress leaves no route of a Brigfile out, so
// there is nothing to ask for. A host with no kept lease is not known to be
// one, and asks.
func TestOnlyALeaseWithEgressBoundsRoutes(t *testing.T) {
	const mcpOnly = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: t}\nspec:\n  mcp:\n" +
		"    - {name: nofire, preset: nofire, tools: {allow: [nofire_search_docs]}}\n"
	policy := func(doc string) any {
		return map[string]any{"scope": "team", "revision": 12, "digest": "ab", "head_seq": 5, "document": doc}
	}
	for name, tc := range map[string]struct {
		policy any
		kept   bool
		want   bool
	}{
		"egress":        {policy(leaseDoc), true, true},
		"no egress":     {policy(mcpOnly), true, false},
		"no policy":     {nil, true, false},
		"no kept lease": {nil, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			key := compsigtest.GenerateKey(t)
			r := rec(canon(t, signedIn), true, "sre")
			r.SigningPublicKey = key.Public
			setup(t, false, r)
			if tc.kept {
				keep(t, r, signedLease(t, r, key, leaseNow, time.Hour, tc.policy))
			}
			ls, err := openLeases()
			if err != nil {
				t.Fatal(err)
			}
			if got := (relaxHost{rec: r, leases: ls}).boundsRoutes(); got != tc.want {
				t.Errorf("boundsRoutes = %v, want %v", got, tc.want)
			}
		})
	}
}
