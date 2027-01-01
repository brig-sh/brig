package brigfile

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/compose"
)

const composeFile = `services:
  app: {build: ., depends_on: [db]}
  db:
    image: postgres:${PG_TAG}
    environment: {POSTGRES_PASSWORD: throwaway}
    volumes: ["../sql:/docker-entrypoint-initdb.d:ro"]
    restart: always
  web: {image: nginx, depends_on: [db]}
`

const stackLine = `{file: deploy/compose.yaml, services: [web], env: {PG_TAG: "17"}}`

// loadStack loads a project whose target dev has the stack given, and
// whatever files are given beside the compose file.
func loadStack(t *testing.T, stack string, files map[string]string) (*Loaded, error) {
	t.Helper()
	all := map[string]string{FileName: withStack(stack), "agent.yaml": agentPolicy, "deploy/compose.yaml": composeFile}
	for name, body := range files {
		all[name] = body
	}
	return Load(filepath.Join(project(t, all), FileName))
}

func TestTargetResolvesItsStack(t *testing.T) {
	l, err := loadStack(t, stackLine[:len(stackLine)-1]+", policies: [agent]}", nil)
	if err != nil {
		t.Fatal(err)
	}
	rt, err := l.Target("dev")
	if err != nil {
		t.Fatal(err)
	}
	s := rt.Stack
	if s == nil || s.File != "deploy/compose.yaml" || string(s.Doc) != composeFile {
		t.Fatalf("stack = %+v", s)
	}
	if len(s.Services) != 2 || s.Services[0].Name != "db" || s.Services[1].Name != "web" {
		t.Fatalf("services = %+v, want db and then web, and not app", s.Services)
	}
	db := s.Services[0]
	if db.Image != "postgres:17" {
		t.Errorf("image %q", db.Image)
	}
	// Relative to the project root, though the compose file is below it.
	if want := []compose.Mount{{Source: "sql", Target: "/docker-entrypoint-initdb.d"}}; !slices.Equal(db.Mounts, want) {
		t.Errorf("mounts %+v, want %+v", db.Mounts, want)
	}
	if !slices.Equal(s.NoEffect, []string{"services.db.restart"}) {
		t.Errorf("no effect: %q", s.NoEffect)
	}
	if len(s.Policies) != 1 || s.Policies[0].Alias != "agent" {
		t.Errorf("policies %+v", s.Policies)
	}
	// The approval digests what Load read, so the file has to be in it.
	if string(l.Files["deploy/compose.yaml"]) != composeFile {
		t.Error("the compose file is not in the snapshot")
	}

	s.Doc[0], s.Services[0].Env[0].Value, s.Policies[0].Doc[0] = '#', "CHANGED", '#'
	again, err := l.Target("dev")
	if err != nil {
		t.Fatal(err)
	}
	if again.Stack.Doc[0] == '#' || again.Stack.Services[0].Env[0].Value == "CHANGED" || again.Stack.Policies[0].Doc[0] == '#' {
		t.Error("an edit to one result reached the next")
	}
}

func TestATargetWithoutAStackHasNone(t *testing.T) {
	l, err := Load(filepath.Join(project(t, map[string]string{FileName: minimal, "agent.yaml": agentPolicy}), FileName))
	if err != nil {
		t.Fatal(err)
	}
	if rt, err := l.Target("dev"); err != nil || rt.Stack != nil {
		t.Fatalf("stack = %+v, %v", rt.Stack, err)
	}
}

func TestLoadRefusesAStack(t *testing.T) {
	t.Setenv("PG_TAG", "from-the-host")
	const route = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: gh}\nspec:\n  routes:\n" +
		"    - name: gh\n      preset: github-token\n      credential: {secretRef: {name: tok}}\n"
	const mcp = "apiVersion: brig.sh/v1alpha1\nkind: Policy\nmetadata: {name: tools}\nspec:\n  mcp:\n" +
		"    - name: nofire\n      preset: nofire\n      tools: {allow: [\"*\"]}\n      credential: {secretRef: {name: tok}}\n"
	for name, c := range map[string]struct {
		stack string
		files map[string]string
		want  []string
	}{
		"a missing file": {"{file: other.yaml}", nil, []string{"targets.dev.stack.file", "other.yaml"}},
		"a file that is not a compose file": {stackLine, map[string]string{"deploy/compose.yaml": "a: 1\n"},
			[]string{"targets.dev.stack.file", "deploy/compose.yaml", `"a"`}},
		"a service brig cannot run": {"{file: deploy/compose.yaml, services: [app]}", nil,
			[]string{"targets.dev.stack", "services.app.build"}},
		// PG_TAG is in the environment of this process and not under env.
		"a variable only the host has": {"{file: deploy/compose.yaml, services: [db]}", nil,
			[]string{"targets.dev.stack", "PG_TAG is not set"}},
		"a mount that leaves the project": {stackLine,
			map[string]string{"deploy/compose.yaml": "services: {web: {image: x, volumes: ['../../x:/x']}}\n"},
			[]string{"leaves the project"}},
		"a policy with a route": {"{file: deploy/compose.yaml, services: [web], env: {PG_TAG: a}, policies: [agent]}",
			map[string]string{"agent.yaml": route}, []string{"targets.dev.stack.policies", "routes", "no credential"}},
		"a policy with an MCP server": {"{file: deploy/compose.yaml, services: [web], env: {PG_TAG: a}, policies: [agent]}",
			map[string]string{"agent.yaml": mcp}, []string{"targets.dev.stack.policies", "MCP", "no credential"}},
	} {
		t.Run(name, func(t *testing.T) {
			l, err := loadStack(t, c.stack, c.files)
			if err == nil || l != nil {
				t.Fatalf("Load = %v, %v, want a refusal", l, err)
			}
			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q does not mention %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "from-the-host") {
				t.Errorf("a value of the host's environment is in the error: %v", err)
			}
		})
	}
}

// The compose file goes through the same root as every other file: a link out
// of the project is refused, and what it leads to is not read.
func TestLoadRefusesAComposeFileThatLeavesTheRoot(t *testing.T) {
	const marker = "outside-marker-77b0"
	outside := project(t, map[string]string{"compose.yaml": "services: {web: {image: " + marker + "}}\n"})
	dir := project(t, map[string]string{FileName: withStack("{file: compose.yaml}"), "agent.yaml": agentPolicy})
	if err := os.Symlink(filepath.Join(outside, "compose.yaml"), filepath.Join(dir, "compose.yaml")); err != nil {
		t.Fatal(err)
	}
	l, err := Load(filepath.Join(dir, FileName))
	if err == nil || l != nil {
		t.Fatal("a link out of the project was followed")
	}
	if !strings.Contains(err.Error(), "targets.dev.stack.file") || strings.Contains(err.Error(), marker) {
		t.Errorf("error %q", err)
	}
}
