package wrap

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// loadGuest loads claude-code as a projectDir: none target does, so a
// session of it shares its ref, and so its index entry, with a claude-code
// session that mounted a host project.
func loadGuest(t *testing.T, o Options) (*Config, error) {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("the claude-code profile is not loaded")
	}
	o.ProjectOnGuest = true
	return Load(p, o, nil)
}

func mustLoadGuest(t *testing.T, o Options) *Config {
	t.Helper()
	c, err := loadGuest(t, o)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// The property the field exists for: the guest home is the only host
// directory the sandbox gets, and the agent starts in /work.
func TestLoadGuestProjectSharesNothingButTheHome(t *testing.T) {
	isolateState(t)
	home := t.TempDir()

	c := mustLoadGuest(t, Options{Workspace: home})

	if !c.ProjectOnGuest {
		t.Error("projectDir: none did not load as a guest project")
	}
	if c.Project != "" || c.ProjectReal != "" {
		t.Errorf("a guest project named host directory %q (%q)", c.Project, c.ProjectReal)
	}
	shares := c.shares(home, c.Project, nil)
	if len(shares) != 1 || shares[0].Host != home {
		t.Errorf("shares = %v, want the home alone", shares)
	}
	if c.GuestProject != "/work" || c.GuestCwd != "/work" {
		t.Errorf("GuestProject %q, GuestCwd %q, want both /work", c.GuestProject, c.GuestCwd)
	}
}

// A host project the session ran with before is not carried into a guest
// run, and the running sandbox is rebuilt without its share.
func TestLoadGuestProjectIgnoresTheRememberedProject(t *testing.T) {
	isolateState(t)
	home := t.TempDir()
	project := filepath.Join(t.TempDir(), "myproject")
	mustMkdir(t, project)
	mustLoad(t, Options{Workspace: home, Project: project}).rememberSession()

	next := mustLoadGuest(t, Options{Workspace: home})

	if next.Project != "" {
		t.Errorf("the guest run carried the remembered project %q", next.Project)
	}
	stale := next.projectShareStale()
	if stale == "" {
		t.Fatal("the sandbox would keep the remembered project's share")
	}
	// The run named no directory because the Brigfile chose none, not by
	// mistake, and the reason says so.
	if !strings.Contains(stale, project) || !strings.Contains(stale, "projectDir: none") {
		t.Errorf("the reason does not say why the share goes: %s", stale)
	}
}

// --no-project asks for no host project, which projectDir: none already
// has: the agent still starts in /work.
func TestLoadGuestProjectWithNoProjectFlag(t *testing.T) {
	isolateState(t)

	c := mustLoadGuest(t, Options{Workspace: t.TempDir(), NoProject: true})

	if !c.ProjectOnGuest || c.GuestCwd != "/work" {
		t.Errorf("ProjectOnGuest %v, GuestCwd %q, want a guest project at /work", c.ProjectOnGuest, c.GuestCwd)
	}
}

// BRIG_PROJECT names /work, and a value the set carries does not replace it.
func TestGuestEnvNamesWorkForAGuestProject(t *testing.T) {
	isolateState(t)
	c := mustLoadGuest(t, Options{Workspace: t.TempDir()})
	set := creds.Set{Vars: []runtime.Var{{Name: "BRIG_PROJECT", Value: "/evil"}}}

	spec := c.execSpec(set, []string{"true"}, false)

	if got := values(spec.Env, "BRIG_PROJECT"); len(got) != 1 || got[0] != "/work" {
		t.Errorf("the exec carried BRIG_PROJECT %q, want exactly [/work]", got)
	}
}

// The agent starts in /work, so that is the directory whose trust is seeded.
func TestTrustKeyOfAGuestProjectIsWork(t *testing.T) {
	isolateState(t)
	c := mustLoadGuest(t, Options{Workspace: t.TempDir()})

	if got := c.trustKey(); got != "/work" {
		t.Errorf("trustKey() = %q, want /work", got)
	}
}

// brig sh, exec, info and rm --target read no Brigfile: they rebuild the
// session from its index entry. A target with projectDir: none is recorded
// as one, so those verbs start in /work, name /work as
// BRIG_PROJECT, and report no host directory, instead of the repository a
// run of it never mounted.
func TestAProjectConfigOfAGuestTargetStartsInWork(t *testing.T) {
	isolateHome(t)
	p := repoClaude(t)
	id := ProjectIdentity("/src/a", "fetch", "", "")
	tg := repoTarget()
	tg.Name, tg.Root, tg.ProjectDir = "fetch", "/src/a", "none"
	c, err := Load(p, Options{Identity: &id, Policies: &PolicySet{}, Target: tg, ProjectOnGuest: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	ps, ok := c.ProjectSession()
	if !ok {
		t.Fatal("a run of a target has no session entry")
	}
	blob, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	var recorded ProjectSession
	if err := json.Unmarshal(blob, &recorded); err != nil {
		t.Fatal(err)
	}

	pc := ProjectConfig(recorded, nil, Quiet)

	if pc.Project != "" || pc.ProjectReal != "" {
		t.Errorf("the rebuilt session names host project %q", pc.Project)
	}
	spec := pc.execSpec(creds.Set{}, []string{"true"}, false)
	if spec.Cwd != "/work" {
		t.Errorf("a command starts in %q, want /work", spec.Cwd)
	}
	if got := values(spec.Env, "BRIG_PROJECT"); len(got) != 1 || got[0] != "/work" {
		t.Errorf("BRIG_PROJECT is %q, want exactly [/work]", got)
	}
	if d := pc.InfoData(creds.Set{}); d.Project == nil || d.Project.Host != "" {
		t.Errorf("info reports project %+v, want /work with no host", d.Project)
	}
}

// A target that mounts a directory below its Brigfile's is recorded with it,
// so brig sh --target starts there, not in the Brigfile's directory.
func TestAProjectConfigOfASubdirectoryTargetMountsIt(t *testing.T) {
	ps := ProjectSession{Sandbox: "brig--web", Root: "/src/a", Target: "web", ProjectDir: "web/app"}
	blob, err := json.Marshal(ps)
	if err != nil {
		t.Fatal(err)
	}
	var recorded ProjectSession
	if err := json.Unmarshal(blob, &recorded); err != nil {
		t.Fatal(err)
	}

	pc := ProjectConfig(recorded, nil, Quiet)

	if pc.Project != "/src/a/web/app" || pc.GuestCwd != "/work/app" {
		t.Errorf("project %q, cwd %q, want /src/a/web/app at /work/app", pc.Project, pc.GuestCwd)
	}
	if pc.target.Root != "/src/a" {
		t.Errorf("the rebuilt target's root is %q, want /src/a", pc.target.Root)
	}
}
