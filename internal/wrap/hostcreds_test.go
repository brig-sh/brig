package wrap

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// The values this host holds in each source a profile can name. No case may
// find one in a sandbox that was made to hold none.
const (
	storedValue    = "stored-secret-value"
	filedValue     = "filed-secret-value"
	ambientValue   = "ambient-variable-value"
	forwardedValue = "forwarded-variable-value"
	passedValue    = "passed-variable-value"
)

var hostValues = []string{storedValue, filedValue, ambientValue, forwardedValue, passedValue}

// everySource names each source of a credential a profile has, and one
// variable it writes out itself.
const everySource = `
hostConfigDir: ~/.x
projectPaths: [skills]
secrets:
  - name: stored
  - name: filed
files:
  - ref: secrets.filed
    path: .x/credentials.json
    mode: "0600"
volumes:
  - kind: tmpfs
    path: .x
env:
  - name: STORED
    ref: secrets.stored
  - name: AMBIENT
    ref: env.HOST_AMBIENT
  - name: PLAIN
    value: plain-value
`

// sourceGuest boots as livenessRuntime does, takes files as guestFake does,
// and keeps every environment brig hands it.
type sourceGuest struct {
	*livenessRuntime
	guest     *guestFake
	exists    bool
	existsErr error
	// runErr is what the next boot fails with, once.
	runErr error
	// onRemove, when set, runs at the next removal, which is once a restart is
	// past its first checks.
	onRemove func()
	// onRun, when set, runs at each boot, before the sandbox is up.
	onRun func()
	envs  [][]runtime.Var
	// inHome are the paths the guest finds in its home at a boot, which a bind
	// needs as its source.
	inHome []string
}

func (g *sourceGuest) Exists(string) (bool, error) { return g.exists, g.existsErr }
func (g *sourceGuest) MaxFeed() int                { return 0 }
func (g *sourceGuest) PinsDigest() bool            { return false }
func (g *sourceGuest) Remove(name string) error {
	g.exists, g.running = false, false
	if g.onRemove != nil {
		g.onRemove()
		g.onRemove = nil
	}
	return g.livenessRuntime.Remove(name)
}
func (g *sourceGuest) Run(spec runtime.RunSpec) error {
	if g.onRun != nil {
		g.onRun()
	}
	if err := g.runErr; err != nil {
		g.runErr = nil
		return err
	}
	g.envs = append(g.envs, spec.Env)
	if err := g.livenessRuntime.Run(spec); err != nil {
		return err
	}
	g.exists, g.running, g.guest = true, true, newGuestFake()
	for _, path := range g.inHome {
		g.guest.files[path] = &guestFile{owner: guestRootUser}
	}
	return nil
}
func (g *sourceGuest) Output(spec runtime.ExecSpec) (string, error) {
	g.envs = append(g.envs, spec.Env)
	if spec.User == guestRootUser {
		return g.guest.Output(spec)
	}
	return g.livenessRuntime.Output(spec)
}
func (g *sourceGuest) Feed(spec runtime.ExecSpec) error { return g.guest.Feed(spec) }
func (g *sourceGuest) Replace(spec runtime.ExecSpec) error {
	g.envs = append(g.envs, spec.Env)
	return nil
}

// held is each value of hostValues that is in an environment brig handed the
// guest, in a file it wrote there or in the guest's home.
func (g *sourceGuest) held(t *testing.T) []string {
	t.Helper()
	var all strings.Builder
	for _, env := range g.envs {
		for _, v := range env {
			all.WriteString(v.Name + "=" + v.Value + "\n")
		}
	}
	if g.guest != nil {
		for path, f := range g.guest.files {
			all.WriteString(path + ": " + f.body + "\n")
		}
	}
	err := filepath.WalkDir(g.workspace, func(path string, d os.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		blob, err := os.ReadFile(path)
		all.Write(blob)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, value := range hostValues {
		if strings.Contains(all.String(), value) {
			out = append(out, value)
		}
	}
	return out
}

func (g *sourceGuest) lastEnv() map[string]runtime.Var { return envOf(g.envs[len(g.envs)-1]) }

// everySourceHost fills each source of everySource on this host, and gives a
// guest for it. load is a run of that profile, as each brig command makes one.
func everySourceHost(t *testing.T) (*sourceGuest, func(Options) *Config) {
	t.Helper()
	isolateState(t)
	host := t.TempDir()
	t.Setenv("HOME", host)
	if err := os.MkdirAll(filepath.Join(host, ".x", "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(host, ".x", "skills", "notes"), []byte(filedValue), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BRIG_SKILLS", "1")
	t.Setenv("BRIG_GIT_IDENTITY", "0")
	t.Setenv("HOST_AMBIENT", ambientValue)
	t.Setenv("GIT_TERMINAL_PROMPT", passedValue)
	home := t.TempDir()
	g := &sourceGuest{livenessRuntime: &livenessRuntime{workspace: home}}
	p := testProfile(t, everySource)
	return g, func(o Options) *Config {
		t.Helper()
		o.Workspace = home
		c, err := Load(p, o, g)
		if err != nil {
			t.Fatal(err)
		}
		c.Verify, c.Out, c.Err, c.Progress = verify.Off, &bytes.Buffer{}, &bytes.Buffer{}, &bytes.Buffer{}
		c.OpenStore = func() (creds.SecretReader, error) {
			return fakeSecretStore{"stored": storedValue, "filed": filedValue}, nil
		}
		return c
	}
}

// bringUp resolves the credentials of c and brings its sandbox up, as each
// command that enters a sandbox does.
func bringUp(c *Config) (creds.Set, error) {
	set, err := c.BuildEnv()
	if err != nil {
		return set, err
	}
	return set, c.EnsureRunning(set)
}

// The profile that fills every source hands all of them to an ordinary
// sandbox, which is what makes the case below mean something, and none to a
// sandbox that was asked to hold none.
func TestASandboxWithoutHostCredentialsGetsNoneOfThem(t *testing.T) {
	g, load := everySourceHost(t)
	if _, err := bringUp(load(Options{})); err != nil {
		t.Fatal(err)
	}
	if got := g.held(t); len(got) != 4 {
		t.Fatalf("an ordinary sandbox holds %q, want each value but the forwarded one", got)
	}
	if rec := BootRecords()["brig-x"]; rec.NoHostCredentials {
		t.Error("an ordinary boot is recorded as one that holds no credential")
	}

	g, load = everySourceHost(t)
	c := load(Options{NoHostCredentials: true})
	set, err := bringUp(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Exec(set, []string{"true"}, false); err != nil {
		t.Fatal(err)
	}
	if got := g.held(t); len(got) != 0 {
		t.Errorf("the sandbox holds %q of this host", got)
	}
	if g.boots != 1 {
		t.Fatalf("booted %d times, want 1", g.boots)
	}
	env := g.lastEnv()
	if env["PLAIN"].Value != "plain-value" || env["GIT_TERMINAL_PROMPT"].Value != "0" || env["HOME"].Value != "/home/x" {
		t.Errorf("the environment is %v, want what the profile writes out", env)
	}
	if len(env) != 3 {
		t.Errorf("the environment is %v, want three variables", env)
	}
	if !g.guest.mounts["/home/x/.x"] {
		t.Error("the tmpfs of the profile was not mounted")
	}
	rec := BootRecords()["brig-x"]
	if !rec.NoHostCredentials || rec.BootedAt.IsZero() {
		t.Errorf("the boot is recorded as %+v, want one that holds no credential", rec)
	}
}

// BRIG_FORWARD_ENV replaces the profile's env with names of brig's own
// environment, so it is a source the profile does not show.
func TestAForwardedVariableStaysOutWithoutHostCredentials(t *testing.T) {
	for _, without := range []bool{false, true} {
		g, load := everySourceHost(t)
		t.Setenv("HOST_FORWARDED", forwardedValue)
		t.Setenv("BRIG_FORWARD_ENV", "HOST_FORWARDED")
		if _, err := bringUp(load(Options{NoHostCredentials: without})); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(strings.Join(g.held(t), " "), forwardedValue); got == without {
			t.Errorf("without = %v: the forwarded variable is in the sandbox: %v", without, got)
		}
	}
}

// A person's own command on the sandbox resolves the credentials of the
// profile anew, so the boot alone does not decide what the guest holds.
func TestALaterRunPassesNoHostCredential(t *testing.T) {
	for _, running := range []bool{true, false} {
		g, load := everySourceHost(t)
		if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
			t.Fatal(err)
		}
		g.running = running
		c := load(Options{})
		if !c.NoHostCredentials {
			t.Fatalf("running = %v: a later run does not know what the sandbox may hold", running)
		}
		set, err := bringUp(c)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(c.Err.(*bytes.Buffer).String()+strings.Join(c.envWarnings, " "), "hold no credential") {
			t.Error("the run does not say why it passes nothing")
		}
		if err := c.Exec(set, []string{"true"}, false); err != nil {
			t.Fatal(err)
		}
		if got := g.held(t); len(got) != 0 {
			t.Errorf("running = %v: a later run handed the sandbox %q", running, got)
		}
		if !BootRecords()["brig-x"].NoHostCredentials {
			t.Errorf("running = %v: the record lost what the sandbox may hold", running)
		}
		t.Setenv("PASSED", passedValue)
		c = load(Options{})
		c.ExecEnv = []string{"PASSED"}
		if err := c.ExecEnvRefusal(); err == nil || len(c.execVars) != 0 {
			t.Errorf("running = %v: --pass-env gave %v and %d variables, want a refusal", running, err, len(c.execVars))
		}
	}
}

// A runtime that cannot say whether the sandbox is there is no reason to pass
// it a credential.
func TestAMarkedSandboxTheRuntimeCannotFindIsPassedNothing(t *testing.T) {
	g, load := everySourceHost(t)
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	g.existsErr = errors.New("the runtime does not answer")
	if !load(Options{}).NoHostCredentials {
		t.Error("a run would pass credentials to a sandbox it could not look up")
	}
}

// The mark is of a sandbox, not of its name: one that brig rm removed says
// nothing of the next one.
func TestTheNextSandboxOfTheNameGetsItsCredentials(t *testing.T) {
	g, load := everySourceHost(t)
	c := load(Options{NoHostCredentials: true})
	if _, err := bringUp(c); err != nil {
		t.Fatal(err)
	}
	if err := c.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := bringUp(load(Options{})); err != nil {
		t.Fatal(err)
	}
	if got := g.held(t); len(got) != 4 {
		t.Errorf("a new sandbox holds %q, want what its profile names", got)
	}
	if BootRecords()["brig-x"].NoHostCredentials {
		t.Error("the new sandbox is recorded as one that holds no credential")
	}
}

// A restart removes the sandbox before it boots the next one. When it fails in
// between, wherever that is, the session is still on the guest home of the
// sandbox that was made to hold nothing, and so is the run after it.
func TestARestartThatFailsKeepsTheCredentialsOut(t *testing.T) {
	refused := errors.New("the runtime went away")
	for name, fail := range map[string]func(*sourceGuest, *Config){
		"at the boot": func(g *sourceGuest, _ *Config) { g.runErr = refused },
		"at the image check": func(_ *sourceGuest, c *Config) {
			c.Verify, c.Image = verify.Require, "docker.io/library/ubuntu:24.04"
		},
		// The record of the boot it replaces is dropped by then.
		"just before the boot": func(g *sourceGuest, c *Config) {
			ctx, end := context.WithCancel(context.Background())
			c.ctx, g.onRemove = ctx, end
		},
		// It sees no sandbox while the image is checked.
		"after a brig ls": func(g *sourceGuest, c *Config) {
			g.runErr = refused
			g.onRemove = func() { PruneSessions(nil); PruneBoots(nil, time.Now()) }
		},
	} {
		t.Run(name, func(t *testing.T) {
			g, load := everySourceHost(t)
			if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
				t.Fatal(err)
			}
			g.running = false
			c := load(Options{})
			fail(g, c)
			if _, err := bringUp(c); err == nil {
				t.Fatal("the restart did not fail")
			}
			if g.exists || g.boots != 1 {
				t.Fatalf("exists %v after %d boots, want the old sandbox gone and no new one", g.exists, g.boots)
			}
			c = load(Options{})
			if _, err := bringUp(c); err != nil {
				t.Fatal(err)
			}
			if got := g.held(t); len(got) != 0 || g.boots != 2 {
				t.Errorf("after %d boots the sandbox holds %q of this host", g.boots, got)
			}
			if rec := BootRecords()["brig-x"]; !rec.NoHostCredentials || rec.Replacing {
				t.Errorf("the record of the new boot is %+v, want the mark alone", rec)
			}
			// Until brig rm.
			if err := c.Remove(); err != nil {
				t.Fatal(err)
			}
			if load(Options{}).NoHostCredentials {
				t.Error("the mark outlives brig rm")
			}
		})
	}
}

// A boot record that cannot be read does not say that a sandbox may hold the
// credentials of the host. Every command that would pass it some is refused,
// and what is in the file stays for the person who repairs it.
func TestNoCredentialEntersWhileTheBootRecordsCannotBeRead(t *testing.T) {
	g, load := everySourceHost(t)
	early := load(Options{})
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(os.Getenv("BRIG_STATE_DIR"), bootRecordName)
	whole, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("PASSED", passedValue)
	for name, blob := range map[string][]byte{"cut short": whole[:len(whole)/2], "empty": {}} {
		if err := os.WriteFile(path, blob, 0o600); err != nil {
			t.Fatal(err)
		}
		for _, running := range []bool{true, false} {
			g.running = running
			c := load(Options{})
			for what, err := range map[string]error{
				"the run":            second(bringUp(c)),
				"a run from before":  second(bringUp(early)),
				"a run of the agent": c.EnsureAgent(creds.Set{}),
			} {
				if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "Put back a good copy") {
					t.Errorf("%s, running %v: %s: err = %v, want a refusal that names the file", name, running, what, err)
				}
			}
			// What brig plan reports.
			if err := c.agentRefusal(); err == nil || !strings.Contains(err.Error(), path) {
				t.Errorf("%s: a plan says %v, want the refusal", name, err)
			}
			c.ExecEnv = []string{"PASSED"}
			if err := c.ExecEnvRefusal(); err == nil || !strings.Contains(err.Error(), path) || len(c.execVars) != 0 {
				t.Errorf("%s: --pass-env gave %v and %d variables, want a refusal", name, err, len(c.execVars))
			}
		}
		if got := g.held(t); len(got) != 0 || g.boots != 1 {
			t.Errorf("%s: after %d boots the sandbox holds %q", name, g.boots, got)
		}
		if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, blob) {
			t.Errorf("%s: the file is now %q (%v)", name, got, err)
		}
	}
	// A name with neither a sandbox nor a session is a new one, whatever the
	// file held.
	other := load(Options{Name: "other"})
	g.exists = false
	if marked, err := bootedWithoutHostCredentials(g, other.VMName); marked || err != nil {
		t.Errorf("a new name: %v, %v", marked, err)
	}
	// A file that is not there is as it always was, and one put back holds.
	if err := os.WriteFile(path, whole, 0o600); err != nil {
		t.Fatal(err)
	}
	if c := load(Options{}); !c.NoHostCredentials || c.bootsUnread != nil {
		t.Errorf("with the file back: %v, %v", c.NoHostCredentials, c.bootsUnread)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if c := load(Options{}); c.NoHostCredentials || c.bootsUnread != nil {
		t.Errorf("with no file: %v, %v", c.NoHostCredentials, c.bootsUnread)
	}
}

// second is the error of a call that returns a set beside it.
func second(_ creds.Set, err error) error { return err }

// brig ls asks a runtime that does not list the sandbox until its image is
// pulled. The mark outlasts that, so that the brig that makes the sandbox can
// die before it records the boot. It goes with brig rm, and with the next boot.
func TestAMarkIsNotPrunedBeforeTheBoot(t *testing.T) {
	g, load := everySourceHost(t)
	if err := load(Options{NoHostCredentials: true}).markNoHostCredentials(); err != nil {
		t.Fatal(err)
	}
	PruneSessions(nil)
	PruneBoots(nil, time.Now())
	g.exists, g.running = true, true
	if !load(Options{}).NoHostCredentials {
		t.Error("brig ls during the pull dropped the mark, and a run would pass the sandbox credentials")
	}
	ForgetBoot("brig-x")
	if n := len(BootRecords()); n != 0 {
		t.Errorf("%d records are left after brig rm", n)
	}
	// One of a boot goes with its sandbox, as ever.
	g.exists, g.running = false, false
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	PruneBoots(nil, time.Now())
	if n := len(BootRecords()); n != 0 {
		t.Errorf("%d records are left of a sandbox that booted and is gone", n)
	}
}

// The mark is on disk when the runtime is asked to boot, not only once the boot
// is recorded: a brig that dies in between leaves a sandbox that is up.
func TestTheMarkIsWrittenBeforeTheBoot(t *testing.T) {
	g, load := everySourceHost(t)
	marked := false
	g.onRun = func() { marked = BootRecords()["brig-x"].NoHostCredentials }
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	if !marked {
		t.Error("the sandbox boots without the mark")
	}
}

// The sandbox can be made between the moment a run reads its credentials and
// the moment it enters. What the run holds then does not go in.
func TestARunThatBeganBeforeTheSandboxPassesItNothing(t *testing.T) {
	g, load := everySourceHost(t)
	early := load(Options{})
	if _, err := bringUp(load(Options{NoHostCredentials: true})); err != nil {
		t.Fatal(err)
	}
	if _, err := bringUp(early); err == nil || !strings.Contains(err.Error(), "run the command again") {
		t.Errorf("err = %v, want a refusal", err)
	}
	if got := g.held(t); len(got) != 0 {
		t.Errorf("the sandbox holds %q", got)
	}
}

// Without the mark the next command would pass the sandbox the credentials of
// its profile, so a mark that cannot be written is a sandbox that is not made.
func TestASandboxWhoseMarkCannotBeWrittenIsNotBooted(t *testing.T) {
	g, load := everySourceHost(t)
	if err := os.MkdirAll(filepath.Join(os.Getenv("BRIG_STATE_DIR"), bootRecordName), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := bringUp(load(Options{NoHostCredentials: true})); !errors.Is(err, ErrHostCredentials) {
		t.Errorf("err = %v, want ErrHostCredentials", err)
	}
	if g.boots != 0 {
		t.Errorf("booted %d times", g.boots)
	}
}

// What reaches the run by another path than the profile is refused before the
// boot. The variable stands for a source this file has never heard of.
func TestWhatCannotBeKeptOutIsRefusedBeforeTheBoot(t *testing.T) {
	for name, change := range map[string]func(*Config, *creds.Set){
		"an unknown variable": func(_ *Config, s *creds.Set) {
			s.Vars = append(s.Vars, runtime.Var{Name: "NEW_SOURCE", Value: storedValue})
		},
		"another value under the name of the profile's": func(_ *Config, s *creds.Set) {
			s.Vars = append(s.Vars, runtime.Var{Name: "PLAIN", Value: storedValue})
		},
		"a file": func(c *Config, _ *creds.Set) {
			c.Profile.Files = []profile.FileBinding{{Ref: "secrets.filed", Path: ".x/credentials.json"}}
		},
		"a resolved secret": func(c *Config, _ *creds.Set) {
			c.secrets = creds.Resolution{Values: map[string]string{"stored": storedValue}}
		},
		"the git identity": func(c *Config, _ *creds.Set) { c.GitIdentity = true },
		"a service":        func(c *Config, _ *creds.Set) { c.services = []string{"mcp"} },
	} {
		g, load := everySourceHost(t)
		c := load(Options{NoHostCredentials: true})
		set, err := c.BuildEnv()
		if err != nil {
			t.Fatal(err)
		}
		change(c, &set)
		if err := c.EnsureRunning(set); !errors.Is(err, ErrHostCredentials) {
			t.Errorf("%s: err = %v, want ErrHostCredentials", name, err)
		}
		if g.boots != 0 {
			t.Errorf("%s: booted %d times", name, g.boots)
		}
	}
}

// The filter on the environment holds for a variable that came after the
// refusal had its look.
func TestTheGuestEnvironmentIsFilteredWithoutHostCredentials(t *testing.T) {
	_, load := everySourceHost(t)
	c := load(Options{NoHostCredentials: true})
	c.routeVars = []runtime.Var{{Name: "GH_TOKEN", Value: storedValue}}
	c.mcpVars = []runtime.Var{{Name: "BRIG_MCP_TOKEN", Value: storedValue}}
	set := creds.Set{Vars: []runtime.Var{{Name: "NEW_SOURCE", Value: storedValue}, {Name: "PLAIN", Value: "plain-value"}}}
	env := envOf(c.guestEnv(set))
	if len(env) != 2 || env["PLAIN"].Value != "plain-value" || env["HOME"].Value != "/home/x" {
		t.Errorf("the environment is %v, want PLAIN and HOME", env)
	}
}

// Each value: entry of a profile enters, one under the name of a variable that
// brig sets included. Only that value does.
func TestAProfileMaySetTheVariablesOfBrigItself(t *testing.T) {
	g, load := everySourceHost(t)
	c := load(Options{NoHostCredentials: true})
	own := []profile.EnvBinding{{Name: "GIT_TERMINAL_PROMPT", Value: "1"}, {Name: "HOME", Value: "/srv/x"}}
	c.Profile.Env, c.Env = append(c.Profile.Env, own...), append(c.Env, own...)
	set, err := bringUp(c)
	if err != nil || g.boots != 1 {
		t.Fatalf("err = %v after %d boots, want the sandbox", err, g.boots)
	}
	for _, b := range own {
		if !slices.ContainsFunc(g.envs[0], func(v runtime.Var) bool { return v.Name == b.Name && v.Value == b.Value }) {
			t.Errorf("the environment is %v, want %s=%s", g.envs[0], b.Name, b.Value)
		}
		other := creds.Set{Vars: append(slices.Clone(set.Vars), runtime.Var{Name: b.Name, Value: ambientValue})}
		if err := c.hostCredentialRefusal(other); !errors.Is(err, ErrHostCredentials) {
			t.Errorf("another %s: err = %v, want ErrHostCredentials", b.Name, err)
		}
	}
}

// A route hands the guest a way to use a credential of the host through the
// broker, so the policy that declares one cannot go with such a sandbox.
func TestABrokerRouteIsRefusedWithoutHostCredentials(t *testing.T) {
	for _, without := range []bool{false, true} {
		p, home := mcpSession(t, strings.Replace(claudeEndpoint, "name: brokered", "name: nofire", 1))
		rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
		c := loadMCP(t, p, Options{Workspace: home, NoHostCredentials: without}, rt)
		broker := &fakeBroker{}
		c.broker = broker
		c.OpenStore = func() (creds.SecretReader, error) { return fakeSecretStore{"claude-credentials": "{}"}, nil }
		err := c.EnsureRunning(creds.Set{})
		if !without {
			if err != nil || len(broker.registered) != 1 {
				t.Fatalf("an ordinary run: err = %v, registered %v, want its route", err, broker.registered)
			}
			continue
		}
		if !errors.Is(err, ErrHostCredentials) || !strings.Contains(err.Error(), "the route anthropic") {
			t.Errorf("err = %v, want the route refused", err)
		}
		if rt.boots != 0 || len(broker.registered) != 0 || len(broker.minted) != 0 {
			t.Errorf("booted %d times, registered %v, minted %v", rt.boots, broker.registered, broker.minted)
		}
	}
}

// Nor can an MCP server, which the broker serves with a credential of the host.
func TestAnMCPServerIsRefusedWithoutHostCredentials(t *testing.T) {
	p, home := mcpSession(t, nofireMCP)
	rt := &mcpRuntime{livenessRuntime: &livenessRuntime{workspace: home}}
	c := loadMCP(t, p, Options{Workspace: home, NoHostCredentials: true}, rt)
	broker := &fakeBroker{}
	c.broker = broker
	if err := c.EnsureRunning(creds.Set{}); !errors.Is(err, ErrHostCredentials) || !strings.Contains(err.Error(), "the MCP server nofire") {
		t.Errorf("err = %v, want the server refused", err)
	}
	if rt.boots != 0 || len(broker.mcpRegistered) != 0 || len(broker.mcpMinted) != 0 {
		t.Errorf("booted %d times, registered %v, minted %v", rt.boots, broker.mcpRegistered, broker.mcpMinted)
	}
}

// The git identity and configuration of the host come with a setting of brig
// and not with the profile, and are the host's all the same.
func TestTheGitSettingsOfTheHostStayOutWithoutHostCredentials(t *testing.T) {
	g, load := everySourceHost(t)
	t.Setenv("BRIG_GIT_IDENTITY", "1")
	t.Setenv("BRIG_GIT_CONFIG", "1")
	c := load(Options{NoHostCredentials: true})
	if c.GitConfig || c.GitIdentity || len(c.HostConfig) != 0 {
		t.Errorf("git config %v, git identity %v, host configuration %v, want none", c.GitConfig, c.GitIdentity, c.HostConfig)
	}
	if _, err := bringUp(c); err != nil || g.boots != 1 {
		t.Errorf("err = %v after %d boots, want the sandbox without them", err, g.boots)
	}
}
