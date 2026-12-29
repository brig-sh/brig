package wrap

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

func refusedAsExisting(t *testing.T, what string, err error) {
	t.Helper()
	var pe *PreconditionError
	if !errors.As(err, &pe) {
		t.Errorf("%s: err = %v, want a PreconditionError", what, err)
	}
}

// Of several runs that require a new session, one boots it. The others are
// refused at once, while the first still boots.
func TestOnlyOneOfTheRunsThatRequireANewSessionBoots(t *testing.T) {
	rt, load, booting, release := racing(t)
	first, second := load(), load()

	if err := first.ClaimNew(); err != nil {
		t.Fatal(err)
	}
	a := start(func() error { return first.EnsureRunning(creds.Set{}) })
	reached(t, booting, a)
	refusedAsExisting(t, "a second run during the boot", answer(t, "the claim", start(second.ClaimNew)))
	close(release)
	if err := answer(t, "the first run", a); err != nil {
		t.Fatal(err)
	}

	// second was loaded before there was a session, so only the look under
	// the lock can tell it.
	refusedAsExisting(t, "a second run after the boot", second.ClaimNew())
	refusedAsExisting(t, "a run loaded after the boot", load().ClaimNew())
	if boots, stops, _ := rt.count(); boots != 1 || stops != 0 {
		t.Errorf("boots = %d, stops = %d; want one boot and no stop", boots, stops)
	}
}

// The claim ends once the sandbox is up, however the run goes on: brig stays
// alive under --json, and every other command would wait for the agent.
func TestAClaimEndsWithTheBoot(t *testing.T) {
	_, load, _, release := racing(t)
	close(release)
	c := load()
	if err := c.ClaimNew(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	hold(t, c, false)()
	c.ReleaseNew()
}

// A run that stopped before the boot gives the session up again.
func TestAClaimNotUsedIsReleased(t *testing.T) {
	_, load, _, _ := racing(t)
	c := load()
	if err := c.ClaimNew(); err != nil {
		t.Fatal(err)
	}
	refusedAsExisting(t, "a run while the claim is held", load().ClaimNew())
	c.ReleaseNew()
	if err := load().ClaimNew(); err != nil {
		t.Errorf("after the release: %v", err)
	}
}

// A session exists while the runtime has its sandbox or brig has a record of
// it, and a run that requires a new one leaves all of it as it is.
func TestARunThatRequiresANewSessionLeavesOneThatExists(t *testing.T) {
	for name, c := range map[string]struct {
		up, held, recorded bool
	}{
		"running":                       {up: true, held: true},
		"stopped":                       {held: true},
		"on record, its sandbox gone":   {recorded: true},
		"on record, its sandbox stands": {held: true, recorded: true},
	} {
		// Both when the run loads and when the session appears after it.
		for _, late := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				rt, load, _, _ := racing(t)
				seed, early := load(), load()
				if err := os.MkdirAll(seed.Workspace, 0o700); err != nil {
					t.Fatal(err)
				}
				kept := filepath.Join(seed.Workspace, "kept")
				if err := os.WriteFile(kept, nil, 0o600); err != nil {
					t.Fatal(err)
				}
				rt.up, rt.held = c.up, c.held
				if c.recorded {
					seed.rememberSession()
				}
				run := early
				if !late {
					run = load()
				}
				refusedAsExisting(t, "the run", run.ClaimNew())
				if boots, stops, _ := rt.count(); boots != 0 || stops != 0 || rt.held != c.held {
					t.Errorf("boots = %d, stops = %d, held = %v; the sandbox was touched", boots, stops, rt.held)
				}
				if _, err := os.Stat(kept); err != nil {
					t.Errorf("the home was touched: %v", err)
				}
				if got := len(HomesOfSandbox(seed.VMName)) > 0; got != c.recorded {
					t.Errorf("on record = %v, was %v", got, c.recorded)
				}
				hold(t, seed, false)()
			})
		}
	}
}

// Load read the home, the project and the network of a session that was
// removed before the claim. The run would start the new session on them.
func TestARunLoadedOnASessionRemovedSinceIsRefused(t *testing.T) {
	_, load, _, _ := racing(t)
	seed := load()
	bootHome(t, seed)
	c := load()
	if _, err := ForgetSandbox(seed.VMName); err != nil {
		t.Fatal(err)
	}
	refusedAsExisting(t, "the run", c.ClaimNew())
}

// The session of a target is on record in the project index alone once its
// sandbox and its entry in sessions.json are gone.
func TestATargetOnRecordExists(t *testing.T) {
	isolateHome(t)
	id := ProjectIdentity("/work/demo", "dev", "", "")
	homes, err := homesDir()
	if err != nil {
		t.Fatal(err)
	}
	if err := RecordProject(ProjectSession{Sandbox: id.Sandbox, Root: "/work/demo", Target: "dev",
		Home: filepath.Join(homes, id.Sandbox)}); err != nil {
		t.Fatal(err)
	}
	refusedAsExisting(t, "the run", (&Config{VMName: id.Sandbox, Runtime: &racingRuntime{}}).ClaimNew())
}

// A guest home that no session owns is not a session. The run deletes it, as
// any run does.
func TestAnOrphanHomeIsNotASession(t *testing.T) {
	_, load, _, release := racing(t)
	close(release)
	c := load()
	if err := os.MkdirAll(c.Workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	old := filepath.Join(c.Workspace, "old")
	if err := os.WriteFile(old, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	c = load()
	if err := c.ClaimNew(); err != nil {
		t.Fatal(err)
	}
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(old); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the new session started on the home of an old one: %v", err)
	}
}

type mute struct {
	*racingRuntime
	running, exists error
}

func (r mute) Running(string) (bool, error) { return false, r.running }
func (r mute) Exists(string) (bool, error)  { return false, r.exists }

// What --new promises needs an answer from the runtime and the lock. Without
// either the run starts nothing, and it is not the refusal a script takes for
// "the session exists".
func TestARunThatRequiresANewSessionNeedsAnAnswer(t *testing.T) {
	silent := errors.New("no answer")
	for name, prepare := range map[string]func(t *testing.T, c *Config, rt *racingRuntime){
		"Running": func(_ *testing.T, c *Config, rt *racingRuntime) { c.Runtime = mute{rt, silent, nil} },
		"Exists":  func(_ *testing.T, c *Config, rt *racingRuntime) { c.Runtime = mute{rt, nil, silent} },
		"the lock": func(t *testing.T, c *Config, _ *racingRuntime) {
			path, err := sandboxLockPath(c.VMName)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Dir(path), nil, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			rt, load, _, _ := racing(t)
			c := load()
			prepare(t, c, rt)
			err := c.ClaimNew()
			var pe *PreconditionError
			if err == nil || errors.As(err, &pe) {
				t.Errorf("err = %v, want a refusal that is no PreconditionError", err)
			}
		})
	}
}

// The runtime's own command line takes no lock, so it can boot the sandbox
// after the claim. The run does not take that one for its own.
func TestASandboxThatAppearsAfterTheClaimIsNotReused(t *testing.T) {
	rt, load, _, _ := racing(t)
	c := load()
	if err := c.ClaimNew(); err != nil {
		t.Fatal(err)
	}
	rt.up, rt.held = true, true
	refusedAsExisting(t, "the run", c.EnsureRunning(creds.Set{}))
	if boots, stops, _ := rt.count(); boots != 0 || stops != 0 {
		t.Errorf("boots = %d, stops = %d; the sandbox was touched", boots, stops)
	}
}

var _ runtime.Exister = mute{}
