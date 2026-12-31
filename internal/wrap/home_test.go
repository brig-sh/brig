package wrap

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// isolateHome is isolateState with HOME moved too, so the check for a legacy
// ~/brig directory reads a scratch home rather than the real one.
func isolateHome(t *testing.T) (state, home string) {
	t.Helper()
	state = isolateState(t)
	home = t.TempDir()
	t.Setenv("HOME", home)
	return state, home
}

// bootHome does what a run does to the home before the sandbox boots: create
// it, record the session, and leave some guest state in it.
func bootHome(t *testing.T, c *Config) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(c.Workspace, ".local", "bin"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(c.Workspace, ".local", "bin", "claude"),
		[]byte("agent"), 0o755); err != nil {
		t.Fatal(err)
	}
	c.rememberSession()
}

func TestNoWorkspaceGivesAnEphemeralHomeUnderTheStateDir(t *testing.T) {
	state, _ := isolateHome(t)
	for _, name := range []string{"", "refactor"} {
		c := mustLoad(t, Options{Name: name})
		want := filepath.Join(state, "persist", "brig-claude-code")
		if name != "" {
			want += "-" + name
		}
		if c.Workspace != want {
			t.Errorf("--name %q: persist directory %q, want %q", name, c.Workspace, want)
		}
		if c.persistGiven {
			t.Errorf("--name %q: a directory brig chose reads as the caller's", name)
		}
	}
}

// A directory a caller names is the caller's: the host agent keeps its own
// and deletes them itself. BRIG_WORKSPACE named a guest home, and no run
// mounts one, so it is refused and never taken for such a directory.
func TestANamedWorkspaceIsNeverEphemeral(t *testing.T) {
	isolateHome(t)
	ws := t.TempDir()
	c := mustLoad(t, Options{Workspace: ws})
	if !c.persistGiven || c.Workspace != ws {
		t.Errorf("a named directory resolved %q (given %v)", c.Workspace, c.persistGiven)
	}
	c.rememberSession()
	if entry := readSessionIndex()["claude-code"]; entry.Ephemeral || !entry.Persist {
		t.Errorf("recorded %+v, want a persist directory brig does not delete", entry)
	}
	t.Setenv("BRIG_WORKSPACE", ws)
	p, _ := profile.Lookup("claude-code")
	if _, err := Load(p, Options{}, nil); err == nil {
		t.Error("BRIG_WORKSPACE still names a directory")
	}
}

// A session an older release started has an index entry that names the guest
// home it mounted. Nothing mounts that home now, so a flagless verb resolves
// the persist directory, and rm leaves the home where it is and says where.
func TestAnOlderSessionKeepsItsHome(t *testing.T) {
	isolateHome(t)
	legacy := t.TempDir()
	if err := os.WriteFile(filepath.Join(legacy, "notes"), []byte("work"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := map[string]sessionEntry{"claude-code": {Home: legacy, Sandbox: "brig-claude-code"}}
	if err := writeSessionIndex(index); err != nil {
		t.Fatal(err)
	}

	again := mustLoad(t, Options{})
	if again.Workspace == legacy {
		t.Fatalf("resolved the old home %q as the persist directory", legacy)
	}
	again.Runtime = &removingRuntime{}
	if err := again.Remove(); err != nil {
		t.Fatal(err)
	}
	if again.RemovedHome != "" {
		t.Errorf("rm reported deleting %q", again.RemovedHome)
	}
	if again.OldHome != legacy {
		t.Errorf("OldHome = %q, want %q, so rm can say it stays", again.OldHome, legacy)
	}
	if _, err := os.Stat(filepath.Join(legacy, "notes")); err != nil {
		t.Errorf("rm deleted the home of an older session: %v", err)
	}
}

func TestRemoveDeletesAnEphemeralHome(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)

	if got := EphemeralHomeOf(c.VMName); got != c.Workspace {
		t.Fatalf("EphemeralHomeOf = %q, want %q", got, c.Workspace)
	}
	c.Runtime = &removingRuntime{}
	if err := c.Remove(); err != nil {
		t.Fatal(err)
	}
	if c.RemovedHome != c.Workspace {
		t.Errorf("RemovedHome = %q, want %q", c.RemovedHome, c.Workspace)
	}
	if _, err := os.Lstat(c.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the home is still there after rm: %v", err)
	}

	// The same command again starts from an empty home.
	next := mustLoad(t, Options{})
	if _, err := os.Lstat(filepath.Join(next.Workspace, ".local")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a new run found the old guest state: %v", err)
	}
}

func TestRemoveKeepsANamedHome(t *testing.T) {
	isolateHome(t)
	ws := t.TempDir()
	c := mustLoad(t, Options{Workspace: ws})
	bootHome(t, c)

	c.Runtime = &removingRuntime{}
	if err := c.Remove(); err != nil {
		t.Fatal(err)
	}
	if c.RemovedHome != "" {
		t.Errorf("rm reported deleting %q", c.RemovedHome)
	}
	if _, err := os.Stat(filepath.Join(ws, ".local", "bin", "claude")); err != nil {
		t.Errorf("rm deleted a -w home: %v", err)
	}
}

// failingRuntime refuses to remove the sandbox and says it is still there.
type failingRuntime struct{ removingRuntime }

func (r *failingRuntime) Remove(string) error         { return errors.New("busy") }
func (r *failingRuntime) Exists(string) (bool, error) { return true, nil }

// A sandbox the runtime could not remove may still have the home mounted.
func TestRemoveKeepsTheHomeWhenTheSandboxStays(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)

	c.Runtime = &failingRuntime{}
	if err := c.Remove(); err == nil {
		t.Fatal("a failed removal was reported as success")
	}
	if _, err := os.Stat(c.Workspace); err != nil {
		t.Errorf("the home went with a sandbox that is still there: %v", err)
	}
}

// goneRuntime refuses to remove the sandbox and says that it is not there.
type goneRuntime struct{ failingRuntime }

func (r *goneRuntime) Exists(string) (bool, error) { return false, nil }

// A sandbox the runtime could not remove goes on forwarding its ports, so
// their record stays for brig ls. It goes with a sandbox that is gone.
func TestRemoveKeepsThePublicationsWhenTheSandboxStays(t *testing.T) {
	for _, tc := range []struct {
		name string
		rt   runtime.Runtime
		want int
	}{
		{"the sandbox stays", &failingRuntime{}, 1},
		{"the sandbox is gone", &goneRuntime{}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateHome(t)
			c := mustLoad(t, Options{})
			bootHome(t, c)
			port := runtime.Publication{HostPort: 8080, GuestPort: 80}
			if _, err := runtime.RecordPublications(c.VMName, []runtime.Publication{port}); err != nil {
				t.Fatal(err)
			}

			c.Runtime = tc.rt
			if err := c.Remove(); err == nil {
				t.Fatal("a failed removal was reported as success")
			}
			got, err := runtime.Publications(c.VMName)
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != tc.want {
				t.Errorf("publications after the remove = %+v, want %d", got, tc.want)
			}
		})
	}
}

// The guest owns everything inside its home, including symlinks. Deleting the
// home removes a link and leaves its host target alone.
func TestDropEphemeralHomeDoesNotFollowGuestSymlinks(t *testing.T) {
	isolateHome(t)
	outside := t.TempDir()
	victim := filepath.Join(outside, "keep")
	if err := os.WriteFile(victim, []byte("host data"), 0o644); err != nil {
		t.Fatal(err)
	}
	c := mustLoad(t, Options{})
	bootHome(t, c)
	if err := os.Symlink(outside, filepath.Join(c.Workspace, "escape")); err != nil {
		t.Fatal(err)
	}

	if _, err := DropEphemeralHome(c.VMName); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(victim); err != nil {
		t.Errorf("deleting the home followed a guest symlink: %v", err)
	}
}

// Only the sandbox's own child of the persist directory is ever deleted,
// whatever the index says: the delete goes by the sandbox's name, and an
// entry that names another path, or the persist directory itself, moves
// nothing.
func TestDropEphemeralHomeRefusesAPathOutsideHomes(t *testing.T) {
	isolateHome(t)
	for _, home := range []string{t.TempDir(), filepath.Join(os.Getenv("BRIG_STATE_DIR"), "persist"),
		filepath.Join(os.Getenv("BRIG_STATE_DIR"), "homes")} {
		index := map[string]sessionEntry{
			"claude-code": {Home: home, Sandbox: "brig-claude-code", Ephemeral: true},
		}
		if err := writeSessionIndex(index); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(home, 0o755); err != nil {
			t.Fatal(err)
		}
		got, err := DropEphemeralHome("brig-claude-code")
		if err != nil || got != "" {
			t.Errorf("home %q: deleted %q, err %v; want nothing deleted", home, got, err)
		}
		if _, err := os.Stat(home); err != nil {
			t.Errorf("home %q was deleted: %v", home, err)
		}
	}
}

func TestEphemeralNoticeOnceAndOnlyForBrigHomes(t *testing.T) {
	_, home := isolateHome(t)
	var errOut bytes.Buffer

	c := mustLoad(t, Options{})
	c.Err, c.Verbosity = &errOut, Normal
	c.ephemeralNotice()
	for _, want := range []string{"is in the sandbox, and goes when it stops",
		"brig rm claude-code", "~/.claude/sessions"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("the notice of a new session does not say %q:\n%s", want, errOut.String())
		}
	}

	errOut.Reset()
	bootHome(t, c)
	c.ephemeralNotice()
	if errOut.Len() != 0 {
		t.Errorf("an existing home repeated the notice:\n%s", errOut.String())
	}

	// A caller that names the directory has made it, as the host agent does,
	// so its runs read as later runs of a session and say nothing.
	errOut.Reset()
	mine := filepath.Join(home, "mine")
	if err := os.MkdirAll(mine, 0o700); err != nil {
		t.Fatal(err)
	}
	named := mustLoad(t, Options{Workspace: mine})
	named.Err, named.Verbosity = &errOut, Normal
	named.ephemeralNotice()
	if errOut.Len() != 0 {
		t.Errorf("a directory the caller made got the notice:\n%s", errOut.String())
	}
}

// listingRuntime is removingRuntime with a fixed instance list, for the
// checks that ask the runtime whether a sandbox exists.
type listingRuntime struct {
	removingRuntime
	names []string
}

func (r *listingRuntime) List() ([]runtime.Instance, error) {
	list := make([]runtime.Instance, 0, len(r.names))
	for _, n := range r.names {
		list = append(list, runtime.Instance{Name: n, State: "stopped"})
	}
	return list, nil
}

func (r *listingRuntime) Exists(name string) (bool, error) {
	for _, n := range r.names {
		if n == name {
			return true, nil
		}
	}
	return false, nil
}

// partialRuntime lists no stopped sandboxes and has no Exists, so it cannot
// say that a missing sandbox is gone.
type partialRuntime struct{ removingRuntime }

func (r *partialRuntime) List() ([]runtime.Instance, error) { return nil, nil }

// A stopped sandbox is missing from a running-only listing. The reap must not
// take that for a removed sandbox.
func TestAPartialListingReapsNothing(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)
	ForgetSandbox(c.VMName)

	next := mustLoad(t, Options{})
	next.Runtime = &partialRuntime{}
	next.reapOrphanHome()
	if _, err := os.Stat(filepath.Join(next.Workspace, ".local", "bin", "claude")); err != nil {
		t.Errorf("a running-only listing reaped the home: %v", err)
	}
}

// A directory the caller named is the caller's, even inside the persist
// directory.
func TestANamedHomeIsNeverReaped(t *testing.T) {
	state, _ := isolateHome(t)
	home := filepath.Join(state, "persist", "brig-mine")
	c := mustLoad(t, Options{Workspace: home})
	bootHome(t, c)
	ForgetSandbox(c.VMName)

	next := mustLoad(t, Options{Workspace: home})
	next.Runtime = &listingRuntime{}
	next.reapOrphanHome()
	if _, err := os.Stat(filepath.Join(home, ".local", "bin", "claude")); err != nil {
		t.Errorf("a directory the caller named was reaped: %v", err)
	}
}

// The default guest home of an older release, <state>/homes/<sandbox>, is
// not the persist directory. brig reports it and never deletes it, whatever
// flag its entry carries.
func TestANonEphemeralEntryInsideHomesIsKept(t *testing.T) {
	state, _ := isolateHome(t)
	home := filepath.Join(state, "homes", "brig-claude-code")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	index := map[string]sessionEntry{
		"claude-code": {Home: home, Sandbox: "brig-claude-code"},
	}
	if err := writeSessionIndex(index); err != nil {
		t.Fatal(err)
	}
	for _, ephemeral := range []bool{false, true} {
		index["claude-code"] = sessionEntry{Home: home, Sandbox: "brig-claude-code", Ephemeral: ephemeral}
		if err := writeSessionIndex(index); err != nil {
			t.Fatal(err)
		}
		if got := EphemeralHomeOf("brig-claude-code"); got != "" {
			t.Errorf("ephemeral %v: EphemeralHomeOf = %q for an old home", ephemeral, got)
		}
		if got := OldHomeOf("brig-claude-code"); got != home {
			t.Errorf("ephemeral %v: OldHomeOf = %q, want %q", ephemeral, got, home)
		}
		if got, err := DropEphemeralHome("brig-claude-code"); got != "" || err != nil {
			t.Errorf("ephemeral %v: deleted %q, err %v", ephemeral, got, err)
		}
		if _, err := os.Stat(home); err != nil {
			t.Errorf("ephemeral %v: an old home was deleted: %v", ephemeral, err)
		}
	}
}

// rm --dry-run must not announce a home that was never created.
func TestEphemeralHomeOfIgnoresAMissingHome(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	c.rememberSession()
	if got := EphemeralHomeOf(c.VMName); got != "" {
		t.Errorf("EphemeralHomeOf = %q for a home that does not exist", got)
	}
}

// A guest leaves read-only trees behind, e.g. a Go module cache.
func TestRemoveDeletesAReadOnlyTree(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)
	ro := filepath.Join(c.Workspace, "go", "pkg", "mod", "x@v1")
	if err := os.MkdirAll(ro, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(ro, "f.go"), []byte("x"), 0o444); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{ro, filepath.Dir(ro)} {
		if err := os.Chmod(d, 0o555); err != nil {
			t.Fatal(err)
		}
	}

	c.Runtime = &removingRuntime{}
	if err := c.Remove(); err != nil || c.HomeErr != nil {
		t.Fatalf("remove: %v, home: %v", err, c.HomeErr)
	}
	if _, err := os.Lstat(c.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a read-only tree kept the home: %v", err)
	}
}

// Two sandbox names for one session get two homes, so removing one never
// deletes the home the other is running on.
func TestBrigNameGetsAHomeOfItsOwn(t *testing.T) {
	isolateHome(t)
	first := mustLoad(t, Options{})
	t.Setenv("BRIG_NAME", "brig-alt")
	second := mustLoad(t, Options{})
	if first.Workspace == second.Workspace {
		t.Errorf("both sandboxes share the home %s", first.Workspace)
	}
}

// A home no session owns, whose sandbox the runtime no longer has, is wiped
// before the next run boots on it.
func TestAnOrphanHomeIsReapedBeforeBoot(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)
	ForgetSandbox(c.VMName) // what `brig ls` does after an outside removal

	next := mustLoad(t, Options{})
	next.Runtime = &listingRuntime{}
	next.reapOrphanHome()
	if _, err := os.Lstat(next.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the orphaned home survived: %v", err)
	}
}

// A stopped sandbox whose index entry was lost still owns its home.
func TestAHomeWithALiveSandboxIsNotReaped(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)
	ForgetSandbox(c.VMName)

	next := mustLoad(t, Options{})
	next.Runtime = &listingRuntime{names: []string{next.VMName}}
	next.reapOrphanHome()
	if _, err := os.Stat(filepath.Join(next.Workspace, ".local", "bin", "claude")); err != nil {
		t.Errorf("the home of a live sandbox was reaped: %v", err)
	}
	// A runtime that cannot be asked deletes nothing either.
	next.Runtime = nil
	next.reapOrphanHome()
	if _, err := os.Stat(next.Workspace); err != nil {
		t.Errorf("the home was reaped with no runtime to ask: %v", err)
	}
}

func TestARelativeStateDirStillDeletes(t *testing.T) {
	isolateHome(t)
	t.Chdir(t.TempDir())
	t.Setenv("BRIG_STATE_DIR", "rel-state")
	c := mustLoad(t, Options{})
	bootHome(t, c)
	c.Runtime = &removingRuntime{}
	if err := c.Remove(); err != nil || c.HomeErr != nil {
		t.Fatalf("remove: %v, home: %v", err, c.HomeErr)
	}
	if c.RemovedHome == "" {
		t.Error("a relative BRIG_STATE_DIR kept the home")
	}
}

// A directory the caller named is the caller's, even inside brig's persist
// directory, so rm keeps it.
func TestANamedHomeInsideHomesDirIsKept(t *testing.T) {
	state, _ := isolateHome(t)
	home := filepath.Join(state, "persist", "brig-x")
	c := mustLoad(t, Options{Workspace: home})
	if !c.persistGiven {
		t.Error("a named directory inside the persist directory reads as brig's own")
	}
	bootHome(t, c)
	c.Runtime = &removingRuntime{}
	if err := c.Remove(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".local", "bin", "claude")); err != nil {
		t.Errorf("rm deleted a named directory inside the persist directory: %v", err)
	}
}

// bootFailRuntime refuses every boot, the way hull does when it cannot create
// its store, and says whether a sandbox of the name exists.
type bootFailRuntime struct {
	livenessRuntime
	exists bool
}

func (r *bootFailRuntime) Run(runtime.RunSpec) error {
	r.boots++
	return errors.New("create store mountpoint: mkdir /root: read-only file system")
}

func (r *bootFailRuntime) Exists(string) (bool, error) { return r.exists, nil }

// failBoot runs c up to a boot the runtime refuses.
func failBoot(t *testing.T, c *Config, rt runtime.Runtime) {
	t.Helper()
	c.Runtime, c.Verify = rt, verify.Off
	c.Err, c.Verbosity = &bytes.Buffer{}, Normal
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("the runtime refused the boot and EnsureRunning did not")
	}
}

// A first boot that fails leaves no sandbox and records no session, so neither
// `brig rm` nor `rm --all` finds anything to remove. The home brig created
// for it goes with the failure, and the next run has nothing to reap.
func TestAFailedFirstBootDeletesTheHomeItCreated(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	if _, err := os.Lstat(c.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the home exists before the first run: %v", err)
	}
	rt := &bootFailRuntime{}
	failBoot(t, c, rt)
	if rt.boots != 1 {
		t.Fatalf("booted %d times, want 1", rt.boots)
	}
	if _, err := os.Lstat(c.Workspace); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed first boot left its home behind: %v", err)
	}

	var errOut bytes.Buffer
	next := mustLoad(t, Options{})
	next.Runtime, next.Err, next.Verbosity = &listingRuntime{}, &errOut, Normal
	next.reapOrphanHome()
	if errOut.Len() != 0 {
		t.Errorf("the next run reaped a home: %s", errOut.String())
	}
}

// The failure path deletes only a directory brig created. One the caller
// named is the caller's even when this run created it, and even inside the
// persist directory.
func TestAFailedBootNeverDeletesANamedHome(t *testing.T) {
	state, _ := isolateHome(t)
	for _, tc := range []struct {
		name string
		home string
	}{
		{"named, new", filepath.Join(t.TempDir(), "mine")},
		{"named, in the persist dir", filepath.Join(state, "persist", "brig-claude-code")},
	} {
		c := mustLoad(t, Options{Workspace: tc.home})
		if c.Workspace != tc.home || !c.persistGiven {
			t.Fatalf("%s: resolved %q (given %v)", tc.name, c.Workspace, c.persistGiven)
		}
		failBoot(t, c, &bootFailRuntime{})
		if _, err := os.Stat(filepath.Join(tc.home, markerFile)); err != nil {
			t.Errorf("%s: a failed boot deleted the named directory: %v", tc.name, err)
		}
	}
}

// A later boot of a session that booted before is not a first boot. Its home
// holds the guest's state, and a failure keeps it for the next run.
func TestAFailedBootKeepsTheHomeOfAnEarlierBoot(t *testing.T) {
	isolateHome(t)
	c := mustLoad(t, Options{})
	bootHome(t, c)

	next := mustLoad(t, Options{})
	failBoot(t, next, &bootFailRuntime{})
	if _, err := os.Stat(filepath.Join(next.Workspace, ".local", "bin", "claude")); err != nil {
		t.Errorf("a failed boot deleted the home of an earlier boot: %v", err)
	}
}

// A runtime that holds a sandbox of the name, or cannot say whether it does,
// may have the home mounted, so a failure keeps it.
func TestAFailedBootKeepsAHomeTheRuntimeMayHold(t *testing.T) {
	for name, rt := range map[string]runtime.Runtime{
		"a sandbox exists": &bootFailRuntime{exists: true},
		"cannot say":       &livenessRuntime{runningErr: errors.New("cannot connect")},
	} {
		isolateHome(t)
		c := mustLoad(t, Options{})
		failBoot(t, c, rt)
		if _, err := os.Stat(filepath.Join(c.Workspace, markerFile)); err != nil {
			t.Errorf("%s: the home went: %v", name, err)
		}
	}
}

// Off a terminal every line of a block carries brig's prefix, so a line
// copied out of a log, or handed to brigd's client, still says whose it is.
func TestWarnBlockOffATerminalPrefixesEveryLine(t *testing.T) {
	var errOut bytes.Buffer
	c := &Config{Err: &errOut, Verbosity: Normal}
	c.warnf("%s", "heading\n  ○ a row")
	c.warnf("%s", "another\n  → a command")
	want := "brig: heading\nbrig:   ○ a row\nbrig: another\nbrig:   → a command\n"
	if errOut.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", errOut.String(), want)
	}
}
