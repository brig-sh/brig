package wrap

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// lockedStore is one of the stores that several brig processes change, driven
// through the functions brig itself changes it with.
type lockedStore struct {
	name string
	// add records the sandbox and returns what brig warned about.
	add func(sandbox string) string
	// remove drops the sandbox.
	remove func(sandbox string)
	// has reports whether the store holds the sandbox.
	has func(sandbox string) bool
	// damaged is a whole file that does not parse as this store.
	damaged string
}

// lockedStores are the session index, the git watch index and the slug claims. dir is the
// project every look is taken in. It has no .git, so a look costs no git.
func lockedStores(dir string) []lockedStore {
	return []lockedStore{
		{
			name: sessionIndexName,
			add: func(sandbox string) string {
				var errOut bytes.Buffer
				c := &Config{Err: &errOut, Verbosity: Normal, VMName: sandbox, Slug: sandbox,
					Profile: profile.Profile{Name: "x"}, Workspace: "/homes/" + sandbox}
				c.rememberSession()
				return errOut.String()
			},
			remove:  func(sandbox string) { _, _ = ForgetSandbox(sandbox) },
			has:     func(sandbox string) bool { return WorkspaceOfSandbox(sandbox) != "" },
			damaged: `{"x@other": {"home": "/homes/other", "sandbox": "other"}`,
		},
		{
			name: gitWatchIndexName,
			add: func(sandbox string) string {
				var errOut bytes.Buffer
				c := &Config{Err: &errOut, Verbosity: Normal, VMName: sandbox, Project: dir}
				c.CheckProjectGit()
				return errOut.String()
			},
			remove: func(sandbox string) { _, _ = ForgetSandbox(sandbox) },
			has: func(sandbox string) bool {
				_, ok := readIndex[gitWatchEntry](gitWatchIndexName)[sandbox]
				return ok
			},
			damaged: `{"other": {"project": "/p", "files": {}}`,
		},
		{
			name: slugClaimIndexName,
			add: func(sandbox string) string {
				var errOut bytes.Buffer
				c := &Config{Err: &errOut, Verbosity: Normal, VMName: sandbox, Slug: sandbox, RawName: sandbox}
				if err := c.claimSlug(); err != nil {
					return err.Error()
				}
				return errOut.String()
			},
			remove: ForgetSlugClaim,
			has: func(sandbox string) bool {
				return readIndex[string](slugClaimIndexName)[sandbox] != ""
			},
			damaged: `{"other": "other"`,
		},
	}
}

// The environment that makes TestStoreLockHelper a writer in a process of its
// own: the store, the writer's number, the project, and the file it waits for.
const (
	storeHelperStore   = "BRIG_TEST_STORE"
	storeHelperWriter  = "BRIG_TEST_WRITER"
	storeHelperProject = "BRIG_TEST_PROJECT"
	storeHelperStart   = "BRIG_TEST_START"
)

// storeWriterTurns is how many sandboxes each writer adds, and removes.
const storeWriterTurns = 5

func addedName(writer string, turn int) string { return fmt.Sprintf("brig-new-%s-%d", writer, turn) }
func goneName(writer string, turn int) string  { return fmt.Sprintf("brig-gone-%s-%d", writer, turn) }

// writeStore is one writer: it adds sandboxes of its own and removes others
// that were there, a turn at a time.
func writeStore(s lockedStore, writer string) error {
	for turn := 0; turn < storeWriterTurns; turn++ {
		if said := s.add(addedName(writer, turn)); said != "" {
			return fmt.Errorf("adding said: %s", said)
		}
		s.remove(goneName(writer, turn))
	}
	return nil
}

// seedStore adds what the writers remove, and one entry none of them touches.
func seedStore(t *testing.T, s lockedStore, writers int) {
	t.Helper()
	s.add("brig-bystander")
	for w := 0; w < writers; w++ {
		for turn := 0; turn < storeWriterTurns; turn++ {
			name := goneName(fmt.Sprint(w), turn)
			if s.add(name); !s.has(name) {
				t.Fatalf("%s was not seeded", name)
			}
		}
	}
}

// checkStore fails for each entry lost and each removed one that came back.
func checkStore(t *testing.T, s lockedStore, writers int) {
	t.Helper()
	if !s.has("brig-bystander") {
		t.Error("the entry no writer touched was lost")
	}
	for w := 0; w < writers; w++ {
		for turn := 0; turn < storeWriterTurns; turn++ {
			if name := addedName(fmt.Sprint(w), turn); !s.has(name) {
				t.Errorf("%s was added and is lost", name)
			}
			if name := goneName(fmt.Sprint(w), turn); s.has(name) {
				t.Errorf("%s was removed and came back", name)
			}
		}
	}
}

// Each change reads the whole file and writes it back. Without a lock, two
// that both read first lose one of the changes.
func TestConcurrentGoroutinesKeepEveryStoreChange(t *testing.T) {
	const writers = 20
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			isolateState(t)
			seedStore(t, s, writers)
			start := make(chan struct{})
			var wg sync.WaitGroup
			for w := 0; w < writers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					<-start
					if err := writeStore(s, fmt.Sprint(w)); err != nil {
						t.Errorf("writer %d: %v", w, err)
					}
				}()
			}
			close(start)
			wg.Wait()
			checkStore(t, s, writers)
		})
	}
}

// The writers brig has are processes, so the lock has to hold between them and
// not only inside one.
func TestConcurrentProcessesKeepEveryStoreChange(t *testing.T) {
	const writers = 8
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	for _, s := range lockedStores(project) {
		t.Run(s.name, func(t *testing.T) {
			isolateState(t)
			seedStore(t, s, writers)
			start := filepath.Join(t.TempDir(), "start")
			var outs [writers]bytes.Buffer
			var cmds [writers]*exec.Cmd
			for w := range cmds {
				cmd := exec.Command(self, "-test.run=^TestStoreLockHelper$", "-test.count=1")
				cmd.Env = append(os.Environ(), storeHelperStore+"="+s.name,
					storeHelperWriter+"="+fmt.Sprint(w), storeHelperProject+"="+project, storeHelperStart+"="+start)
				cmd.Stdout, cmd.Stderr = &outs[w], &outs[w]
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				cmds[w] = cmd
			}
			// Each writer says that it is ready, so that they all write at once
			// and not one after the other as they start.
			ready := time.Now().Add(time.Minute)
			for w := range cmds {
				for {
					if _, err := os.Stat(start + "-" + fmt.Sprint(w)); err == nil {
						break
					}
					if time.Now().After(ready) {
						t.Errorf("writer %d did not start", w)
						break
					}
					time.Sleep(time.Millisecond)
				}
			}
			writeFileT(t, start, "", 0o600)
			for w, cmd := range cmds {
				if err := cmd.Wait(); err != nil {
					t.Errorf("writer %d: %v\n%s", w, err, outs[w].String())
				}
			}
			checkStore(t, s, writers)
		})
	}
}

// TestStoreLockHelper is the writer TestConcurrentProcessesKeepEveryStoreChange
// runs in a process of its own. It is no case by itself.
func TestStoreLockHelper(t *testing.T) {
	name := os.Getenv(storeHelperStore)
	if name == "" {
		t.Skip("a writer of TestConcurrentProcessesKeepEveryStoreChange")
	}
	writer, start := os.Getenv(storeHelperWriter), os.Getenv(storeHelperStart)
	writeFileT(t, start+"-"+writer, "", 0o600)
	for end := time.Now().Add(time.Minute); ; time.Sleep(time.Millisecond) {
		if _, err := os.Stat(start); err == nil {
			break
		}
		if time.Now().After(end) {
			t.Fatal("was not told to start")
		}
	}
	for _, s := range lockedStores(os.Getenv(storeHelperProject)) {
		if s.name == name {
			if err := writeStore(s, writer); err != nil {
				t.Fatal(err)
			}
			return
		}
	}
	t.Fatalf("no store %q", name)
}

// movedAside is every file a damaged store was moved to, in name order.
func movedAside(t *testing.T, path string) []string {
	t.Helper()
	found, err := filepath.Glob(path + ".damaged-*")
	if err != nil {
		t.Fatal(err)
	}
	return found
}

// wantBytes fails when the file at path does not hold content.
func wantBytes(t *testing.T, path, content string) {
	t.Helper()
	got, err := os.ReadFile(path)
	if err != nil {
		t.Error(err)
		return
	}
	if string(got) != content {
		t.Errorf("%s held %q and now holds %q", path, content, got)
	}
}

// skipIfRoot skips a case that needs a file or directory mode to refuse
// this user, which it does not for root.
func skipIfRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() == 0 {
		t.Skip("a mode refuses nothing to root")
	}
}

// A damaged store left in place is never written again: no session is
// recorded, and every run restarts its sandbox. So the next change moves it
// aside, whole, says where, and records itself in a new one.
func TestADamagedStoreIsMovedAside(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		shape := `{"brig-gone": "Gone"}`
		if s.name == slugClaimIndexName {
			// That is the shape of the claims themselves.
			shape = `{"brig-gone": {"home": "/homes/gone"}}`
		}
		for kind, content := range map[string]string{
			"cut short": s.damaged, "another shape": shape, "a list": `[]`,
		} {
			t.Run(s.name+"/"+kind, func(t *testing.T) {
				path := filepath.Join(isolateState(t), s.name)
				writeFileT(t, path, content, 0o600)
				said := s.add("brig-new")
				aside := movedAside(t, path)
				if len(aside) != 1 {
					t.Fatalf("the damaged file was moved to %q, want one file", aside)
				}
				wantBytes(t, aside[0], content)
				if strings.ContainsAny(filepath.Base(aside[0]), ": ") {
					t.Errorf("%s has a colon or a space in its name", aside[0])
				}
				if strings.Count(said, aside[0]) != 1 {
					t.Errorf("the change said %q, want %s named once", said, aside[0])
				}
				if !s.has("brig-new") {
					t.Error("the change was not recorded in the new file")
				}
				if said := s.add("brig-next"); said != "" {
					t.Errorf("the change after that one said %q", said)
				}
				if got := movedAside(t, path); len(got) != 1 || !s.has("brig-new") || !s.has("brig-next") {
					t.Errorf("after a second change the moved files are %q, want one, and both entries", got)
				}
			})
		}
	}
}

// bareProfile is p with no volumes and no secret files, which a run would ask
// the guest about and this machine cannot answer for it.
func bareProfile(p profile.Profile) profile.Profile {
	return profile.Profile{Name: p.Name, Image: p.Image, GuestHome: p.GuestHome, Mem: p.Mem, CPUs: p.CPUs}
}

// The same through a run. The second run finds the session the first one
// recorded, so it attaches to the sandbox and has nothing to say about it.
func TestARunOverADamagedSessionIndexIsRecorded(t *testing.T) {
	state, _ := isolateHome(t)
	path := filepath.Join(state, sessionIndexName)
	home := t.TempDir()
	rt := &livenessRuntime{workspace: home}
	run := func(o Options) string {
		t.Helper()
		var errOut bytes.Buffer
		c := mustLoad(t, o)
		c.Runtime, c.Verify, c.Err = rt, verify.Off, &errOut
		c.Profile = bareProfile(c.Profile)
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatal(err)
		}
		return errOut.String()
	}
	const damaged = `{"claude-code": {"home": "/homes/x"`
	writeFileT(t, path, damaged, 0o600)

	said := run(Options{Workspace: home})
	rt.running = true
	aside := movedAside(t, path)
	if len(aside) != 1 || strings.Count(said, aside[0]) != 1 {
		t.Fatalf("the damaged index was moved to %q, and the run said:\n%s", aside, said)
	}
	wantBytes(t, aside[0], damaged)
	// A boot removes what an earlier sandbox of the name left.
	removes := rt.removes
	// This run names no home, so only the index can tell it which one.
	if said := run(Options{}); strings.Contains(said, sessionIndexName) {
		t.Errorf("the second run warned again:\n%s", said)
	}
	if rt.boots != 1 || rt.stops != 0 || rt.removes != removes {
		t.Errorf("%d boots, %d stops, %d removes after the first run, want the second one to attach",
			rt.boots, rt.stops, rt.removes-removes)
	}
	if got := movedAside(t, path); len(got) != 1 {
		t.Errorf("the moved files are %q after the second run, want one", got)
	}
}

// Two writers that both read the damaged file before either took the lock.
// Only the first finds it damaged once it holds the lock, and the second has
// to keep what the first wrote.
func TestTwoWritersMoveADamagedStoreAsideOnce(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			path := filepath.Join(isolateState(t), s.name)
			writeFileT(t, path, s.damaged, 0o600)
			var both sync.WaitGroup
			both.Add(2)
			saved := beforeStoreLock
			t.Cleanup(func() { beforeStoreLock = saved })
			beforeStoreLock = func() {
				both.Done()
				both.Wait()
			}
			var said [2]string
			var done sync.WaitGroup
			for i := range said {
				done.Add(1)
				go func() {
					defer done.Done()
					said[i] = s.add(fmt.Sprintf("brig-new-%d", i))
				}()
			}
			done.Wait()
			aside := movedAside(t, path)
			if len(aside) != 1 {
				t.Fatalf("the damaged file was moved to %q, want one file", aside)
			}
			wantBytes(t, aside[0], s.damaged)
			if got := strings.Count(said[0]+said[1], aside[0]); got != 1 {
				t.Errorf("the move was said %d times, want once: %q", got, said)
			}
			if !s.has("brig-new-0") || !s.has("brig-new-1") {
				got, _ := os.ReadFile(path)
				t.Errorf("a change was lost, the store holds:\n%s", got)
			}
		})
	}
}

// A file moved aside earlier is somebody's only copy, so a later one takes
// another name.
func TestAMovedAsideStoreReplacesNoOther(t *testing.T) {
	saved := storeClock
	t.Cleanup(func() { storeClock = saved })
	storeClock = func() time.Time {
		return time.Date(2026, 3, 4, 5, 6, 7, 0, time.FixedZone("", 2*60*60))
	}
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			path := filepath.Join(isolateState(t), s.name)
			first := path + ".damaged-20260304T030607Z"
			for i, name := range []string{first, first + "-2", first + "-3"} {
				content := fmt.Sprintf("{damaged %d", i)
				writeFileT(t, path, content, 0o600)
				if said := s.add("brig-new"); !strings.Contains(said, name) {
					t.Errorf("the change said %q, want %s", said, name)
				}
				if got := movedAside(t, path); len(got) != i+1 {
					t.Errorf("the moved files are %q, want %d", got, i+1)
				}
				wantBytes(t, name, content)
			}
			wantBytes(t, first, "{damaged 0")
		})
	}
}

// A file brig could not read is not known to be damaged, so it stays.
func TestAnUnreadableStoreKeepsItsBytes(t *testing.T) {
	skipIfRoot(t)
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			path := filepath.Join(isolateState(t), s.name)
			writeFileT(t, path, s.damaged, 0o000)
			said := s.add("brig-new")
			s.remove("other")
			PruneSessions(nil)
			if err := os.Chmod(path, 0o600); err != nil {
				t.Fatal(err)
			}
			wantBytes(t, path, s.damaged)
			if got := movedAside(t, path); len(got) != 0 {
				t.Errorf("the unreadable file was moved to %q", got)
			}
			if !strings.Contains(said, "could not record") || !strings.Contains(said, path) {
				t.Errorf("the change that was not made said %q, want that it was not recorded, and the file", said)
			}
		})
	}
}

// Something that is no file at all cannot be read as one, and stays too.
func TestAStoreThatIsADirectoryIsNotMoved(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			path := filepath.Join(isolateState(t), s.name)
			if err := os.Mkdir(path, 0o700); err != nil {
				t.Fatal(err)
			}
			if said := s.add("brig-new"); !strings.Contains(said, "could not record") {
				t.Errorf("the change that was not made said %q", said)
			}
			if info, err := os.Lstat(path); err != nil || !info.IsDir() || len(movedAside(t, path)) != 0 {
				t.Errorf("the directory did not stay: %v, %v", info, err)
			}
		})
	}
}

// A damaged file that cannot be moved is left as it is, and the change fails.
// Going on would write over the bytes the move was to keep.
func TestADamagedStoreThatCannotBeMovedKeepsItsBytes(t *testing.T) {
	skipIfRoot(t)
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			dir := isolateState(t)
			path := filepath.Join(dir, s.name)
			writeFileT(t, path, s.damaged, 0o600)
			// There already, so that the lock can be taken in a directory where
			// nothing can be created or renamed.
			writeFileT(t, path+".lock", "", 0o600)
			if err := os.Chmod(dir, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
			said := s.add("brig-new")
			wantBytes(t, path, s.damaged)
			if got := movedAside(t, path); len(got) != 0 {
				t.Errorf("the move failed and left %q", got)
			}
			if !strings.Contains(said, "could not record") || !strings.Contains(said, "could not move it aside") {
				t.Errorf("the change that was not made said %q, want that the move failed", said)
			}
		})
	}
}

// A read holds no lock, so another brig can be writing. It takes a damaged file
// for an empty one and leaves it, and so does a command with nothing to drop.
func TestAReadLeavesADamagedStoreInPlace(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			path := filepath.Join(isolateState(t), s.name)
			writeFileT(t, path, s.damaged, 0o600)
			if s.has("other") {
				t.Error("a damaged file was read as holding an entry")
			}
			SessionRefs()
			s.remove("other")
			PruneSessions(nil)
			wantBytes(t, path, s.damaged)
			if got := movedAside(t, path); len(got) != 0 {
				t.Errorf("a command that changes nothing moved the file to %q", got)
			}
		})
	}
}

// An older release kept the slug claims under the name sessions.json. They do
// not parse as sessions, and are no damaged index: the run migrates them
// before it records its session, and nothing is left to move aside.
func TestOldClaimsAreMigratedAndNotMovedAside(t *testing.T) {
	state, _ := isolateHome(t)
	path := filepath.Join(state, sessionIndexName)
	writeFileT(t, path, `{"brig-claude-code-acme": "Acme"}`, 0o600)
	home := t.TempDir()
	var errOut bytes.Buffer
	c := mustLoad(t, Options{Workspace: home})
	c.Runtime, c.Verify, c.Err = &livenessRuntime{workspace: home}, verify.Off, &errOut
	c.Profile = bareProfile(c.Profile)
	// What a command does ahead of the run.
	PruneSessions(nil)
	c.CheckProjectGit()
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatal(err)
	}
	if got := readIndex[string](slugClaimIndexName)["brig-claude-code-acme"]; got != "Acme" {
		t.Errorf("the old claim was carried over as %q", got)
	}
	if got := movedAside(t, path); len(got) != 0 || strings.Contains(errOut.String(), sessionIndexName) {
		t.Errorf("the old claims were moved to %q, and the run said:\n%s", got, errOut.String())
	}
	if got := WorkspaceOfSandbox(c.VMName); got != home {
		t.Errorf("the session is recorded with the home %q, want %q", got, home)
	}
}

// A file that is not there is an empty store. So is one of no bytes, and one
// that holds null: there is nothing in either to keep.
func TestAMissingStoreIsAnEmptyOne(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		for _, kind := range []string{"missing", "empty", "null"} {
			t.Run(s.name+"/"+kind, func(t *testing.T) {
				path := filepath.Join(isolateState(t), s.name)
				if kind != "missing" {
					writeFileT(t, path, map[string]string{"empty": "", "null": "null"}[kind], 0o600)
				}
				if said := s.add("brig-new"); said != "" || !s.has("brig-new") {
					t.Errorf("the first change was not recorded: %s", said)
				}
				if got := movedAside(t, path); len(got) != 0 {
					t.Errorf("an empty store was moved to %q", got)
				}
			})
		}
	}
}

// A change waits for the holder of the lock, and goes on once it is released.
// It reads after the wait, so what the holder wrote is still there.
func TestAStoreChangeWaitsForTheLock(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		for _, change := range []string{"add", "remove"} {
			t.Run(s.name+"/"+change, func(t *testing.T) {
				path := filepath.Join(isolateState(t), s.name)
				s.add("brig-gone")
				s.add("brig-bystander")
				unlock, err := runtime.LockBeside(path)
				if err != nil {
					t.Fatal(err)
				}
				release := sync.OnceFunc(unlock)
				defer release()
				before, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					if change == "add" {
						s.add("brig-new")
					} else {
						s.remove("brig-gone")
					}
				}()
				select {
				case <-done:
					t.Error("the change did not wait for the lock")
				case <-time.After(200 * time.Millisecond):
				}
				if got, _ := os.ReadFile(path); !bytes.Equal(got, before) {
					t.Errorf("the store changed while another held its lock:\n%s", got)
				}
				release()
				select {
				case <-done:
				case <-time.After(30 * time.Second):
					t.Fatal("the change did not go on once the lock was released")
				}
				if !s.has("brig-bystander") || (change == "add") != s.has("brig-new") || (change == "remove") == s.has("brig-gone") {
					got, _ := os.ReadFile(path)
					t.Errorf("after the %s the store holds:\n%s", change, got)
				}
			})
		}
	}
}

// onceBeforeStoreLock runs f the first time a change is about to take the lock
// of a store, which is after every read made without it.
func onceBeforeStoreLock(t *testing.T, f func()) {
	t.Helper()
	saved := beforeStoreLock
	t.Cleanup(func() { beforeStoreLock = saved })
	beforeStoreLock = func() {
		beforeStoreLock = saved
		f()
	}
}

// A session recorded while a prune is on its way to the lock is not one the
// prune looked at, and its sandbox can be newer than the runtime's list.
func TestAPruneKeepsASessionAddedBesideIt(t *testing.T) {
	isolateState(t)
	s := lockedStores("")[0]
	s.add("brig-live")
	s.add("brig-gone")
	s.add("brig-moved")
	onceBeforeStoreLock(t, func() {
		s.add("brig-new")
		// Recorded again on another home, so the sandbox was booted again.
		c := &Config{Err: &bytes.Buffer{}, VMName: "brig-moved", Slug: "brig-moved",
			Profile: profile.Profile{Name: "x"}, Workspace: "/homes/elsewhere"}
		c.rememberSession()
	})
	PruneSessions([]string{"brig-live"})
	for name, want := range map[string]bool{"brig-live": true, "brig-gone": false, "brig-new": true, "brig-moved": true} {
		if got := s.has(name); got != want {
			t.Errorf("after the prune the index holds %s: %v, want %v", name, got, want)
		}
	}
}

// Two first commands of a sandbox look at its project at once, and the guest
// plants a hook between the looks. The later look was compared with nothing, so
// written over the earlier one it would hide the hook from every command after.
func TestALookDoesNotReplaceOneItWasNotComparedWith(t *testing.T) {
	isolateState(t)
	project := gitProject(t)
	hook := filepath.Join(project, ".git", "hooks", "post-checkout")
	first, _ := watchConfig(project)
	second, _ := watchConfig(project)
	onceBeforeStoreLock(t, func() {
		if err := os.Remove(hook); err != nil {
			t.Fatal(err)
		}
		first.CheckProjectGit()
		writeFileT(t, hook, "#!/bin/sh\n", 0o755)
	})
	writeFileT(t, hook, "#!/bin/sh\n", 0o755)
	second.CheckProjectGit()

	next, errOut := watchConfig(project)
	next.CheckProjectGit()
	if !strings.Contains(errOut.String(), "added .git/hooks/post-checkout") {
		t.Errorf("the planted hook is not named:\n%s", errOut)
	}
}

// A command that finds its project gone drops the look it read, and not one
// another command has recorded since in a project that is there.
func TestDroppingTheLookAtAGoneProjectKeepsANewerLook(t *testing.T) {
	isolateState(t)
	gone := filepath.Join(t.TempDir(), "proj")
	if err := os.Mkdir(gone, 0o755); err != nil {
		t.Fatal(err)
	}
	c, _ := watchConfig(gone)
	c.CheckProjectGit()
	if err := os.Remove(gone); err != nil {
		t.Fatal(err)
	}
	there := gitProject(t)
	onceBeforeStoreLock(t, func() {
		moved, _ := watchConfig(there)
		moved.CheckProjectGit()
	})
	c.CheckProjectGit()
	if got := readIndex[gitWatchEntry](gitWatchIndexName)[c.VMName].Project; got != there {
		t.Errorf("the look is at %q, want the one just recorded at %s", got, there)
	}
}

// writeSessionIndex replaces the session index with no lock, for a case that
// starts from an index of its own. brig changes it with updateSessionIndex.
func writeSessionIndex(index map[string]sessionEntry) error {
	return writeIndex(sessionIndexName, index)
}
