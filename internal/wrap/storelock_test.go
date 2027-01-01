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

	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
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

// lockedStores are the session index and the git watch index. dir is the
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

// A file that is there and does not read as the store is not an empty store.
// Written back with one change, it would lose every other entry.
func TestADamagedStoreKeepsItsBytes(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		unreadable := `{"brig-gone": {}}`
		for kind, content := range map[string]string{
			"cut short": s.damaged, "empty": "", "another shape": `{"brig-gone": "Gone"}`, "unreadable": unreadable,
		} {
			t.Run(s.name+"/"+kind, func(t *testing.T) {
				path := filepath.Join(isolateState(t), s.name)
				writeFileT(t, path, content, 0o600)
				if kind == "unreadable" {
					if err := os.Chmod(path, 0o000); err != nil {
						t.Fatal(err)
					}
					if _, err := os.ReadFile(path); err == nil {
						t.Skip("a file of mode 0000 reads for this user")
					}
				}
				said := s.add("brig-new")
				s.remove("brig-gone")
				PruneSessions(nil)
				if err := os.Chmod(path, 0o600); err != nil {
					t.Fatal(err)
				}
				got, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				if string(got) != content {
					t.Errorf("the file held %q and now holds %q", content, got)
				}
				if !strings.Contains(said, "could not record") || !strings.Contains(said, path) {
					t.Errorf("the change that was not made said %q, want that it was not recorded, and the file", said)
				}
			})
		}
	}
}

// A file that is not there is an empty store, and so is one that holds null.
func TestAMissingStoreIsAnEmptyOne(t *testing.T) {
	for _, s := range lockedStores(t.TempDir()) {
		t.Run(s.name, func(t *testing.T) {
			isolateState(t)
			if said := s.add("brig-new"); said != "" || !s.has("brig-new") {
				t.Errorf("the first change was not recorded: %s", said)
			}
		})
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
