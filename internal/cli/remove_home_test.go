package cli

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// ephemeralHost is removeHost with an index that records home as the
// directory of the faker session, on hull. On Linux hull refuses an entry
// with no runtime as nerdctl's. It returns home, created with a file in it.
//
// homeUnderState is the session's persist directory, which rm deletes. Any
// other home is the guest home an older release mounted and recorded, which
// rm leaves on the host.
func ephemeralHost(t *testing.T, rt runtime.Runtime, home func(state string) string) string {
	t.Helper()
	removeHost(t, rt)
	dir := home(os.Getenv("BRIG_STATE_DIR"))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "agent-state"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	index := `{"faker": {"home": "` + dir + `", "sandbox": "brig-faker", "ephemeral": true, "runtime": "hull"}}`
	if dir == homeUnderState(os.Getenv("BRIG_STATE_DIR")) {
		index = `{"faker": {"home": "` + dir + `", "sandbox": "brig-faker", "ephemeral": true, "persist": true, "runtime": "hull"}}`
	}
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json"),
		[]byte(index), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func homeUnderState(state string) string { return filepath.Join(state, "persist", "brig-faker") }

func TestRemoveRefDeletesTheEphemeralHome(t *testing.T) {
	rt := twoSandboxes()
	home := ephemeralHost(t, rt, homeUnderState)
	var err error
	stderr := captureStderr(t, func() {
		_, err = captureStdout(t, func() error { return run([]string{"rm", "faker"}) })
	})
	if err != nil {
		t.Fatal(err)
	}
	if want := "removed faker and its kept files in " + home; !strings.Contains(stderr, want) {
		t.Errorf("stderr does not say %q:\n%s", want, stderr)
	}
	if _, err := os.Lstat(home); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the ephemeral home is still there: %v", err)
	}
}

func TestRemoveRefDryRunNamesTheEphemeralHome(t *testing.T) {
	rt := twoSandboxes()
	home := ephemeralHost(t, rt, homeUnderState)
	out, err := captureStdout(t, func() error { return run([]string{"rm", "faker", "--dry-run"}) })
	if err != nil {
		t.Fatal(err)
	}
	if want := "would remove faker (sandbox brig-faker) and its kept files in " + home; !strings.Contains(out, want) {
		t.Errorf("stdout does not say %q:\n%s", want, out)
	}
	if len(rt.removed) != 0 {
		t.Errorf("--dry-run removed %v", rt.removed)
	}
	if _, err := os.Stat(home); err != nil {
		t.Errorf("--dry-run deleted the home: %v", err)
	}
}

// The sandbox goes, its kept files cannot, and rm says so with exit 1. The
// directory above them is made read-only, so the delete fails.
//
// A guest home an older release recorded is another matter: rm never tries
// to delete it, so leaving it is a success, and rm says where it is.
func TestRemoveRefExitsOneWhenTheHomeStays(t *testing.T) {
	t.Run("kept files that cannot be deleted", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("root deletes from a read-only directory")
		}
		rt := twoSandboxes()
		home := ephemeralHost(t, rt, homeUnderState)
		parent := filepath.Dir(home)
		if err := os.Chmod(parent, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
		_, err := captureStdout(t, func() error { return run([]string{"rm", "faker"}) })
		if err == nil {
			t.Fatal("rm reported success with the kept files left behind")
		}
		if got := exitCode(err); got != 1 {
			t.Errorf("exit %d, want 1: %v", got, err)
		}
		if !strings.Contains(err.Error(), "removed faker") || !strings.Contains(err.Error(), home) {
			t.Errorf("the error does not name the removal and the directory: %v", err)
		}
		if len(rt.removed) != 1 || rt.removed[0] != "brig-faker" {
			t.Errorf("removed %v, want brig-faker", rt.removed)
		}
	})
	t.Run("a home an older brig mounted", func(t *testing.T) {
		rt := twoSandboxes()
		outside := t.TempDir()
		home := ephemeralHost(t, rt, func(string) string { return filepath.Join(outside, "home") })
		var err error
		stderr := captureStderr(t, func() {
			_, err = captureStdout(t, func() error { return run([]string{"rm", "faker"}) })
		})
		if err != nil {
			t.Fatalf("rm of a session with an old home: %v", err)
		}
		if want := "the guest home " + home + ", which an older brig mounted, stays on the host"; !strings.Contains(stderr, want) {
			t.Errorf("stderr does not say %q:\n%s", want, stderr)
		}
		if len(rt.removed) != 1 || rt.removed[0] != "brig-faker" {
			t.Errorf("removed %v, want brig-faker", rt.removed)
		}
		if _, err := os.Stat(filepath.Join(home, "agent-state")); err != nil {
			t.Errorf("a guest home an older brig mounted was deleted: %v", err)
		}
	})
}

// goneRuntime has no sandboxes, and when asked about one says it has none,
// or fails with err: a runtime after a sandbox was removed outside brig.
type goneRuntime struct {
	removeRuntime
	err error
}

func (r *goneRuntime) Exists(string) (bool, error) { return false, r.err }

// rm of a session whose sandbox the runtime reports missing forgets the
// session and leaves the files brig kept for it for the next run of the ref
// to delete. The boot notice said rm deletes them, so rm names them and says
// what will. --dry-run says the same. A guest home an older brig mounted and
// a project stay as on any rm, and rm says so without promising that a run
// deletes them. A runtime that cannot say keeps the session, so the files are
// still the session's and nothing is said about them.
func TestRemoveRefNamesTheHomeOfAForgottenSession(t *testing.T) {
	for _, tt := range []struct {
		name     string
		args     []string
		err      error
		named    bool
		project  bool
		wantNote bool
	}{
		{"forgotten", []string{"rm", "faker"}, nil, false, false, true},
		{"dry run", []string{"rm", "faker", "--dry-run"}, nil, false, false, true},
		{"named home", []string{"rm", "faker"}, nil, true, false, true},
		{"with a project", []string{"rm", "faker"}, nil, false, true, true},
		{"runtime cannot say", []string{"rm", "faker"}, errors.New("inspect: store locked"), false, true, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			rt := &goneRuntime{err: tt.err}
			at := homeUnderState
			if tt.named {
				outside := t.TempDir()
				at = func(string) string { return filepath.Join(outside, "home") }
			}
			home := ephemeralHost(t, rt, at)
			entry := map[string]any{"home": home, "sandbox": "brig-faker", "ephemeral": !tt.named, "persist": !tt.named, "runtime": "hull"}
			project := ""
			if tt.project {
				project = t.TempDir()
				entry["project"] = project
			}
			blob, err := json.Marshal(map[string]any{"faker": entry})
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json"), blob, 0o600); err != nil {
				t.Fatal(err)
			}
			stderr := captureStderr(t, func() {
				_, err = captureStdout(t, func() error { return run(tt.args) })
			})
			if got := exitCode(err); got != exitNotFound {
				t.Fatalf("exit %d, want %d: %v", got, exitNotFound, err)
			}
			stays := "its kept files in " + home + " stay on the host"
			deletes := stays + "; the next run of faker deletes it"
			if tt.named {
				stays = "the guest home " + home + ", which an older brig mounted, stays on the host"
			}
			switch {
			case !tt.wantNote:
				if strings.Contains(stderr, stays) {
					t.Errorf("stderr names the home of a session rm kept:\n%s", stderr)
				}
			case tt.named:
				if !strings.Contains(stderr, stays) || strings.Contains(stderr, deletes) {
					t.Errorf("stderr does not say %q alone:\n%s", stays, stderr)
				}
			default:
				if !strings.Contains(stderr, deletes) {
					t.Errorf("stderr does not say %q:\n%s", deletes, stderr)
				}
			}
			if keptProject := "the project " + project + " stays on the host"; tt.project &&
				strings.Contains(stderr, keptProject) != tt.wantNote {
				t.Errorf("stderr says %q: %v, want %v:\n%s", keptProject, !tt.wantNote, tt.wantNote, stderr)
			}
			if _, statErr := os.Stat(filepath.Join(home, "agent-state")); statErr != nil {
				t.Errorf("rm deleted the guest home of a sandbox it did not remove: %v", statErr)
			}
			if len(rt.removed) != 0 {
				t.Errorf("rm removed %v, which the runtime does not have", rt.removed)
			}
		})
	}
}
