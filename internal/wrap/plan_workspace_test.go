package wrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/verify"
)

// tree lists every entry under dir without following links, so a case can say
// that a plan left a home exactly as it found it.
func tree(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		out = append(out, p)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// `brig run` refuses a home that is a symlink, or that sits behind one the
// sandbox could have planted, before it creates anything. The plan has to say
// so with the run's own sentence, in both forms, and has to make nothing
// itself: not the home, and not the directories above it that the run would
// make.
func TestPlanReportsAWorkspaceTheRunRefuses(t *testing.T) {
	cases := []struct {
		name string
		// lay builds the scene under base and returns the home to plan.
		lay  func(t *testing.T, base string) string
		want string // "" is a home the run does not refuse
	}{
		{"a home that is a symlink", func(t *testing.T, base string) string {
			real := filepath.Join(base, "real")
			mustMkdir(t, real)
			link := filepath.Join(base, "link")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "it is a symlink to"},
		{"a dangling symlink as the home", func(t *testing.T, base string) string {
			link := filepath.Join(base, "link")
			if err := os.Symlink(filepath.Join(base, "gone"), link); err != nil {
				t.Fatal(err)
			}
			return link
		}, "it is a symlink to"},
		{"a home behind a symlinked parent", func(t *testing.T, base string) string {
			real := filepath.Join(base, "real")
			mustMkdir(t, filepath.Join(real, "ws"))
			link := filepath.Join(base, "link")
			if err := os.Symlink(real, link); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(link, "ws")
		}, "on the way to it is a symlink to"},
		{"a home below a regular file", func(t *testing.T, base string) string {
			file := filepath.Join(base, "file")
			if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			return filepath.Join(file, "ws")
		}, "not a directory"},
		{"a home that is a regular file", func(t *testing.T, base string) string {
			file := filepath.Join(base, "file")
			if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			return file
		}, "not a directory"},
		{"a home path with a space", func(t *testing.T, base string) string {
			return filepath.Join(base, "a b")
		}, "workspace path must not contain spaces"},
		{"a home path with a tab", func(t *testing.T, base string) string {
			return filepath.Join(base, "a\tb")
		}, "workspace path must not contain spaces"},
		{"a home that does not exist yet", func(t *testing.T, base string) string {
			return filepath.Join(base, "new", "home")
		}, ""},
		{"a normal directory", func(t *testing.T, base string) string {
			home := filepath.Join(base, "home")
			mustMkdir(t, home)
			return home
		}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			isolateState(t)
			base := t.TempDir()
			home := tc.lay(t, base)
			before := tree(t, base)

			c := mustLoad(t, Options{Workspace: home})
			reads := countReads(c)
			d := c.Plan()
			if *reads != 0 {
				t.Errorf("the plan read %d secret values from the store, want none", *reads)
			}
			if after := tree(t, base); strings.Join(after, "\n") != strings.Join(before, "\n") {
				t.Errorf("the plan changed the disk:\n before %v\n after  %v", before, after)
			}

			blob, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			var text bytes.Buffer
			c.Out = &text
			c.PrintPlan(d)

			if tc.want == "" {
				if d.Refused != nil {
					t.Fatalf("a home the run takes is marked refused: %s", d.Refused.Reason)
				}
				if strings.Contains(string(blob), `"refused"`) || strings.HasPrefix(text.String(), "REFUSED") {
					t.Errorf("a plan with no refusal reports one:\n%s\n%s", blob, text.String())
				}
				if err := c.Refusal(); err != nil {
					t.Errorf("Refusal = %v for a home the run takes", err)
				}
				return
			}
			if d.Refused == nil || !strings.Contains(d.Refused.Reason, tc.want) {
				t.Fatalf("refused = %+v, want it to say %q", d.Refused, tc.want)
			}
			if !strings.Contains(string(blob), `"refused":{"reason":`) {
				t.Errorf("the JSON plan does not carry the refusal: %s", blob)
			}
			if !strings.HasPrefix(text.String(), "REFUSED") {
				t.Errorf("the text plan does not open on the refusal:\n%s", text.String())
			}

			// A run of a target asks Refusal before it asks for an approval, so
			// nobody is asked to approve a run the plan marks refused.
			if err := c.Refusal(); err == nil || err.Error() != d.Refused.Reason {
				t.Errorf("the plan says %q and Refusal says %v", d.Refused.Reason, err)
			}

			c.Runtime, c.Verify = &livenessRuntime{workspace: c.Workspace}, verify.Off
			if err := c.EnsureRunning(creds.Set{}); err == nil || err.Error() != d.Refused.Reason {
				t.Errorf("the plan says %q and the run says %v", d.Refused.Reason, err)
			}
		})
	}
}

// A run refuses the hypervisor before it reaches the home, so a home behind a
// link and a hypervisor the host cannot boot is the hypervisor in the plan too.
func TestPlanAsksTheWorkspaceAfterTheBackend(t *testing.T) {
	isolateState(t)
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	base := t.TempDir()
	real := filepath.Join(base, "real")
	mustMkdir(t, real)
	link := filepath.Join(base, "link")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	c := loadThroughHull(t, testProfile(t, planProfile), Options{Workspace: link}, absentHull)
	c.MacOSVersion = func() string { return "14.5" }
	d := c.Plan()
	if d.Refused == nil || !strings.Contains(d.Refused.Reason, "needs macOS 15 or newer") {
		t.Fatalf("refused = %+v, want the macOS 15 floor ahead of the symlink", d.Refused)
	}
	if err := c.EnsureRunning(creds.Set{}); err == nil || err.Error() != d.Refused.Reason {
		t.Errorf("the plan says %q and the run says %v", d.Refused.Reason, err)
	}

	// With the backend satisfied the symlink is what is left.
	c.MacOSVersion = func() string { return "15.4" }
	d = c.Plan()
	if d.Refused == nil || !errors.Is(c.checkWorkspacePathBeforeCreate(), errPlantedSymlink) ||
		!strings.Contains(d.Refused.Reason, "it is a symlink to") {
		t.Errorf("refused = %+v, want the symlinked home", d.Refused)
	}
}
