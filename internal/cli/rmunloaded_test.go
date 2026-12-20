package cli

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// unloadedHost is a host with one sandbox of a profile brig does not have,
// recorded in the session index as kind booted it, and one of a profile it
// does have.
func unloadedHost(t *testing.T, kind string) *removeRuntime {
	t.Helper()
	rt := &removeRuntime{list: []runtime.Instance{
		{Name: "brig-mytool-a", State: "running"},
		{Name: "brig-faker", State: "running"},
	}}
	removeHost(t, rt)
	swap(t, &revokeRoutes, func(string) error { return nil })
	body := `{"mytool@a":{"home":"/ws/a","sandbox":"brig-mytool-a","runtime":"` + kind + `"},` +
		`"faker":{"home":"/ws/faker","sandbox":"brig-faker","runtime":"hull"}}`
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return rt
}

// `brig rm <ref>` removes the sandbox of a session whose profile is not
// loaded. It exited 3 with "unknown profile" and left the sandbox running, so
// a program that booted a sandbox of its own profile could not remove it
// without the profile directory, and only `brig rm --all` could, with every
// other sandbox.
//
// The other sandbox on the host stays, and so does its session.
func TestRemoveReachesASandboxOfAnUnloadedProfile(t *testing.T) {
	rt := unloadedHost(t, "hull")
	var err error
	captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
	if err != nil {
		t.Fatalf("brig rm mytool@a: %v", err)
	}
	if !slices.Equal(rt.removed, []string{"brig-mytool-a"}) {
		t.Errorf("removed %v, want only brig-mytool-a", rt.removed)
	}
	if got := wrap.RefOfSandbox("brig-mytool-a"); got != "" {
		t.Errorf("the session of the removed sandbox stays: %q", got)
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker"); got != "/ws/faker" {
		t.Errorf("rm mytool@a touched the session of brig-faker: %q", got)
	}
}

// --dry-run names the sandbox and removes nothing.
func TestRemoveDryRunOfAnUnloadedProfileRemovesNothing(t *testing.T) {
	rt := unloadedHost(t, "hull")
	var out string
	var err error
	captureStderr(t, func() { out, err = run2(t, []string{"rm", "mytool@a", "--dry-run"}) })
	if err != nil {
		t.Fatalf("brig rm mytool@a --dry-run: %v", err)
	}
	if !strings.Contains(out, "would remove mytool@a (sandbox brig-mytool-a)") {
		t.Errorf("dry run printed %q", out)
	}
	if len(rt.removed) != 0 || wrap.RefOfSandbox("brig-mytool-a") != "mytool@a" {
		t.Errorf("dry run removed %v, session now %q", rt.removed, wrap.RefOfSandbox("brig-mytool-a"))
	}
}

// What stays refused. A ref with no profile and no record is still "unknown
// profile", exit 3: brig removes a sandbox by a record of it, never by a name
// it built from the words on the line. A session recorded on another runtime
// is refused as rm of a loaded profile refuses it. And no verb but rm reads
// the record: every other one needs the profile to do its work.
func TestAnUnloadedProfileIsStillRefusedElsewhere(t *testing.T) {
	t.Run("no record", func(t *testing.T) {
		rt := unloadedHost(t, "hull")
		var err error
		captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@b"}) })
		var nf *notFoundError
		if !errors.As(err, &nf) || !strings.Contains(err.Error(), "unknown profile") {
			t.Fatalf("brig rm mytool@b: %v, want unknown profile", err)
		}
		if len(rt.removed) != 0 {
			t.Errorf("removed %v for a ref with no record", rt.removed)
		}
	})
	t.Run("another runtime", func(t *testing.T) {
		rt := unloadedHost(t, "nerdctl")
		pathWith(t, "")
		var err error
		captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
		var other *wrap.OtherRuntimeError
		if !errors.As(err, &other) {
			t.Fatalf("brig rm mytool@a under hull: %v, want it refused as nerdctl's", err)
		}
		if len(rt.removed) != 0 || wrap.RefOfSandbox("brig-mytool-a") != "mytool@a" {
			t.Errorf("the refused rm removed %v, session now %q", rt.removed, wrap.RefOfSandbox("brig-mytool-a"))
		}
	})
	t.Run("the sandbox is gone", func(t *testing.T) {
		rt := unloadedHost(t, "hull")
		rt.list = rt.list[1:]
		var err error
		captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
		var nf *notFoundError
		if !errors.As(err, &nf) {
			t.Fatalf("brig rm mytool@a with no sandbox: %v, want exit 3", err)
		}
		if len(rt.removed) != 0 {
			t.Errorf("removed %v with no sandbox there", rt.removed)
		}
	})
	t.Run("other verbs", func(t *testing.T) {
		rt := unloadedHost(t, "hull")
		for _, args := range [][]string{{"stop", "mytool@a"}, {"sh", "mytool@a", "true"}, {"rm", "mytool@a", "--forget"}} {
			var err error
			captureStderr(t, func() { _, err = run2(t, args) })
			if err == nil || !strings.Contains(err.Error(), "unknown profile") {
				t.Errorf("brig %s: %v, want unknown profile", strings.Join(args, " "), err)
			}
		}
		if len(rt.removed) != 0 {
			t.Errorf("removed %v", rt.removed)
		}
	})
}

// A guest home that could not be deleted is exit 1 and names the home, as the
// rm of a loaded profile promises. The sandbox is gone all the same.
//
// The home here is one brig would never delete: the index marks it as brig's
// own, and it is not under the homes directory.
func TestRemoveOfAnUnloadedProfileReportsAHomeItCouldNotDelete(t *testing.T) {
	rt := unloadedHost(t, "hull")
	body := `{"mytool@a":{"home":"/ws/a","sandbox":"brig-mytool-a","runtime":"hull","ephemeral":true}}`
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
	if err == nil || !strings.Contains(err.Error(), "removed mytool@a, but") || !strings.Contains(err.Error(), "/ws/a") {
		t.Fatalf("brig rm mytool@a: %v, want an error that names the home", err)
	}
	// The advice must not be "the next run deletes it": with the profile not
	// loaded, that run answers "unknown profile".
	if err != nil && (!strings.Contains(err.Error(), "BRIG_PROFILE_DIR") || !strings.Contains(err.Error(), "Delete it yourself")) {
		t.Errorf("brig rm mytool@a: %v, want it to say how to delete the home without the profile", err)
	}
	var nf *notFoundError
	if errors.As(err, &nf) {
		t.Errorf("a home left behind exited 3: %v", err)
	}
	if !slices.Equal(rt.removed, []string{"brig-mytool-a"}) {
		t.Errorf("removed %v, want brig-mytool-a", rt.removed)
	}
}

// existingRuntime lists nothing and vouches that every sandbox exists: hull
// when its listing leaves stopped sandboxes out.
type existingRuntime struct{ *removeRuntime }

func (r *existingRuntime) Exists(string) (bool, error) { return true, nil }

// A stopped sandbox the listing leaves out is still removed, because the
// runtime is asked whether it exists.
func TestRemoveOfAnUnloadedProfileAsksWhetherAStoppedSandboxExists(t *testing.T) {
	inner := unloadedHost(t, "hull")
	inner.list = nil
	removeHost(t, &existingRuntime{inner})
	swap(t, &revokeRoutes, func(string) error { return nil })
	body := `{"mytool@a":{"home":"/ws/a","sandbox":"brig-mytool-a","runtime":"hull"}}`
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	var err error
	stderr := captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
	if err != nil {
		t.Fatalf("brig rm mytool@a: %v", err)
	}
	if !slices.Equal(inner.removed, []string{"brig-mytool-a"}) {
		t.Errorf("removed %v, want brig-mytool-a", inner.removed)
	}
	// A home you named stays, and rm says where it is.
	if !strings.Contains(stderr, "profile mytool is not loaded; using the sandbox recorded for mytool@a") {
		t.Errorf("rm did not say it used the record of an unloaded profile: %q", stderr)
	}
	if !strings.Contains(stderr, "the guest home /ws/a stays on the host") {
		t.Errorf("rm did not name the guest home it left: %q", stderr)
	}
}

// BRIG_NAME names the sandbox of the line. One that names another sandbox is
// not asking about the recorded one, so nothing is removed.
func TestRemoveOfAnUnloadedProfileLeavesAnotherNamedSandbox(t *testing.T) {
	rt := unloadedHost(t, "hull")
	t.Setenv("BRIG_NAME", "brig-faker")
	var err error
	captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
	if err == nil || !strings.Contains(err.Error(), "unknown profile") {
		t.Fatalf("brig rm mytool@a with BRIG_NAME=brig-faker: %v, want unknown profile", err)
	}
	if len(rt.removed) != 0 {
		t.Errorf("removed %v", rt.removed)
	}
}

// The refusal of a session on a runtime that is gone names --forget. --forget
// does not read the record, so the refusal says what it needs first.
func TestRefusalOfAnUnloadedProfileOnAGoneRuntimeNamesTheProfileDirectory(t *testing.T) {
	unloadedHost(t, "nerdctl")
	pathWith(t, "")
	var err error
	captureStderr(t, func() { _, err = run2(t, []string{"rm", "mytool@a"}) })
	if err == nil || !strings.Contains(err.Error(), "BRIG_PROFILE_DIR") {
		t.Fatalf("brig rm mytool@a: %v, want it to name BRIG_PROFILE_DIR", err)
	}
}
