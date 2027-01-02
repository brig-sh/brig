package wrap

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// bootedHook counts the calls of a Booted hook and keeps what it was told.
type bootedHook struct {
	runs []BootedRun
}

func (h *bootedHook) hook(r BootedRun) { h.runs = append(h.runs, r) }

// A sandbox the run found up was booted by somebody else, or by an earlier
// run. Told of it, a build would claim a boot this run never made.
func TestTheBootedHookIsNotCalledForASandboxFoundUp(t *testing.T) {
	rt := &livenessRuntime{running: true}
	c := livenessConfig(t, rt)
	h := &bootedHook{}
	c.bootedHook = h.hook
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a running sandbox was not reused: %v", err)
	}
	if rt.boots != 0 {
		t.Fatalf("booted %d times, so this case is not the reuse it is about", rt.boots)
	}
	if len(h.runs) != 0 {
		t.Errorf("the hook was told of a boot this run did not make: %+v", h.runs)
	}
}

// A run that verification refused booted nothing.
func TestTheBootedHookIsNotCalledForARefusedBoot(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	c := verifyConfig(t, "docker.io/library/ubuntu:24.04", verify.Require)
	c.Workspace = t.TempDir()
	c.Cwd = c.Workspace
	h := &bootedHook{}
	c.bootedHook = h.hook
	err := c.EnsureRunning(creds.Set{})
	var refused *VerifyRefusedError
	if !errors.As(err, &refused) {
		t.Fatalf("err = %v, want the verification refusal this case is about", err)
	}
	if len(h.runs) != 0 {
		t.Errorf("the hook was told of a boot verification refused: %+v", h.runs)
	}
}

// A boot the runtime failed left no sandbox to report.
func TestTheBootedHookIsNotCalledWhenTheRuntimeFailsTheBoot(t *testing.T) {
	rt := &bootFailRuntime{}
	c := livenessConfig(t, &rt.livenessRuntime)
	c.Runtime = rt
	h := &bootedHook{}
	c.bootedHook = h.hook
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "read-only file system") {
		t.Fatalf("err = %v, want the runtime's failure to boot", err)
	}
	if rt.boots != 1 {
		t.Fatalf("the runtime was asked to boot %d times, want 1", rt.boots)
	}
	if len(h.runs) != 0 {
		t.Errorf("the hook was told of a boot the runtime failed: %+v", h.runs)
	}
}

// A boot is reported once, with the record brig keeps for it, so a build that
// binds the sandbox to the boot binds the boot `brig ls` names.
func TestTheBootedHookIsCalledOnceWithTheRecordedBoot(t *testing.T) {
	for _, tc := range []struct{ raw, ref string }{{"", "liveness"}, {"work", "liveness@work"}} {
		rt := &livenessRuntime{}
		c := livenessConfig(t, rt)
		c.RawName = tc.raw
		h := &bootedHook{}
		c.bootedHook = h.hook
		if err := c.EnsureRunning(creds.Set{}); err != nil {
			t.Fatalf("a first boot was refused: %v", err)
		}
		if len(h.runs) != 1 {
			t.Fatalf("the hook was called %d times for one boot, want 1", len(h.runs))
		}
		got, rec := h.runs[0], BootRecords()[c.VMName]
		if got.Sandbox != c.VMName || got.Ref != tc.ref {
			t.Errorf("the hook was told sandbox %q ref %q, want %q and %q", got.Sandbox, got.Ref, c.VMName, tc.ref)
		}
		if rec.BootedAt.IsZero() || !got.Boot.BootedAt.Equal(rec.BootedAt) {
			t.Errorf("the hook was told the boot started %v, the record says %v", got.Boot.BootedAt, rec.BootedAt)
		}
		if got.Boot.Image.Ref != rec.Image.Ref {
			t.Errorf("the hook was told image %q, the record says %q", got.Boot.Image.Ref, rec.Image.Ref)
		}
	}
}

// A guest that never answers still runs, and the build has to be able to stop
// it, so the boot is reported before the wait for the guest.
func TestTheBootedHookIsCalledWhenTheGuestNeverAnswers(t *testing.T) {
	c, rt := deadGuestConfig(t, false)
	h := &bootedHook{}
	c.bootedHook = h.hook
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a guest that never answered became ready")
	}
	if rt.boots != 1 {
		t.Fatalf("booted %d times, want 1", rt.boots)
	}
	if len(h.runs) != 1 {
		t.Fatalf("the hook was called %d times for a boot whose guest never answered, want 1", len(h.runs))
	}
	if rec := BootRecords()[c.VMName]; rec.BootedAt.IsZero() || !h.runs[0].Boot.BootedAt.Equal(rec.BootedAt) {
		t.Errorf("the hook was told the boot started %v, the record says %v", h.runs[0].Boot.BootedAt, rec.BootedAt)
	}
}

// A record brig could not write is a record `brig ls` lacks, not a boot that
// did not happen: the hook is told of it with the record that was built.
func TestTheBootedHookGetsTheRecordWhenItCannotBeWritten(t *testing.T) {
	rt := &livenessRuntime{}
	c := livenessConfig(t, rt)
	// A directory where the record goes, so the write fails. From the boot on:
	// one that is there before it refuses the run, as this runtime cannot say
	// that the sandbox is a new one.
	rt.onRun = func() {
		path := filepath.Join(os.Getenv("BRIG_STATE_DIR"), bootRecordName)
		if err := errors.Join(os.Remove(path), os.Mkdir(path, 0o700)); err != nil {
			t.Error(err)
		}
	}
	errOut := &bytes.Buffer{}
	c.Err, c.Verbosity = errOut, Normal
	h := &bootedHook{}
	c.bootedHook = h.hook
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a boot whose record could not be written failed: %v", err)
	}
	if !strings.Contains(errOut.String(), "could not record what") {
		t.Fatalf("the record was written, so this case proves nothing:\n%s", errOut.String())
	}
	if len(h.runs) != 1 || h.runs[0].Boot.BootedAt.IsZero() || h.runs[0].Sandbox != c.VMName {
		t.Errorf("the hook was told %+v, want one call with the record built for the boot", h.runs)
	}
}

// A boot the runtime started is reported, and recorded, even when what comes
// after it fails: here the record of the published ports cannot be read. The
// sandbox runs all the same, and a build that never heard of it could not
// account for it or stop it. The run still fails with that error.
func TestTheBootedHookIsCalledWhenAFailureFollowsTheBoot(t *testing.T) {
	rt := &livenessRuntime{}
	c := livenessConfig(t, rt)
	c.PublishAsked = []runtime.Publication{{HostPort: 3000, GuestPort: 3000}}
	if err := os.WriteFile(filepath.Join(os.Getenv("BRIG_GATEWAY_DIR"), "published.json"), []byte("{not json"),
		0o600); err != nil {
		t.Fatal(err)
	}
	h := &bootedHook{}
	c.bootedHook = h.hook
	err := c.EnsureRunning(creds.Set{})
	if err == nil || !strings.Contains(err.Error(), "publication record") {
		t.Fatalf("err = %v, want the failure to record the publications this case is about", err)
	}
	if rt.boots != 1 {
		t.Fatalf("booted %d times, want 1", rt.boots)
	}
	if len(h.runs) != 1 || h.runs[0].Sandbox != c.VMName || h.runs[0].Boot.BootedAt.IsZero() {
		t.Fatalf("the hook was told %+v, want one call for the boot", h.runs)
	}
	if rec, ok := BootRecords()[c.VMName]; !ok || !rec.BootedAt.Equal(h.runs[0].Boot.BootedAt) {
		t.Errorf("the boot record is %+v, %v, want the boot the hook was told of", rec, ok)
	}
}

// Answered is told once the guest of a boot answers, after Booted.
func TestTheAnsweredHookIsCalledAfterTheBootedHookWhenTheGuestAnswers(t *testing.T) {
	c := livenessConfig(t, &livenessRuntime{})
	var told []string
	c.bootedHook = func(BootedRun) { told = append(told, "booted") }
	c.answeredHook = func() { told = append(told, "answered") }
	if err := c.EnsureRunning(creds.Set{}); err != nil {
		t.Fatalf("a first boot was refused: %v", err)
	}
	if got := strings.Join(told, " "); got != "booted answered" {
		t.Errorf("told %q, want booted then answered", got)
	}
}

func TestTheAnsweredHookIsNotCalledWhenTheGuestNeverAnswers(t *testing.T) {
	c, _ := deadGuestConfig(t, false)
	calls := 0
	c.answeredHook = func() { calls++ }
	if err := c.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("a guest that never answered became ready")
	}
	if calls != 0 {
		t.Errorf("the hook was called %d times for a guest that never answered", calls)
	}
}
