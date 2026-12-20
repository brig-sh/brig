package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// noRuntimeHost is a host with the faker profile and no runtime on PATH,
// detected for real, with the session faker@x1 recorded on kind and a guest
// home holding some work. BRIG_RUNTIME is set to brigRuntime. It returns the
// home and the sandboxes whose tokens were revoked.
func noRuntimeHost(t *testing.T, kind, brigRuntime string) (string, *[]string) {
	t.Helper()
	jsonRunHost(t, nil)
	swap(t, &detectRuntimeFor, runtime.DetectFor)
	t.Setenv("BRIG_GATEWAY_DIR", t.TempDir())
	t.Setenv("BRIG_RUNTIME", brigRuntime)
	state := os.Getenv("BRIG_STATE_DIR")
	home := filepath.Join(state, "homes", "brig-faker-x1")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "work"), []byte("work"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := `{"faker@x1":{"home":"` + home + `","sandbox":"brig-faker-x1","ephemeral":true,"runtime":"` + kind + `"}}`
	if err := os.WriteFile(filepath.Join(state, "sessions.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	revoked := &[]string{}
	swap(t, &revokeRoutes, func(name string) error {
		*revoked = append(*revoked, name)
		return nil
	})
	return home, revoked
}

// With no runtime on PATH, rm --forget of a session recorded on a runtime
// other than the one BRIG_RUNTIME names forgets it as it does with a runtime
// found: the tokens are revoked, the session goes, and the guest home and the
// work in it stay. --dry-run forgets nothing.
func TestForgetWithNoRuntimeKeepsTheHome(t *testing.T) {
	home, revoked := noRuntimeHost(t, "nerdctl", "hull")
	if _, _, err := runQuiet(t, "rm", "faker@x1", "--forget", "--dry-run"); err != nil {
		t.Fatalf("rm --forget --dry-run with no runtime: %v", err)
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker-x1"); got != home || len(*revoked) != 0 {
		t.Fatalf("--dry-run forgot %q or revoked %v", got, *revoked)
	}
	_, stderr, err := runQuiet(t, "rm", "faker@x1", "--forget")
	if err != nil {
		t.Fatalf("rm --forget with no runtime: %v", err)
	}
	if !strings.Contains(stderr, "forgot faker@x1, which nerdctl booted") {
		t.Errorf("rm --forget said: %q", stderr)
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker-x1"); got != "" {
		t.Errorf("rm --forget kept the session: %q", got)
	}
	if len(*revoked) != 1 || (*revoked)[0] != "brig-faker-x1" {
		t.Errorf("rm --forget revoked %v, want the session's tokens", *revoked)
	}
	if _, err := os.Stat(filepath.Join(home, "work")); err != nil {
		t.Errorf("rm --forget deleted the guest home: %v", err)
	}
}

// Negative: with no runtime on PATH, rm --forget of a session recorded on the
// runtime BRIG_RUNTIME names is refused, exit 4, and the entry stays. That
// runtime may be merely off PATH with its sandbox running, and forgetting it
// would leave that sandbox with no record. The refusal says what to do.
func TestForgetWithNoRuntimeRefusesTheMissingRuntimesSession(t *testing.T) {
	home, revoked := noRuntimeHost(t, "hull", "hull")
	_, _, err := runQuiet(t, "rm", "faker@x1", "--forget")
	exitOf(t, err, exitRuntime)
	for _, want := range []string{"hull back on PATH", "BRIG_RUNTIME_BIN", "`brig rm faker@x1` removes it"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal %v does not say %q", err, want)
		}
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker-x1"); got != home || len(*revoked) != 0 {
		t.Errorf("the refused --forget forgot %q or revoked %v", got, *revoked)
	}
}

// Which sessions rm --forget forgets with nothing on PATH, for each runtime a
// session can be recorded on and each BRIG_RUNTIME. It forgets only a session
// whose runtime is not one detection could have picked. With BRIG_RUNTIME
// unset on Linux that is hull or nerdctl, so neither is forgotten; docker is
// the nerdctl runtime, and goes with nerdctl. An entry with no runtime is
// nerdctl's on Linux and the reader's on macOS.
func TestForgetWithNoRuntimeTable(t *testing.T) {
	type row struct{ recorded, brigRuntime string }
	forgets := map[row]bool{
		{"nerdctl", "hull"}: true,
		{"docker", "hull"}:  true,
		{"hull", "nerdctl"}: true,
	}
	if goruntime.GOOS != "darwin" {
		forgets[row{"", "hull"}] = true
	} else {
		forgets[row{"nerdctl", ""}] = true
		forgets[row{"docker", ""}] = true
	}
	for _, recorded := range []string{"hull", "nerdctl", "docker", ""} {
		for _, brigRuntime := range []string{"", "hull", "nerdctl"} {
			home := sessionOn(t, recorded)
			emptyPath(t)
			t.Setenv("BRIG_RUNTIME", brigRuntime)
			var revoked []string
			swap(t, &revokeRoutes, func(name string) error {
				revoked = append(revoked, name)
				return nil
			})
			var err error
			captureStderr(t, func() {
				err = forgetSession(&wrap.Config{VMName: "brig-probe-x1"}, "probe@x1", "brig rm probe@x1", false, nil)
			})
			left := wrap.WorkspaceOfSandbox("brig-probe-x1")
			if forgets[row{recorded, brigRuntime}] {
				if err != nil || left != "" || len(revoked) != 1 {
					t.Errorf("recorded %q, BRIG_RUNTIME %q: %v, session %q, revoked %v; want it forgotten",
						recorded, brigRuntime, err, left, revoked)
				}
			} else if exitCode(err) != exitRuntime || left != home || len(revoked) != 0 {
				t.Errorf("recorded %q, BRIG_RUNTIME %q: %v (exit %d), session %q, revoked %v; want it refused, exit 4",
					recorded, brigRuntime, err, exitCode(err), left, revoked)
			}
			if _, err := os.Stat(filepath.Join(home, "work")); err != nil {
				t.Errorf("recorded %q, BRIG_RUNTIME %q: the guest home lost its work: %v", recorded, brigRuntime, err)
			}
		}
	}
}

// rm --target --forget with no runtime on PATH follows rm --forget: a
// session of another runtime than BRIG_RUNTIME names is forgotten, with its
// project entry and its tokens, and its home stays; one of that runtime is
// refused, exit 4, and kept. stop --target still needs a runtime.
func TestForgetATargetsSessionWithNoRuntime(t *testing.T) {
	for _, recorded := range []string{"nerdctl", "hull"} {
		rt := &projectRuntime{have: map[string]string{}}
		root := projectsHost(t, rt)
		dev := seedProject(t, rt, root, "dev", "")
		recordOn(t, rt, dev, root, "dev", recorded)
		swap(t, &detectRuntimeFor, runtime.DetectFor)
		emptyPath(t)
		t.Setenv("BRIG_RUNTIME", "hull")
		var revoked []string
		swap(t, &revokeRoutes, func(name string) error {
			revoked = append(revoked, name)
			return nil
		})

		_, _, err := runQuiet(t, "stop", "--target", "dev")
		exitOf(t, err, exitRuntime)
		_, _, err = runQuiet(t, "rm", "--target", "dev", "--forget")
		_, kept := wrap.LookupProject(dev.Sandbox)
		if recorded == "hull" {
			exitOf(t, err, exitRuntime)
			if !kept || len(revoked) != 0 {
				t.Errorf("the refused --forget of hull's session forgot it (%v) or revoked %v", !kept, revoked)
			}
		} else {
			if err != nil {
				t.Fatalf("rm --target dev --forget with no runtime: %v", err)
			}
			if kept || wrap.WorkspaceOfSandbox(dev.Sandbox) != "" {
				t.Error("--forget kept the project's entry or the session")
			}
			if len(revoked) != 1 || revoked[0] != dev.Sandbox {
				t.Errorf("--forget revoked %v, want the session's tokens", revoked)
			}
		}
		if !there(filepath.Join(dev.Home, "agent-state")) {
			t.Errorf("recorded %s: the guest home lost its state", recorded)
		}
	}
}

// plan and info still answer with no runtime and a session recorded on a
// runtime, and plan promises no refusal for it. runtimeRefusal refuses
// nothing with no runtime for them; the refusal that keeps --forget off such
// a session is its own.
func TestPlanAndInfoWithNoRuntimeAnswerForARecordedSession(t *testing.T) {
	for _, recorded := range []string{"hull", "nerdctl"} {
		noRuntimeHost(t, recorded, "hull")
		for _, verb := range []string{"plan", "info"} {
			out, stderr, err := runQuiet(t, verb, "faker@x1")
			if err != nil {
				t.Errorf("brig %s faker@x1, recorded on %s, with no runtime: %v", verb, recorded, err)
			}
			if strings.Contains(out+stderr, "runs on "+recorded) {
				t.Errorf("brig %s faker@x1 with no runtime refuses it as %s's:\n%s%s", verb, recorded, out, stderr)
			}
		}
	}
}

// ls with no runtime lists the sessions the index records, each on its
// runtime, in text and in --json, and prunes none of them. -q prints nothing:
// no verb but rm --forget takes those refs. An entry that records no runtime
// is nerdctl's on Linux, and shown as that.
func TestListWithNoRuntimeShowsTheRecordedSessions(t *testing.T) {
	home, _ := noRuntimeHost(t, "nerdctl", "")
	index := filepath.Join(os.Getenv("BRIG_STATE_DIR"), "sessions.json")
	before, err := os.ReadFile(index)
	if err != nil {
		t.Fatal(err)
	}
	if goruntime.GOOS != "darwin" {
		before = append([]byte(`{"faker@x2":{"home":"/ws/x2","sandbox":"brig-faker-x2"},`), before[1:]...)
		if err := os.WriteFile(index, before, 0o600); err != nil {
			t.Fatal(err)
		}
		defer func() {
			out, _ := captureStdout(t, func() error { return listSandboxes(nil, false, false) })
			if !strings.Contains(out, "brig-faker-x2 on nerdctl") {
				t.Errorf("ls does not show the entry with no runtime as nerdctl's:\n%s", out)
			}
		}()
	}
	out, err := captureStdout(t, func() error { return listSandboxes(nil, false, false) })
	if err != nil {
		t.Fatalf("ls with no runtime: %v", err)
	}
	for _, want := range []string{"(none -- no runtime found on PATH", "faker@x1", "brig-faker-x1", "on nerdctl", home} {
		if !strings.Contains(out, want) {
			t.Errorf("ls does not show %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "so there are no sandboxes") {
		t.Errorf("ls says there are no sandboxes above rows:\n%s", out)
	}

	out, err = captureStdout(t, func() error { return listSandboxes(nil, false, true) })
	if err != nil {
		t.Fatalf("ls --json with no runtime: %v", err)
	}
	var doc struct {
		Data sandboxListJSON `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("ls --json: %v\n%s", err, out)
	}
	if doc.Data.Runtime.Available || len(doc.Data.Sandboxes) == 0 {
		t.Fatalf("ls --json: %+v", doc.Data)
	}
	if s := doc.Data.Sandboxes[0]; s.Ref != "faker@x1" || s.State != stateOtherRuntime || s.RecordedRuntime != "nerdctl" {
		t.Errorf("ls --json: %+v", s)
	}

	out, err = captureStdout(t, func() error { return listSandboxes(nil, true, false) })
	if err != nil || out != "" {
		t.Errorf("ls -q with no runtime printed %q (%v), want nothing", out, err)
	}
	after, err := os.ReadFile(index)
	if err != nil || string(after) != string(before) {
		t.Errorf("ls with no runtime changed the index: %s (%v)", after, err)
	}
}

// Negative: an unknown BRIG_RUNTIME is a mistake, not a missing runtime, so
// rm --forget still fails on it, exit 4, and forgets nothing.
func TestForgetUnderAnUnknownRuntimeExits4(t *testing.T) {
	home, revoked := noRuntimeHost(t, "nerdctl", "podman")
	_, _, err := runQuiet(t, "rm", "faker@x1", "--forget")
	exitOf(t, err, exitRuntime)
	if want := `unknown BRIG_RUNTIME "podman"`; err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("rm --forget under BRIG_RUNTIME=podman: %v, want it to say %q", err, want)
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker-x1"); got != home || len(*revoked) != 0 {
		t.Errorf("--forget under BRIG_RUNTIME=podman forgot %q or revoked %v", got, *revoked)
	}
}

// Negative: only --forget carries on with no runtime. Plain rm and stop
// need the runtime to act on the sandbox, so they still exit 4 and touch
// nothing.
func TestRemoveAndStopWithNoRuntimeStillExit4(t *testing.T) {
	home, revoked := noRuntimeHost(t, "nerdctl", "hull")
	for _, verb := range []string{"rm", "stop"} {
		_, _, err := runQuiet(t, verb, "faker@x1")
		exitOf(t, err, exitRuntime)
	}
	if got := wrap.WorkspaceOfSandbox("brig-faker-x1"); got != home || len(*revoked) != 0 {
		t.Errorf("rm or stop with no runtime forgot %q or revoked %v", got, *revoked)
	}
}
