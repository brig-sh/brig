package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/brigfile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/stack"
	"github.com/brig-sh/brig/internal/wrap"
)

// stackRuntime is targetRuntime with a network for a stack. did is each
// change to a sandbox or the network, in order, with a service by its name.
type stackRuntime struct {
	*targetRuntime
	refuse   error
	bootFail error
	// beaten has a boot that fails find that another brig started the sandbox.
	beaten   bool
	did      []string
	services map[string]runtime.RunSpec
	specs    []runtime.StackSpec
	netUp    bool
	labels   map[string]string
	health   error
	// checked, if set, is called for each health check.
	checked func()
}

func (r *stackRuntime) note(verb, name string) {
	if l := r.labels[name]; l != "" {
		name = l
	} else if wrap.IsProjectSandbox(name) {
		name = "agent"
	}
	r.did = append(r.did, verb+" "+name)
}
func (r *stackRuntime) took() string {
	did := strings.Join(r.did, ", ")
	r.did = nil
	return did
}
func (r *stackRuntime) Run(spec runtime.RunSpec) error {
	r.note("run", spec.Name)
	if r.bootFail != nil {
		r.have[spec.Name] = r.beaten
		return r.bootFail
	}
	return r.targetRuntime.Run(spec)
}
func (r *stackRuntime) Stop(name string) error { r.note("stop", name); return nil }
func (r *stackRuntime) Remove(name string) error {
	if r.have[name] {
		r.note("rm", name)
	}
	return r.targetRuntime.Remove(name)
}

// Output answers the one question a run asks of a sandbox that is up: which
// home it mounts.
func (r *stackRuntime) Output(spec runtime.ExecSpec) (string, error) {
	home := r.runs[len(r.runs)-1].Shares[0].Host
	blob, err := os.ReadFile(filepath.Join(home, filepath.Base(spec.Cmd[len(spec.Cmd)-1])))
	return string(blob), err
}
func (r *stackRuntime) CanRunStack(runtime.StackSpec) error { return r.refuse }
func (r *stackRuntime) StartStack(spec runtime.StackSpec) (*runtime.StackNet, error) {
	r.specs = append(r.specs, spec)
	net := &runtime.StackNet{Fresh: !r.netUp}
	r.netUp = true
	for _, s := range spec.Services {
		at := runtime.ServiceAddr{Name: s.Name, Sockets: map[int]string{}}
		for _, p := range s.Ports {
			at.Sockets[p] = "/s"
		}
		net.Services = append(net.Services, at)
	}
	return net, nil
}
func (r *stackRuntime) RunService(_ *runtime.StackNet, service string, spec runtime.RunSpec) error {
	r.labels[spec.Name] = service
	r.note("run", spec.Name)
	r.services[service] = spec
	r.have[spec.Name] = true
	return nil
}
func (r *stackRuntime) ProbeService(*runtime.StackNet, string, int) error { return nil }
func (r *stackRuntime) CheckService(runtime.ExecSpec) (string, error) {
	if r.checked != nil {
		r.checked()
	}
	return "", r.health
}
func (r *stackRuntime) StopStack(string) error {
	r.netUp = false
	r.did = append(r.did, "net down")
	return nil
}
func (r *stackRuntime) RemoveStack(name string) error { return r.StopStack(name) }
func (r *stackRuntime) Logs(spec runtime.LogsSpec) error {
	_, err := fmt.Fprintf(spec.Out, "log of %s\n", r.labels[spec.Name])
	return err
}

const stackBrigfile = `apiVersion: brig.sh/v1alpha1
profiles:
  agent: {file: .brig/agent.yaml}
policies:
  registry: {file: .brig/egress.yaml}
targets:
  dev:
    profile: agent
    stack: {file: compose.yaml, policies: [registry]}
`

const stackCompose = `services:
  web:
    image: web:1
    depends_on: [db]
    ports: ["8080:80"]
    volumes: ["./conf:/etc/web:ro"]
  db:
    image: postgres:17
    environment: {POSTGRES_PASSWORD: hunter2}
    expose: [5432]
    volumes: [data:/var/lib/postgresql/data]
    mem_limit: 512m
    restart: always
volumes: {data: {}}
`

// stackHost is runHost with a target that has a stack of two services.
func stackHost(t *testing.T, files map[string]string) *stackRuntime {
	t.Helper()
	all := map[string]string{brigfile.FileName: stackBrigfile, "compose.yaml": stackCompose,
		"conf/web.conf": "listen 80\n"}
	for rel, body := range files {
		all[rel] = body
	}
	rt := &stackRuntime{targetRuntime: runHost(t, all), services: map[string]runtime.RunSpec{}, labels: map[string]string{}}
	swap(t, &detectRuntimeFor, func(runtime.Preference) (runtime.Runtime, error) { return rt, nil })
	withRuntime(t, rt)
	// A socket path is short, and a test's own directory is not.
	dir, err := os.MkdirTemp("/tmp", "brig-st-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("BRIG_GATEWAY_DIR", dir)
	t.Cleanup(stack.SetForTest(func(*runtime.StackNet) (string, error) { return "/s/relay.sock", nil }))
	return rt
}

func sessionSandbox(t *testing.T) string {
	t.Helper()
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wrap.ProjectIdentity(root, "dev", "", "").Sandbox
}

// Nothing of the stack starts before the approval, and the approval shows
// what each service gets.
func TestAStackStartsOnlyOnceApproved(t *testing.T) {
	rt := stackHost(t, nil)
	_, stderr, err := runQuiet(t, "run", "--target", "dev")
	exitOf(t, err, 8)
	if len(rt.did) != 0 || len(rt.specs) != 0 {
		t.Errorf("a run with no approval did %s", rt.took())
	}
	for _, want := range []string{"service db: postgres:17 (not pinned by digest), 512 MB, 1 vCPUs",
		"service web: web:1 (not pinned by digest), 1024 MB, 1 vCPUs", "the agent reaches db:5432", "the agent reaches web:80",
		"variables POSTGRES_PASSWORD", "conf (read-only, at /etc/web)", "/var/lib/postgresql/data is a volume",
		"egress of the services: default deny", "allow api.example.com", "policy egress, from brigfile registry",
		"by asking one of them", "services.db.restart", "can change after you approve"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("the approval does not show %q:\n%s", want, stderr)
		}
	}
	if strings.Contains(stderr, "hunter2") {
		t.Error("the approval shows the value of a variable")
	}
	blob, _, err := runQuiet(t, "plan", "--target", "dev", "--json")
	if err != nil || strings.Contains(blob, "hunter2") || !strings.Contains(blob, `"POSTGRES_PASSWORD"`) {
		t.Errorf("the plan as JSON: %v\n%s", err, blob)
	}
}

// The services are up before the agent, whose network knows them, and a
// second run starts nothing again.
func TestATargetRunsWithItsStack(t *testing.T) {
	rt := stackHost(t, nil)
	t.Setenv("HOST_SECRET", "from-the-host")
	approveDev(t)
	if got, want := rt.took(), "run db, run web, run agent"; got != want {
		t.Errorf("did %s, want %s", got, want)
	}
	routes := rt.runs[0].Egress.Divert.Stack
	if routes == nil || routes.Socket != "/s/relay.sock" || len(routes.Services) != 2 || rt.runs[0].Net != "isolated" {
		t.Errorf("the sandbox was given the routes %+v on the network %s", routes, rt.runs[0].Net)
	}
	if e := rt.specs[0].Egress; e.Default != "deny" || len(e.Allow) != 1 || rt.runs[0].Egress.Filtered() {
		t.Errorf("the services have the egress %+v, and the sandbox %+v", e, rt.runs[0].Egress)
	}
	root, _ := os.Getwd()
	web, db := rt.services["web"], rt.services["db"]
	if want := []runtime.Share{{Host: filepath.Join(root, "conf"), Guest: "/etc/web", ReadOnly: true}}; !slices.Equal(web.Shares, want) {
		t.Errorf("web mounts %+v", web.Shares)
	}
	if web.Mem != 1024 || db.Mem != 512 || len(db.Shares) != 0 {
		t.Errorf("web has %d MB, and db %d MB and the mounts %v", web.Mem, db.Mem, db.Shares)
	}
	// What the file names, and nothing of the host or the session.
	if len(web.Env) != 0 || len(db.Env) != 1 || db.Env[0].Name != "POSTGRES_PASSWORD" {
		t.Errorf("web gets %v, and db %v", web.Env, db.Env)
	}
	_, stderr, err := runQuiet(t, "run", "--target", "dev")
	if err != nil {
		t.Fatalf("the second run: %v\n%s", err, stderr)
	}
	if got := rt.took(); got != "" {
		t.Errorf("the second run did %s\n%s", got, stderr)
	}
}

// Each change to what a service gets asks for the approval again and starts
// nothing.
func TestAStackThatChangedIsApprovedAgain(t *testing.T) {
	for _, c := range []struct{ name, from, to, want string }{
		{"an image", "postgres:17", "evil:1", "service db runs the image evil:1, and ran postgres:17"},
		{"a variable's value", "hunter2", "other", "service db changed its variables"},
		{"a port", "expose: [5432]", "expose: [5433]", "service db is reached on the ports [5433], and was on [5432]"},
		{"a mount", "./conf:", "./src:", "service web changed the directories"},
		{"a size", "512m", "2g", "service db changed its size"},
		{"a comment", "services:", "# hello\nservices:", "the file compose.yaml (compose stack) changed"},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt := stackHost(t, nil)
			approveDev(t)
			rt.took()
			writeProjectFile(t, "compose.yaml", strings.Replace(stackCompose, c.from, c.to, 1))
			if got := changedAfter(t); !strings.Contains(got, c.want) {
				t.Errorf("the refusal does not say %q:\n%s", c.want, got)
			}
			if got := rt.took(); got != "" {
				t.Errorf("the refused run did %s", got)
			}
		})
	}
}

// A mount that leads out of the project, or names no directory, is refused
// before anything is asked or started, and the plan says so.
func TestAServiceMountsOnlyADirectoryOfTheProject(t *testing.T) {
	outside := t.TempDir()
	link := func(at, to string) func(*testing.T) {
		return func(t *testing.T) {
			_ = os.RemoveAll("conf")
			if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(to, at); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := os.Mkdir(filepath.Join(outside, "web"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name, source, want string
		prepare            func(*testing.T)
	}{
		{"a link out of the project", "./conf", "symlink", link("conf", outside)},
		{"a link on the way", "./conf/web", "conf", link("conf", outside)},
		{"a link inside the project", "./conf", "symlink", link("conf", "src")},
		{"a file", "./conf/web.conf", "mounts only directories", func(*testing.T) {}},
		{"a directory that is not there", "./gone", "cannot find", func(*testing.T) {}},
	} {
		t.Run(c.name, func(t *testing.T) {
			rt := stackHost(t, map[string]string{"compose.yaml": strings.Replace(stackCompose, "./conf", c.source, 1)})
			c.prepare(t)
			asked := answer(t, strings.NewReader("y\n"))
			_, _, err := runQuiet(t, "run", "--target", "dev")
			if err == nil || !strings.Contains(err.Error(), "service web") || !strings.Contains(err.Error(), c.want) {
				t.Errorf("the run: %v, want it to name service web and %q", err, c.want)
			}
			if *asked != 0 || len(rt.did) != 0 {
				t.Errorf("the refused run asked %d times and did %s", *asked, rt.took())
			}
			if out, _, err := runQuiet(t, "plan", "--target", "dev"); err != nil || !strings.Contains(out, "REFUSED") {
				t.Errorf("the plan: %v\n%s", err, out)
			}
		})
	}
}

// Negative: a directory that is swapped for a link while the run waits for
// another service is not handed to the service. An agent that is already up can
// write in the project during that wait.
func TestAMountSwappedDuringTheStartIsRefused(t *testing.T) {
	outside := t.TempDir()
	rt := stackHost(t, map[string]string{"compose.yaml": strings.NewReplacer(
		"depends_on: [db]", "depends_on: {db: {condition: service_healthy}}",
		"expose: [5432]", "expose: [5432]\n    healthcheck: {test: [CMD, pg_isready]}").Replace(stackCompose)})
	rt.checked = func() {
		_ = os.RemoveAll("conf")
		if err := os.Symlink(outside, "conf"); err != nil && !errors.Is(err, os.ErrExist) {
			t.Error(err)
		}
	}
	answer(t, strings.NewReader("y\n"))
	_, _, err := runQuiet(t, "run", "--target", "dev")
	if err == nil || !strings.Contains(err.Error(), "service web: refusing to hand") {
		t.Errorf("the run: %v", err)
	}
	if got := rt.took(); got != "run db, stop db, rm db, net down" {
		t.Errorf("did %s", got)
	}
}

// A runtime that cannot run a stack refuses the target with exit 7, and so
// does a run with no network.
func TestAStackTheRuntimeCannotRunIsRefused(t *testing.T) {
	rt := stackHost(t, nil)
	rt.refuse = &runtime.CapabilityError{Property: runtime.ComposeStack, Why: "no forward"}
	_, _, err := runQuiet(t, "run", "--target", "dev")
	exitOf(t, err, 7)
	if len(rt.did) != 0 {
		t.Errorf("the refused run did %s", rt.took())
	}
}

// Services this run started do not outlive the sandbox they were for. Ones
// that were up before hold data, and stay.
func TestAFailedBootStopsOnlyTheServicesItStarted(t *testing.T) {
	rt := stackHost(t, nil)
	rt.bootFail = errors.New("no space left")
	answer(t, strings.NewReader("y\n"))
	if _, _, err := runQuiet(t, "run", "--target", "dev"); err == nil || !strings.Contains(err.Error(), "no space left") {
		t.Errorf("the run: %v", err)
	}
	if got, want := rt.took(), "run db, run web, run agent, stop web, rm web, stop db, rm db, net down"; got != want {
		t.Errorf("did %s, want %s", got, want)
	}
	noTerminal(t)
	rt.bootFail = nil
	if _, stderr, err := runQuiet(t, "run", "--target", "dev"); err != nil {
		t.Fatalf("the next run: %v\n%s", err, stderr)
	}
	delete(rt.have, sessionSandbox(t))
	rt.took()
	rt.bootFail = errors.New("no space left")
	if _, _, err := runQuiet(t, "run", "--target", "dev"); err == nil {
		t.Error("the boot did not fail")
	}
	if got := rt.took(); got != "run agent" {
		t.Errorf("with the services up, the failed boot did %s", got)
	}
}

// Of two runs at once, the one that started the services can be the one whose
// sandbox exists already. The agent of the other one uses them.
func TestARunThatLostTheBootLeavesTheServices(t *testing.T) {
	rt := stackHost(t, nil)
	rt.bootFail, rt.beaten = errors.New("instance already exists"), true
	answer(t, strings.NewReader("y\n"))
	if _, _, err := runQuiet(t, "run", "--target", "dev"); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("the run: %v", err)
	}
	if got := rt.took(); got != "run db, run web, run agent" {
		t.Errorf("did %s", got)
	}
}

// A target that lost its stack stops the services the next time it boots.
func TestATargetThatLostItsStackStopsIt(t *testing.T) {
	rt := stackHost(t, nil)
	approveDev(t)
	rt.took()
	writeProjectFile(t, brigfile.FileName, strings.Replace(stackBrigfile, "    stack: {file: compose.yaml, policies: [registry]}\n", "", 1))
	approveDev(t, "--recreate")
	if got := rt.took(); !strings.Contains(got, "rm web, stop db, rm db, net down, run agent") {
		t.Errorf("did %s", got)
	}
}

// stop and rm take the services with the sandbox, and rm --all does, also for
// services whose session is gone.
func TestTheStackGoesWithItsSession(t *testing.T) {
	const down = "stop web, rm web, stop db, rm db, net down"
	for _, c := range []struct {
		line []string
		want string
	}{
		{[]string{"stop", "--target", "dev"}, "stop agent, " + down},
		{[]string{"rm", "--target", "dev"}, "stop agent, rm agent, " + down},
		{[]string{"rm", "--all", "-y"}, down + ", stop agent, rm agent"},
	} {
		t.Run(strings.Join(c.line, " "), func(t *testing.T) {
			rt := stackHost(t, nil)
			approveDev(t)
			rt.took()
			if _, stderr, err := runQuiet(t, c.line...); err != nil {
				t.Fatalf("%v\n%s", err, stderr)
			}
			if got := rt.took(); got != c.want {
				t.Errorf("did %s, want %s", got, c.want)
			}
		})
	}
	t.Run("killed before the sandbox", func(t *testing.T) {
		rt := stackHost(t, nil)
		approveDev(t)
		delete(rt.have, sessionSandbox(t))
		if _, err := wrap.ForgetProject(sessionSandbox(t)); err != nil {
			t.Fatal(err)
		}
		rt.took()
		_, _, err := runQuiet(t, "rm", "--target", "dev")
		exitOf(t, err, 3)
		if got := rt.took(); got != down {
			t.Errorf("did %s, want %s", got, down)
		}
		_, _, err = runQuiet(t, "rm", "--target", "dev")
		if err == nil || !strings.Contains(err.Error(), "brig has no record") || rt.took() != "" {
			t.Errorf("the second rm: %v", err)
		}
	})
}

// The network of a stack is one of a few. A session that never booted, and
// whose services are stopped, still holds one, and rm gives it back.
func TestRemovingAStoppedStackWithNoSessionFreesItsNetwork(t *testing.T) {
	rt := stackHost(t, nil)
	approveDev(t)
	session := sessionSandbox(t)
	delete(rt.have, session)
	if _, err := wrap.ForgetProject(session); err != nil {
		t.Fatal(err)
	}
	if _, stderr, err := runQuiet(t, "stop", "--target", "dev"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if left, err := stack.Of(session); err != nil || len(left) != 0 {
		t.Fatalf("stop left %v, %v", left, err)
	}
	rt.took()
	_, _, err := runQuiet(t, "rm", "--target", "dev")
	exitOf(t, err, 3)
	if got := rt.took(); got != "net down" {
		t.Errorf("did %s", got)
	}
	if held, err := stack.Recorded(session); err != nil || held {
		t.Errorf("the stack is still recorded: %v, %v", held, err)
	}
}

// A stack whose session is on another runtime is not removed from this one,
// which would find no service and forget the ones that run there.
func TestRemovingEverythingLeavesAStackOfAnotherRuntime(t *testing.T) {
	rt := stackHost(t, nil)
	approveDev(t)
	path, err := runtime.StackRecord(sessionSandbox(t))
	if err != nil {
		t.Fatal(err)
	}
	other := &recordingRuntime{}
	withRuntime(t, &otherRuntime{targetRuntime{recordingRuntime: *other, have: map[string]bool{}}})
	rt.took()
	if _, stderr, err := runQuiet(t, "rm", "--all", "-y"); err != nil {
		t.Fatalf("%v\n%s", err, stderr)
	}
	if !there(path) || rt.took() != "" {
		t.Error("the stack of the other runtime was forgotten")
	}
}

// otherRuntime is a runtime of another kind, with no sandboxes.
type otherRuntime struct{ targetRuntime }

func (*otherRuntime) Kind() string { return "other" }

// ls, info and logs show the services under their session, and never as
// sessions brig does not know.
func TestTheServicesAreShownWithTheirSession(t *testing.T) {
	rt := stackHost(t, nil)
	approveDev(t)
	agent := sessionSandbox(t)
	db := stack.SandboxName(agent, "db")
	rows := sandboxRows(mustList(t, rt), rt)
	var table, refs strings.Builder
	printListing(&table, io.Discard, rows)
	out := table.String()
	if strings.Contains(out, "unknown") {
		t.Errorf("ls takes a service for a session:\n%s", out)
	}
	a, d := strings.Index(out, agent), strings.Index(out, db)
	if a < 0 || d < a || !strings.Contains(out, "service db of target dev in ") {
		t.Errorf("ls does not list db under its session:\n%s", out)
	}
	list := sandboxListData(rows, rt)
	found := false
	for _, s := range list.Sandboxes {
		if s.Sandbox == db {
			found = s.Project == nil && s.Service != nil && *s.Service == sandboxServiceJSON{Name: "db", Session: agent}
		}
	}
	if !found {
		t.Errorf("ls --json does not say what %s is: %+v", db, list)
	}
	if printRefs(&refs, rows); refs.String() != "" {
		t.Errorf("ls -q: %q", refs.String())
	}
	if out, _, err := runQuiet(t, "info", "--target", "dev"); err != nil || !strings.Contains(out, "db running (sandbox "+db+")") {
		t.Errorf("info: %v\n%s", err, out)
	}
	if out, _, err := runQuiet(t, "logs", "--target", "dev", "--service", "db"); err != nil || out != "log of db\n" {
		t.Errorf("logs: %v\n%s", err, out)
	}
	_, _, err := runQuiet(t, "logs", "--target", "dev", "--service=nope")
	exitOf(t, err, 3)
	if !strings.Contains(err.Error(), "It runs db, web") {
		t.Errorf("logs of a service that is not there: %v", err)
	}
	_, _, err = runQuiet(t, "logs", "--service", "db")
	exitOf(t, err, 2)
}
