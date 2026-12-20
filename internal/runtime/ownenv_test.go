package runtime

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// recordingRuntime writes a stand-in runtime binary that appends its own HOME
// and its argv to a log, one call per pair of lines, and returns both paths.
func recordingRuntime(t *testing.T) (bin, log string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("shell stand-in is not portable to windows")
	}
	dir := t.TempDir()
	bin = filepath.Join(dir, "runtime")
	log = filepath.Join(dir, "calls.log")
	script := "#!/bin/sh\n" +
		"{ printf 'home=%s\\n' \"$HOME\"; printf 'argv:'; printf ' %s' \"$@\"; printf '\\n'; } >> '" + log + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

// adapterCalls returns one boot and one exec through an adapter, each carrying
// env to the guest.
func adapterCalls(rt func(bin string) Runtime, env []Var) map[string]func(bin string) error {
	return map[string]func(bin string) error{
		"run": func(bin string) error {
			// vz, which starts no network gateway before the boot.
			return rt(bin).Run(RunSpec{Name: "brig-x", Image: "img", Mem: 1, CPUs: 1, Env: env, Hypervisor: "vz"})
		},
		"exec": func(bin string) error {
			_, err := rt(bin).Output(ExecSpec{Name: "brig-x", Cmd: []string{"true"}, Env: env})
			return err
		},
	}
}

// checkGuestHome runs a boot and an exec that carry the guest HOME next to a
// credential. The runtime must keep the host's HOME, the guest HOME must be on
// its command line, and the credential must not.
func checkGuestHome(t *testing.T, flag string, rt func(bin string) Runtime) {
	host := scratchHome(t)
	t.Setenv("BRIG_ENV_ARGV", "")
	env := []Var{{Name: "HOME", Value: "/root"}, {Name: "GH_TOKEN", Value: "ghp_secret"}}
	for name, call := range adapterCalls(rt, env) {
		t.Run(name, func(t *testing.T) {
			bin, log := recordingRuntime(t)
			if err := call(bin); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(log)
			if err != nil {
				t.Fatal(err)
			}
			got := string(b)
			if !strings.Contains(got, "home="+host+"\n") || strings.Contains(got, "home=/root\n") {
				t.Errorf("the runtime ran with the guest's HOME, want the host's %s:\n%s", host, got)
			}
			if !strings.Contains(got, " "+flag+" HOME=/root ") {
				t.Errorf("the guest HOME is not on the command line as %s HOME=/root:\n%s", flag, got)
			}
			if strings.Contains(got, "ghp_secret") {
				t.Errorf("a credential reached the command line:\n%s", got)
			}
		})
	}
}

// hull resolves its store under the HOME it runs with. Given the guest's, it
// tries to create /root on the sealed system volume and every boot and exec
// fails (#337).
func TestHullRunsWithTheHostHome(t *testing.T) {
	checkGuestHome(t, "--env", func(bin string) Runtime { return &hull{bin: bin} })
}

// A rootless nerdctl reads its registry config under the HOME it runs with,
// and a normal user cannot open /root/work/.docker/config.json.
func TestNerdctlRunsWithTheHostHome(t *testing.T) {
	checkGuestHome(t, "-e", func(bin string) Runtime { return &nerdctl{bin: bin} })
}

// A stored secret bound to HOME is refused before the runtime is started, on
// both adapters and on both paths. See splitEnv.
func TestAStoredSecretTheRuntimeReadsStartsNothing(t *testing.T) {
	// A failed hull boot withdraws the sandbox's publications, which reads the
	// gateway state under HOME. The directory and the socket are emptied after
	// scratchHome so that it is HOME the lookup falls back to.
	scratchHome(t)
	t.Setenv("BRIG_GATEWAY_DIR", "")
	t.Setenv("BRIG_GATEWAY_SOCK", "")
	env := []Var{{Name: "HOME", Value: "sk-fromkeychain", Secret: true}}
	adapters := map[string]func(bin string) Runtime{
		"hull":    func(bin string) Runtime { return &hull{bin: bin} },
		"nerdctl": func(bin string) Runtime { return &nerdctl{bin: bin} },
	}
	for kind, rt := range adapters {
		for name, call := range adapterCalls(rt, env) {
			t.Run(kind+" "+name, func(t *testing.T) {
				bin, log := recordingRuntime(t)
				err := call(bin)
				if err == nil || !strings.Contains(err.Error(), "HOME") {
					t.Errorf("want a refusal naming HOME, got %v", err)
				}
				if _, statErr := os.Stat(log); !errors.Is(statErr, fs.ErrNotExist) {
					t.Errorf("the runtime was started anyway")
				}
			})
		}
	}
}

// recordHomes has the double also write, for each call, its verb and the HOME
// it ran with to a file of their own, and returns that file.
func recordHomes(t *testing.T, d *hullDouble) string {
	t.Helper()
	homes := filepath.Join(filepath.Dir(d.log), "homes")
	blob, err := os.ReadFile(d.bin)
	if err != nil {
		t.Fatal(err)
	}
	shebang, rest, _ := strings.Cut(string(blob), "\n")
	script := shebang + "\nprintf '%s home=%s\\n' \"$1\" \"$HOME\" >> '" + homes + "'\n" + rest
	if err := os.WriteFile(d.bin, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return homes
}

// hull on Linux reads its store under the HOME it runs with too. The boot
// goes through Run and joins the shared gateway, so the gateway hull starts
// for it is asked as well as `hull run`: every one of them keeps the host's
// HOME. The guest HOME is on the command line and the credential is not.
func TestLinuxHullRunsWithTheHostHome(t *testing.T) {
	t.Setenv("BRIG_ENV_ARGV", "")
	env := []Var{{Name: "HOME", Value: "/root"}, {Name: "GH_TOKEN", Value: "ghp_secret"}}
	for name, c := range map[string]struct {
		call  func(h *hull) error
		verbs []string // the calls that must be among those made
	}{
		"run": {func(h *hull) error {
			return h.Run(RunSpec{Name: "brig-x", Image: "img", Mem: 1, CPUs: 1, Env: env})
		}, []string{"network-gateway", "run"}},
		"exec": {func(h *hull) error {
			_, err := h.Output(ExecSpec{Name: "brig-x", Cmd: []string{"true"}, Env: env})
			return err
		}, []string{"exec"}},
	} {
		t.Run(name, func(t *testing.T) {
			h, d := newLinuxHullDouble(t, egressHelp, "0")
			host := os.Getenv("HOME")
			homes := recordHomes(t, d)
			if err := c.call(h); err != nil {
				t.Fatal(err)
			}
			blob, err := os.ReadFile(homes)
			if err != nil {
				t.Fatal(err)
			}
			seen := map[string]bool{}
			for _, line := range strings.Split(strings.TrimSpace(string(blob)), "\n") {
				verb, home, _ := strings.Cut(line, " home=")
				seen[verb] = true
				if home != host {
					t.Errorf("hull %s ran with HOME=%s, want the host's %s", verb, home, host)
				}
			}
			for _, verb := range c.verbs {
				if !seen[verb] {
					t.Errorf("hull was never run as %s, so its HOME was not checked:\n%s", verb, blob)
				}
			}
			got := d.calls()
			if !strings.Contains(got, " --env HOME=/root ") {
				t.Errorf("the guest HOME is not on the command line as --env HOME=/root:\n%s", got)
			}
			if strings.Contains(got, "ghp_secret") {
				t.Errorf("a credential reached the command line:\n%s", got)
			}
		})
	}
}

// A stored secret bound to a name the runtime reads is refused on hull on
// Linux as well: offline, on the shared gateway, on a gateway of its own, and
// on an exec. A networked boot joins its gateway before the command line is
// built, so what must not happen there is `hull run`; offline and on an exec
// nothing is started at all. The gateway of its own that the refused boot
// started has no guest behind it, and is given back.
func TestAStoredSecretTheRuntimeReadsStartsNothingOnLinuxHull(t *testing.T) {
	for _, name := range []string{"HOME", "PATH", "TMPDIR", "XDG_CONFIG_HOME"} {
		env := []Var{{Name: name, Value: "sk-fromkeychain", Secret: true}}
		for _, net := range []string{"none", "shared", "isolated", "exec"} {
			t.Run(name+" "+net, func(t *testing.T) {
				scratchIsolatedDir(t)
				shared, err := gatewaySocket()
				if err != nil {
					t.Fatal(err)
				}
				own := mustSocket(t, "brig-x")
				t.Cleanup(func() { killGatewaysOn(shared); killGatewaysOn(own) })
				h, d := helperHull(t, nil)
				if net == "exec" {
					_, err = h.Output(ExecSpec{Name: "brig-x", Cmd: []string{"true"}, Env: env})
				} else {
					err = h.Run(RunSpec{Name: "brig-x", Image: "img", Mem: 1, CPUs: 1, Net: net, Env: env})
				}
				if err == nil || !strings.Contains(err.Error(), name+" cannot come from a stored secret") {
					t.Errorf("want a refusal naming %s, got %v", name, err)
				}
				if bootedOn(d) {
					t.Errorf("hull was asked to boot: %q", d.calls())
				}
				switch net {
				case "none", "exec":
					if got := d.calls(); got != "" {
						t.Errorf("the runtime was started anyway: %q", got)
					}
				case "isolated":
					if !d.called("network-gateway --socket " + own + " ") {
						t.Fatalf("the boot started no gateway of its own, so this proves nothing: %q", d.calls())
					}
					if gws := gatewaysOn(t, own); len(gws) != 0 {
						t.Errorf("the gateway of the refused boot is still running: %q", gws)
					}
				}
			})
		}
	}
}
