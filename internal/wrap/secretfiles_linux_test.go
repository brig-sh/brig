package wrap

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/runtime"
)

// shellGuest runs the guest's commands on this machine, with the real scripts
// and real files. Its stdin arrives in pieces with a pause between them, which
// keeps a write open long enough to be raced.
type shellGuest struct {
	runtime.Runtime
	// bin, when set, is a directory searched before the rest of PATH.
	bin string
}

func (g *shellGuest) Kind() string { return "hull" }
func (g *shellGuest) MaxFeed() int { return 0 }

func (g *shellGuest) Output(spec runtime.ExecSpec) (string, error) {
	out, err := exec.Command(spec.Cmd[0], spec.Cmd[1:]...).Output()
	if err != nil {
		// As hull: a command that failed answers with its status alone.
		return "", err
	}
	return string(out), nil
}

func (g *shellGuest) Feed(spec runtime.ExecSpec) error {
	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	if g.bin != "" {
		cmd.Env = append(os.Environ(), "PATH="+g.bin+":"+os.Getenv("PATH"))
	}
	cmd.Stdin = &slowReader{r: spec.Stdin}
	var errb bytes.Buffer
	cmd.Stderr = &errb
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return nil
}

type slowReader struct{ r io.Reader }

func (s *slowReader) Read(p []byte) (int, error) {
	time.Sleep(500 * time.Microsecond)
	return s.r.Read(p[:min(len(p), 512)])
}

const tmpfsMagic = 0x01021994

func onTmpfs(t *testing.T, path string) bool {
	t.Helper()
	var fs syscall.Statfs_t
	if err := syscall.Statfs(path, &fs); err != nil {
		t.Fatal(err)
	}
	return fs.Type == tmpfsMagic
}

// hostShareDir is a directory on a filesystem that is not a tmpfs, in the part
// a host-mounted directory has in a guest.
func hostShareDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if !onTmpfs(t, dir) {
		return dir
	}
	// /var/tmp is on disk where TMPDIR is a tmpfs, and is outside the source
	// tree, so a run that is killed leaves nothing in the checkout.
	dir, err := os.MkdirTemp("/var/tmp", "brig-hostshare")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	if onTmpfs(t, dir) {
		t.Skip("TMPDIR and /var/tmp are both on a tmpfs")
	}
	return dir
}

// raceConfig is a Config whose credential path is in a new directory on
// /dev/shm. The guest user is the one the test runs as, which can replace any
// entry of that directory, as root can in a guest that runs its agent as root.
func raceConfig(t *testing.T, g *shellGuest) (c *Config, tmpfs string) {
	t.Helper()
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat("/dev/shm"); err != nil || !info.IsDir() || !onTmpfs(t, "/dev/shm") {
		t.Skip("/dev/shm is not a tmpfs here")
	}
	if tmpfs, err = os.MkdirTemp("/dev/shm", "brig-race"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpfs) })
	c = bindingConfig(t, volumeProfile)
	c.Runtime = g
	c.Profile.GuestHome = "/home/" + me.Username
	for i := range c.Profile.Volumes {
		if c.Profile.Volumes[i].Path == ".claude" {
			c.Profile.Volumes[i].At = filepath.Join(tmpfs, "claude")
		}
	}
	return c, tmpfs
}

func TestTheCredentialScriptWritesTheFile(t *testing.T) {
	c, tmpfs := raceConfig(t, &shellGuest{})
	dir := filepath.Join(tmpfs, "claude")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, ".credentials.json")
	if err := os.WriteFile(target, []byte("a credential from the last run"), 0o644); err != nil {
		t.Fatal(err)
	}
	value := strings.Repeat("v", 5000)
	// Not 0600, which the umask of the script gives on its own.
	c.Profile.Files[0].Mode = "0640"
	c.secrets = creds.Resolution{Values: map[string]string{"cred": value}}
	if err := c.writeSecretFile(c.Profile.Files[0]); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != value {
		t.Errorf("the file holds %d bytes, %v; want %d", len(got), err, len(value))
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("mode = %v, %v", info.Mode(), err)
	}
}

func TestACredentialPathOffTheTmpfsIsRefused(t *testing.T) {
	c, _ := raceConfig(t, &shellGuest{})
	host := hostShareDir(t)
	for i := range c.Profile.Volumes {
		if c.Profile.Volumes[i].Path == ".claude" {
			c.Profile.Volumes[i].At = host
		}
	}
	old := filepath.Join(host, ".credentials.json")
	if err := os.WriteFile(old, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
	err := c.writeSecretFile(c.Profile.Files[0])
	if err == nil || !strings.Contains(err.Error(), "ephemeral mount") {
		t.Fatalf("err = %v, want a refusal that names the mount", err)
	}
	if got, err := os.ReadFile(old); err != nil || string(got) != "keep" {
		t.Errorf("the file there holds %q, %v; want it untouched", got, err)
	}
}

// nestedConfig is a Config that delivers n with the guest's real shell, into a
// new directory on /dev/shm that stands in for the tmpfs. The account of the
// test cannot chown to root, so a chown first on PATH writes down what it was
// asked and gives the path to that account, following a link or not as asked.
// chowns reads what it wrote.
func nestedConfig(t *testing.T, n nestedCredential) (c *Config, base, me string, chowns func() []string) {
	t.Helper()
	g := &shellGuest{}
	_, base = raceConfig(t, g)
	account, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	me = account.Username
	c = bindingConfig(t, n.profile(""))
	c.Runtime = g
	c.Profile.GuestHome = "/home/" + me
	c.Profile.Volumes[0].At = filepath.Join(base, "state")
	if err := os.Mkdir(filepath.Join(base, "state"), 0o700); err != nil {
		t.Fatal(err)
	}
	real, err := exec.LookPath("chown")
	if err != nil {
		t.Fatal(err)
	}
	bin := t.TempDir()
	log := filepath.Join(bin, "log")
	script := "#!/bin/sh\nprintf '%s\\n' \"$*\" >> " + log + "\nh=\n" +
		"[ \"$1\" != -h ] || { h=-h; shift; }\n[ \"$1\" != -- ] || shift\n" +
		"exec " + real + " $h " + me + " \"$2\"\n"
	if err := os.WriteFile(filepath.Join(bin, "chown"), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+":"+os.Getenv("PATH"))
	return c, base, me, func() []string {
		b, err := os.ReadFile(log)
		if err != nil && !os.IsNotExist(err) {
			t.Fatal(err)
		}
		return nonEmptyLines(string(b))
	}
}

func TestTheGuestShellMakesTheDirectoriesAboveACredential(t *testing.T) {
	for _, n := range nestedCredentials {
		t.Run(n.path, func(t *testing.T) {
			c, _, _, _ := nestedConfig(t, n)
			for _, value := range []string{"first", "second"} {
				c.secrets = creds.Resolution{Values: map[string]string{"cred": value}}
				if err := c.writeSecretFiles(); err != nil {
					t.Fatalf("the %s value: %v", value, err)
				}
				if got, err := os.ReadFile(c.mountTarget(n.path)); err != nil || string(got) != value {
					t.Errorf("the file holds %q, %v; want %q", got, err, value)
				}
			}
			for _, dir := range n.dirs {
				info, err := os.Lstat(c.mountTarget(dir))
				if err != nil || info.Mode() != os.ModeDir|0o700 {
					t.Errorf("%s is %v, %v; want a directory only its owner can open", dir, info, err)
				}
			}
		})
	}
}

// Delivery runs on a sandbox that is up too, where the agent owns the tree
// under the tmpfs. What it left where a credential's directory belongs must
// stop the run, at whichever level it is: root following a link there would
// change the owner of a directory brig did not make, and write the credential
// into it.
func TestWhatTheAgentLeftAtACredentialDirectoryIsRefused(t *testing.T) {
	plants := map[string]struct {
		want  string
		plant func(path, victim string) error
	}{
		"a link to a directory": {"is a link", func(path, victim string) error {
			return os.Symlink(victim, path)
		}},
		"a link to nothing": {"is a link", func(path, victim string) error {
			return os.Symlink(filepath.Join(victim, "missing"), path)
		}},
		"a file": {"is not a directory", func(path, _ string) error {
			return os.WriteFile(path, []byte("the agent's"), 0o600)
		}},
	}
	for _, n := range nestedCredentials {
		for i, dir := range n.dirs {
			for name, p := range plants {
				t.Run(dir+" is "+name, func(t *testing.T) {
					c, base, me, chowns := nestedConfig(t, n)
					// On the same tmpfs, so the check that a credential
					// lands on one does not refuse it instead.
					victim := filepath.Join(base, "victim")
					if err := os.Mkdir(victim, 0o755); err != nil {
						t.Fatal(err)
					}
					for _, above := range n.dirs[:i] {
						if err := os.Mkdir(c.mountTarget(above), 0o700); err != nil {
							t.Fatal(err)
						}
					}
					planted := c.mountTarget(dir)
					if err := p.plant(planted, victim); err != nil {
						t.Fatal(err)
					}
					before, err := os.Lstat(planted)
					if err != nil {
						t.Fatal(err)
					}
					c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
					err = c.writeSecretFiles()
					if err == nil || !strings.Contains(err.Error(), planted) || !strings.Contains(err.Error(), p.want) {
						t.Errorf("err = %v, want one that says %s %s", err, planted, p.want)
					}
					if left, err := os.ReadDir(victim); err != nil || len(left) != 0 {
						t.Errorf("delivery left %v, %v where the link points", left, err)
					}
					if after, err := os.Lstat(planted); err != nil || !os.SameFile(before, after) {
						t.Errorf("what the agent left was replaced: %v, %v", after, err)
					}
					// The refusal must not cost a live agent the rest of its
					// tree: whatever root took is handed back.
					owner := map[string]string{}
					for _, line := range chowns() {
						f := strings.Fields(line)
						target := f[len(f)-1]
						if target == planted || strings.HasPrefix(target, planted+"/") {
							t.Errorf("chown %s was run on what the agent left", line)
						}
						owner[target] = f[len(f)-2]
					}
					for _, above := range append([]string{n.tmpfs}, n.dirs[:i]...) {
						if got := owner[c.mountTarget(above)]; got != me {
							t.Errorf("%s is left with %q, want it handed back to %s", above, got, me)
						}
					}
				})
			}
		}
	}
}

// writeWatcher calls before ahead of each write of a credential.
type writeWatcher struct {
	*shellGuest
	before func()
}

func (g *writeWatcher) Feed(spec runtime.ExecSpec) error {
	g.before()
	return g.shellGuest.Feed(spec)
}

// A new owner leaves the mode alone, so an agent that opened its directories
// to everyone could still rename what is in them once root has them, and put a
// link where the credential is about to go. It can set that mode until the
// very moment root takes the directory, which the chown here stands in for.
func TestADirectoryTheAgentOpenedIsClosedBeforeTheWrite(t *testing.T) {
	for _, n := range nestedCredentials {
		t.Run(n.path, func(t *testing.T) {
			c, _, _, _ := nestedConfig(t, n)
			chown, err := exec.LookPath("chown")
			if err != nil {
				t.Fatal(err)
			}
			bin := t.TempDir()
			script := "#!/bin/sh\ncase \"$*\" in \"-h root \"*) for last; do :; done; chmod 0777 \"$last\";; esac\n" +
				"exec " + chown + " \"$@\"\n"
			if err := os.WriteFile(filepath.Join(bin, "chown"), []byte(script), 0o755); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PATH", bin+":"+os.Getenv("PATH"))

			writes := 0
			c.Runtime = &writeWatcher{&shellGuest{}, func() {
				writes++
				for _, dir := range append([]string{n.tmpfs}, n.dirs...) {
					info, err := os.Lstat(c.mountTarget(dir))
					if err != nil {
						t.Error(err)
					} else if info.Mode().Perm()&0o022 != 0 {
						t.Errorf("%s is %v as the credential is written, so the agent can swap what is in it",
							dir, info.Mode())
					}
				}
			}}
			c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
			if err := c.writeSecretFiles(); err != nil {
				t.Fatal(err)
			}
			if writes != 1 {
				t.Errorf("the credential was written %d times, want once", writes)
			}
		})
	}
}

// wrapTool puts a tool of the given name first on the guest's PATH. It runs
// the shell line before, the tool itself if real is set, then the line after,
// so a swap lands at a known step of the script.
func wrapTool(t *testing.T, g *shellGuest, name, before, after string, real bool) {
	t.Helper()
	g.bin = t.TempDir()
	tool, err := exec.LookPath(name)
	if err != nil {
		t.Fatal(err)
	}
	run := ":"
	if real {
		run = tool + ` "$@"`
	}
	script := "#!/bin/sh\nset -e\n" + before + "\n" + run + "\n" + after + "\n"
	if err := os.WriteFile(filepath.Join(g.bin, name), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
}

// The shell's noclobber opens an existing file that is not a regular one, so a
// link to a pipe planted between the rm and the create reaches the checks of
// the descriptor. Each one must stop the run with no byte in the pipe.
func TestAPipePlantedBeforeTheCreateNeverTakesTheValue(t *testing.T) {
	for name, want := range map[string]string{
		"on the host share": "it sits on",
		"on the tmpfs":      "must be a regular file",
	} {
		t.Run(name, func(t *testing.T) {
			g := &shellGuest{}
			c, tmpfs := raceConfig(t, g)
			dir := filepath.Join(tmpfs, "claude")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			pipe := filepath.Join(tmpfs, "pipe")
			if name == "on the host share" {
				pipe = filepath.Join(hostShareDir(t), "pipe")
			}
			if err := syscall.Mkfifo(pipe, 0o600); err != nil {
				t.Fatal(err)
			}
			// Open for reading too, so the script's open does not block.
			fd, err := syscall.Open(pipe, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = syscall.Close(fd) }()
			wrapTool(t, g, "rm", "", "ln -s "+pipe+" "+filepath.Join(dir, ".credentials.json"), true)
			c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
			err = c.writeSecretFile(c.Profile.Files[0])
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("err = %v, want one that says %q", err, want)
			}
			buf := make([]byte, 64)
			if n, _ := syscall.Read(fd, buf); n > 0 {
				t.Errorf("the pipe took %q", buf[:n])
			}
		})
	}
}

// A path replaced after the create must not receive the owner or the mode, nor
// answer for the file that is open.
func TestAPathReplacedAfterTheCreateIsNotUsed(t *testing.T) {
	g := &shellGuest{}
	c, tmpfs := raceConfig(t, g)
	dir := filepath.Join(tmpfs, "claude")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	canary := filepath.Join(hostShareDir(t), "canary")
	if err := os.WriteFile(canary, []byte("a host file\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(canary, 0o644); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, ".credentials.json")
	wrapTool(t, g, "chown", "ln -sfn "+canary+" "+target, "", true)
	c.Profile.Files[0].Mode = "0640"
	c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
	if err := c.writeSecretFile(c.Profile.Files[0]); err != nil {
		t.Errorf("the open file was checked through its path: %v", err)
	}
	if info, err := os.Lstat(target); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the path was not replaced: %v, %v", info, err)
	}
	info, err := os.Stat(canary)
	if err != nil || info.Mode().Perm() != 0o644 {
		t.Errorf("the host file has mode %v, %v; want it untouched", info.Mode(), err)
	}
	if body, err := os.ReadFile(canary); err != nil || string(body) != "a host file\n" {
		t.Errorf("the host file holds %q, %v", body, err)
	}
}

// The owner and the mode are checked on the open file, so a chown or a chmod
// that did nothing stops the run before the value is written.
func TestAnOwnerOrModeThatDidNotTakeStopsTheWrite(t *testing.T) {
	for _, tool := range []string{"chown", "chmod"} {
		t.Run(tool, func(t *testing.T) {
			g := &shellGuest{}
			c, tmpfs := raceConfig(t, g)
			dir := filepath.Join(tmpfs, "claude")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			wrapTool(t, g, tool, "", "", false)
			c.Profile.Files[0].Mode = "0640"
			if tool == "chown" {
				// Another account, which the skipped chown never set.
				c.Profile.GuestHome = "/home/nobody"
			}
			c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
			err := c.writeSecretFile(c.Profile.Files[0])
			if err == nil || !strings.Contains(err.Error(), "must be") {
				t.Errorf("err = %v, want one that names the owner and the mode", err)
			}
			if body, _ := os.ReadFile(filepath.Join(dir, ".credentials.json")); len(body) != 0 {
				t.Errorf("the file holds %q", body)
			}
		})
	}
}

// A write that reports success and delivers nothing fails the run.
func TestAValueThatDidNotLandFailsTheRun(t *testing.T) {
	g := &shellGuest{}
	c, tmpfs := raceConfig(t, g)
	if err := os.Mkdir(filepath.Join(tmpfs, "claude"), 0o700); err != nil {
		t.Fatal(err)
	}
	wrapTool(t, g, "cat", "", "", false)
	c.secrets = creds.Resolution{Values: map[string]string{"cred": "SECRET"}}
	err := c.writeSecretFile(c.Profile.Files[0])
	if err == nil || !strings.Contains(err.Error(), "holds 0 bytes") {
		t.Errorf("err = %v, want one that says how much landed", err)
	}
}

// A guest replaces the credential path, or its directory, with a link to a
// host-mounted one while delivery runs. The account of the test stands in for
// guest root: it owns the directory, so it can replace what is in it.
func TestASwappedCredentialPathNeverTakesTheValue(t *testing.T) {
	const secret = "BRIG-SECRET-"
	attacks := map[string]func(target, host string){
		"the file": func(target, host string) {
			_ = os.Remove(target)
			_ = os.Symlink(filepath.Join(host, "canary"), target)
		},
		"the file, for one that does not exist": func(target, host string) {
			_ = os.Remove(target)
			_ = os.Symlink(filepath.Join(host, "new"), target)
		},
		"the directory": func(target, host string) {
			dir := filepath.Dir(target)
			_ = os.Rename(dir, dir+".real")
			_ = os.Symlink(host, dir)
			time.Sleep(200 * time.Microsecond)
			_ = os.Remove(dir)
			_ = os.Rename(dir+".real", dir)
		},
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			c, tmpfs := raceConfig(t, &shellGuest{})
			dir := filepath.Join(tmpfs, "claude")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			host := hostShareDir(t)
			canaries := map[string]string{"canary": "a host file\n", ".credentials.json": "the host's own\n"}
			for file, body := range canaries {
				if err := os.WriteFile(filepath.Join(host, file), []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			target := filepath.Join(dir, ".credentials.json")
			value := strings.Repeat(secret, 600) // 7.2 KB, 15 pieces of stdin

			stop := make(chan struct{})
			var swaps int
			var attacker sync.WaitGroup
			attacker.Add(1)
			go func() {
				defer attacker.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					// Wait for a delivery to create the file, then swap it
					// a little later each time, so the swaps land before
					// the checks, between them and in the write.
					if info, err := os.Lstat(target); err != nil || !info.Mode().IsRegular() {
						time.Sleep(50 * time.Microsecond)
						continue
					}
					time.Sleep(time.Duration(swaps%100) * 250 * time.Microsecond)
					attack(target, host)
					swaps++
				}
			}()
			var delivered, refused int
			for end := time.Now().Add(4 * time.Second); time.Now().Before(end); {
				c.secrets = creds.Resolution{Values: map[string]string{"cred": value}}
				if c.writeSecretFile(c.Profile.Files[0]) == nil {
					delivered++
				} else {
					refused++
				}
			}
			close(stop)
			attacker.Wait()
			t.Logf("%d swaps, %d deliveries through, %d refused", swaps, delivered, refused)
			if swaps < 20 || delivered+refused < 10 {
				t.Errorf("the race did not run: %d swaps against %d deliveries", swaps, delivered+refused)
			}

			entries, err := os.ReadDir(host)
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range entries {
				body, err := os.ReadFile(filepath.Join(host, e.Name()))
				if err != nil {
					t.Fatal(err)
				}
				if strings.Contains(string(body), secret) {
					t.Errorf("%s holds %d bytes of the credential", e.Name(), len(body))
				}
				want, planted := canaries[e.Name()]
				if !planted {
					t.Errorf("delivery created %s outside the tmpfs", e.Name())
				} else if string(body) != want {
					t.Errorf("%s was changed", e.Name())
				}
				delete(canaries, e.Name())
			}
			for file := range canaries {
				t.Errorf("delivery removed %s outside the tmpfs", file)
			}
		})
	}
}
