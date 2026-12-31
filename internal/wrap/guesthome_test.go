package wrap

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
)

// underDir reports whether the slash path p is dir or inside it.
func underDir(p, dir string) bool {
	return p == dir || strings.HasPrefix(p, strings.TrimSuffix(dir, "/")+"/")
}

// The promise in one list: the runtime is handed no host directory at the
// guest home. A profile that keeps nothing shares the project alone, or
// nothing at all, and one that keeps paths adds its persist directory at a
// guest path of brig's own. The whole list is asserted, so a share that came
// back under any guest path fails here.
func TestNoRunSharesAHostDirectoryAsTheGuestHome(t *testing.T) {
	for _, tc := range []struct {
		name    string
		kept    bool
		project bool
	}{
		{"keeps nothing, no project", false, false},
		{"keeps nothing, a project", false, true},
		{"keeps a path, no project", true, false},
		{"keeps a path, a project", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rt := &livenessRuntime{}
			c := livenessConfig(t, rt)
			if tc.kept {
				c = livenessKeptConfig(t, rt)
			}
			var want []runtime.Share
			if tc.kept {
				want = append(want, runtime.Share{Host: c.Workspace, Guest: "/brig/persist"})
			}
			if tc.project {
				project := filepath.Join(t.TempDir(), "proj")
				mustMkdir(t, project)
				mustMountProject(t, c, project)
				want = append(want, runtime.Share{Host: project, Guest: "/work/proj"})
			}
			if err := c.EnsureRunning(creds.Set{}); err != nil {
				t.Fatalf("the run failed: %v", err)
			}
			if !slices.Equal(rt.spec.Shares, want) {
				t.Fatalf("shares = %+v, want exactly %+v", rt.spec.Shares, want)
			}
			home := c.Profile.GuestHome
			for _, s := range rt.spec.Shares {
				if underDir(s.Guest, home) || underDir(home, s.Guest) {
					t.Errorf("the share %+v is the guest home, in it or over it", s)
				}
				if s.ReadOnly {
					continue
				}
				if s.Host != c.Workspace && s.Host != c.Project {
					t.Errorf("the guest can write %s, which is neither the persist directory nor the project", s.Host)
				}
			}
			if len(rt.spec.Tmpfs) != 0 {
				t.Errorf("hull was handed create-time mounts: %v", rt.spec.Tmpfs)
			}
		})
	}
}

// A runtime that takes its mounts at create time gets each kept path as a
// share of its own. Every one of them comes from inside the persist
// directory, and none is the guest home: the home stays on the sandbox's own
// disk on that path too.
func TestCreateTimeVolumesNeverShareTheGuestHome(t *testing.T) {
	g := newGuestFake()
	g.kind = "other"
	c := deliveryConfig(t, g)
	_, volumes := c.createTimeVolumes(c.Workspace)
	shares := c.shares(c.Workspace, "", volumes)
	if len(shares) != 3 || shares[0] != (runtime.Share{Host: c.Workspace, Guest: "/brig/persist"}) {
		t.Fatalf("shares = %+v, want the persist directory and the two kept paths", shares)
	}
	for _, s := range shares {
		if s.Guest == c.Profile.GuestHome {
			t.Errorf("the guest home is a share: %+v", s)
		}
		if !underDir(filepath.ToSlash(s.Host), filepath.ToSlash(c.Workspace)) {
			t.Errorf("the share %+v comes from outside the persist directory", s)
		}
	}
	// A profile that keeps nothing hands that runtime nothing either.
	plain := bindingConfig(t, "")
	plain.Runtime = g
	if tmpfs, volumes := plain.createTimeVolumes(plain.Workspace); len(tmpfs)+len(plain.shares(plain.Workspace, "", volumes)) != 0 {
		t.Errorf("a profile that keeps nothing was handed %v and %v", tmpfs, volumes)
	}
}

// A link planted at a kept path, or at a directory above one, is refused by
// every host-side step that would write or bind through it: the volume
// targets before the boot, the second look through the held root, and the
// seeding of the state file and of the host's skills. Nothing is created or
// written where the link leads.
func TestALinkPlantedAtAKeptPathIsRefusedByEveryHostWrite(t *testing.T) {
	for _, at := range []string{".claude", ".claude/skills", ".claude/.claude.json"} {
		t.Run(at, func(t *testing.T) {
			ws, outside := t.TempDir(), t.TempDir()
			if err := os.WriteFile(filepath.Join(outside, "keep"), []byte("host"), 0o600); err != nil {
				t.Fatal(err)
			}
			target := outside
			if at == ".claude/.claude.json" {
				target = filepath.Join(outside, "keep")
			}
			plantLink(t, ws, at, target)

			skills := t.TempDir()
			mustMkdir(t, filepath.Join(skills, "mine"))
			if err := os.WriteFile(filepath.Join(skills, "mine", "SKILL.md"), []byte("skill"), 0o644); err != nil {
				t.Fatal(err)
			}
			c := testConfig(t, ws, ws)
			c.Runtime = newGuestFake()
			c.HostConfig = []hostSeed{{Host: skills, Rel: ".claude/skills"}}

			if err := c.prepareVolumeTargets(); !errors.Is(err, errPlantedSymlink) {
				t.Errorf("prepareVolumeTargets = %v, want the planted link refused", err)
			}
			if err := c.PrepareWorkspace(); !errors.Is(err, errPlantedSymlink) {
				t.Errorf("PrepareWorkspace = %v, want the planted link refused", err)
			}
			r := mustRoot(t, c)
			if err := c.ensureVolumeTargets(r); !errors.Is(err, errPlantedSymlink) {
				t.Errorf("ensureVolumeTargets = %v, want the planted link refused", err)
			}

			entries, err := os.ReadDir(outside)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != 1 || entries[0].Name() != "keep" {
				t.Errorf("a host write went through the link: %v", entries)
			}
			if b, _ := os.ReadFile(filepath.Join(outside, "keep")); string(b) != "host" {
				t.Errorf("the file behind the link changed: %q", b)
			}
		})
	}
}

// guestOnlyOnboarding is a profile whose state file is not a kept path, so it
// exists only in the guest.
const guestOnlyOnboarding = `
onboarding:
  file: .agent/state.json
  seed:
    hasCompletedOnboarding: true
  trustKey: [projects, trusted]
`

// A state file the profile does not keep is in the guest, so brig seeds it
// there, as the image's user, at every boot, with the trust entry of this
// run's directory in it. Nothing of it is written on the host.
func TestOnboardingOutsideAKeptPathIsSeededInTheGuest(t *testing.T) {
	g := newGuestFake()
	c := bindingConfig(t, guestOnlyOnboarding)
	c.Runtime = g
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(c.Workspace, ".agent")); !os.IsNotExist(err) {
		t.Errorf("the state file was seeded on the host, where no guest reads it: %v", err)
	}
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	blob, ok := g.seeds["/home/x/.agent/state.json"]
	if !ok {
		t.Fatalf("no seed was fed to the guest: %v\n%s", g.seeds, strings.Join(g.log, "\n"))
	}
	var doc struct {
		Done     bool `json:"hasCompletedOnboarding"`
		Projects map[string]struct {
			Trusted bool `json:"trusted"`
		} `json:"projects"`
	}
	if err := json.Unmarshal(blob, &doc); err != nil {
		t.Fatalf("the seed is not JSON: %v\n%s", err, blob)
	}
	if !doc.Done || !doc.Projects["/home/x"].Trusted {
		t.Errorf("seed = %s, want the profile's seed and the home trusted", blob)
	}

	// With trust off the directory is left for the agent to ask about.
	c.TrustWorkspace = false
	blob, err := c.onboardingSeed()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(blob), "projects") {
		t.Errorf("BRIG_TRUST_WORKSPACE=0 still trusted a directory: %s", blob)
	}
}

// A state file the profile keeps is on the host, where PrepareWorkspace seeds
// it through the root. Feeding it to the guest as well would write it twice,
// the second time over the bind.
func TestOnboardingAtAKeptPathIsSeededOnTheHostOnly(t *testing.T) {
	c, ws := stateConfig(t)
	g := newGuestFake()
	c.Runtime = g
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(ws, ".claude", ".claude.json")); err != nil {
		t.Errorf("the kept state file was not seeded on the host: %v", err)
	}
	if err := c.deliverOnboarding(); err != nil {
		t.Fatal(err)
	}
	if len(g.seeds) != 0 || len(g.log) != 0 {
		t.Errorf("a kept state file was also written in the guest: %v", g.log)
	}
}

// skillsDir is a host agent config directory with a skill, a link and a FIFO.
func skillsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	mustMkdir(t, filepath.Join(dir, "mine"))
	if err := os.WriteFile(filepath.Join(dir, "mine", "SKILL.md"), []byte("skill"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/passwd", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(dir, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// tarNames reads an archive into its entries, by name, with the link target
// or the body of each.
func tarNames(t *testing.T, blob []byte) map[string]string {
	t.Helper()
	out := map[string]string{}
	tr := tar.NewReader(bytes.NewReader(blob))
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink:
			out[hdr.Name] = "-> " + hdr.Linkname
		case tar.TypeDir:
			out[hdr.Name] = "dir"
		default:
			body, _ := io.ReadAll(tr)
			out[hdr.Name] = string(body)
		}
		if hdr.Uid != 0 || hdr.Gid != 0 || hdr.Uname != "" {
			t.Errorf("%s carries the host's owner (%d:%d %q)", hdr.Name, hdr.Uid, hdr.Gid, hdr.Uname)
		}
	}
}

// A link in the host's skills is packed as a link, never followed: resolving
// it would copy whatever it aimed at into the guest. A FIFO is left out,
// since reading one would block the run.
func TestTarTreeKeepsALinkALinkAndSkipsAFIFO(t *testing.T) {
	blob, n, err := tarTree(skillsDir(t))
	if err != nil {
		t.Fatal(err)
	}
	got := tarNames(t, blob)
	want := map[string]string{"mine/": "dir", "mine/SKILL.md": "skill", "link": "-> /etc/passwd"}
	if n != len(want) || len(got) != len(want) {
		t.Fatalf("packed %d entries %v, want %v", n, got, want)
	}
	for name, body := range want {
		if got[name] != body {
			t.Errorf("%s = %q, want %q", name, got[name], body)
		}
	}
	// A directory that has gone since the run resolved it packs nothing and
	// fails nothing.
	if blob, n, err := tarTree(filepath.Join(t.TempDir(), "gone")); err != nil || n != 0 || blob != nil {
		t.Errorf("a missing directory packed %d entries, err %v", n, err)
	}
}

// --skills for a directory the profile does not keep copies it into the
// guest, as an archive on stdin of one exec run as the image's user. For a
// directory the profile keeps it is copied on the host, into the persist
// directory, and the guest is fed nothing.
func TestHostConfigGoesToTheGuestUnlessTheProfileKeepsIt(t *testing.T) {
	skills := skillsDir(t)

	g := newGuestFake()
	c := bindingConfig(t, "")
	c.Runtime = g
	c.HostConfig = []hostSeed{{Host: skills, Rel: ".agent/skills"}}
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(c.Workspace, ".agent")); !os.IsNotExist(err) {
		t.Errorf("the skills were copied onto the host, where no guest reads them: %v", err)
	}
	if err := c.deliverHostConfig(); err != nil {
		t.Fatal(err)
	}
	blob, ok := g.seeds["/home/x/.agent/skills"]
	if !ok {
		t.Fatalf("the skills were not fed to the guest: %s", strings.Join(g.log, "\n"))
	}
	if got := tarNames(t, blob); got["mine/SKILL.md"] != "skill" {
		t.Errorf("the archive holds %v", got)
	}

	kept := newGuestFake()
	k := deliveryConfig(t, kept)
	k.HostConfig = []hostSeed{{Host: skills, Rel: ".claude/sessions"}}
	kept.log = nil
	if err := k.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(filepath.Join(k.Workspace, ".claude", "sessions", "mine", "SKILL.md")); err != nil || string(b) != "skill" {
		t.Errorf("the skills were not copied into the persist directory: %q, %v", b, err)
	}
	if err := k.deliverHostConfig(); err != nil {
		t.Fatal(err)
	}
	if len(kept.seeds) != 0 || len(kept.log) != 0 {
		t.Errorf("a kept directory was also copied in the guest: %v", kept.log)
	}
}

// An archive larger than an old hull carries in one exec is refused before
// anything is fed, with the limit named. A second feed would be a second
// archive, and half a skill is worse than none.
func TestHostConfigOverTheFeedLimitIsRefused(t *testing.T) {
	g := newGuestFake()
	g.feedLimit = 64
	c := bindingConfig(t, "")
	c.Runtime = g
	c.HostConfig = []hostSeed{{Host: skillsDir(t), Rel: ".agent/skills"}}
	err := c.deliverHostConfig()
	if err == nil || !strings.Contains(err.Error(), "at most 64") {
		t.Fatalf("err = %v, want one that names the limit", err)
	}
	if len(g.seeds) != 0 {
		t.Errorf("part of the skills was fed: %v", g.seeds)
	}
}

// markerGuest answers the marker read with a fixed word, and nothing else.
type markerGuest struct {
	runtime.Runtime
	answer string
	err    error
	spec   runtime.ExecSpec
}

func (g *markerGuest) Output(spec runtime.ExecSpec) (string, error) {
	g.spec = spec
	return g.answer, g.err
}

// What a running guest says about its mounts. A home that is a mount point
// is a sandbox an older brig booted on a home share, whatever else it reads.
// A profile that keeps nothing has no share to ask about, so a guest that
// says nothing matches. One that keeps a path must read back the marker of
// its persist directory, from the share and not from the home.
func TestReadGuestMarker(t *testing.T) {
	const marker = "/state/persist/brig-x:42"
	for _, tc := range []struct {
		name       string
		kept       bool
		answer     string
		want       workspaceMount
		homeShared bool
	}{
		{"keeps nothing, nothing said", false, "", mountMatches, false},
		{"keeps nothing, home is a mount", false, "home-mounted\n", mountStale, true},
		{"keeps a path, the marker", true, marker + "\n", mountMatches, false},
		{"keeps a path, another marker", true, "/elsewhere:7\n", mountStale, false},
		{"keeps a path, nothing said", true, "", mountStale, false},
		{"keeps a path, home is a mount", true, "home-mounted\n" + marker + "\n", mountStale, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := ""
			if tc.kept {
				body = volumeProfile
			}
			c := bindingConfig(t, body)
			g := &markerGuest{answer: tc.answer}
			c.Runtime = g
			got, err := c.readGuestMarker([]byte(marker + "\n"))
			if err != nil || got != tc.want {
				t.Errorf("readGuestMarker = %v, %v, want %v", got, err, tc.want)
			}
			if c.homeShared != tc.homeShared {
				t.Errorf("homeShared = %v, want %v", c.homeShared, tc.homeShared)
			}
			wantPath := ""
			if tc.kept {
				wantPath = "/brig/persist/" + markerFile
			}
			if n := len(g.spec.Cmd); n < 2 || g.spec.Cmd[n-2] != wantPath || g.spec.Cmd[n-1] != "/home/x" {
				t.Errorf("the guest was asked %q, want the marker %q and the home", g.spec.Cmd, wantPath)
			}
			if tc.homeShared && !strings.Contains(c.staleMountReason(), "older brig") {
				t.Errorf("the restart is explained as %q", c.staleMountReason())
			}
		})
	}
	// An exec that failed is not an answer.
	c := bindingConfig(t, volumeProfile)
	c.Runtime = &markerGuest{err: errors.New("exit status 1")}
	if got, err := c.readGuestMarker([]byte(marker)); err == nil || got != mountUnknown {
		t.Errorf("a failed read answered %v, %v", got, err)
	}
}

// The script itself, on this machine: it prints the marker when it is given
// one, nothing when the file is gone, and nothing at all for a profile that
// keeps nothing, with the exec succeeding each time.
func TestTheMarkerReadScriptAnswersWithAnEmptyLineForNoMarker(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, markerFile)
	if err := os.WriteFile(file, []byte("the marker\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for arg, want := range map[string]string{file: "the marker", filepath.Join(dir, "gone"): "", "": ""} {
		g := &gitGuest{}
		out, err := g.Output(runtime.ExecSpec{Cmd: []string{"sh", "-c",
			markerReadScript + "\nexit 0", "sh", arg, "/no/such/home"}})
		// The loop's own complaint about a missing /proc is not an answer.
		var lines []string
		for _, l := range nonEmptyLines(out) {
			if !strings.Contains(l, "/proc/self/mountinfo") {
				lines = append(lines, l)
			}
		}
		if err != nil || strings.Join(lines, "\n") != want {
			t.Errorf("marker %q: read %q, %v, want %q", arg, lines, err, want)
		}
	}
}

// A check the boot of the running sandbox did not make is made on attach,
// and only that one: the boot record names what the home passed.
func TestUncheckedAtBootIsWhatTheBootRecordLacks(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
	if got := cfg.uncheckedAtBoot(); !slices.Equal(got, []string{"aws"}) {
		t.Errorf("with no boot record the unchecked are %v, want [aws]", got)
	}
	if err := updateBoots(func(all map[string]BootRecord) bool {
		all[cfg.VMName] = BootRecord{BootedAt: time.Now().UTC(), HomeChecks: []string{"aws"}}
		return true
	}); err != nil {
		t.Fatal(err)
	}
	if got := cfg.uncheckedAtBoot(); len(got) != 0 {
		t.Errorf("a check the boot passed is made again: %v", got)
	}
}

// The identity check names what the guest reported, with its path in the
// home, asks as root, and looks at every file an identity can come from.
// A run with no check asks the guest nothing.
func TestGuestIdentityRefusalNamesTheFile(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	g := &markerGuest{answer: identityChecked + "\n.aws/credentials\n.aws/config\n"}
	cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
	cfg.Runtime = g
	err := cfg.guestIdentityRefusal([]string{"aws"})
	if err == nil {
		t.Fatal("a guest home that holds AWS identity files was not refused")
	}
	for _, want := range []string{"/root/.aws/credentials", "/root/.aws/config", "vends AWS keys"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not say %q: %v", want, err)
		}
	}
	if g.spec.User != guestRootUser {
		t.Errorf("the check ran as %q, so a mode could hide a file", g.spec.User)
	}
	for _, rel := range awsIdentityFiles {
		if !slices.Contains(g.spec.Cmd, rel) {
			t.Errorf("the check did not look for %s: %q", rel, g.spec.Cmd)
		}
	}
	for _, rel := range append(slices.Clone(gcloudIdentityFiles), gcloudConfigDir, gcloudLegacyProperties) {
		if !slices.Contains(identityPaths("gcp"), rel) {
			t.Errorf("the gcp check does not look for %s", rel)
		}
	}

	// Fails closed: an exec that failed, an empty answer from an exec that
	// succeeded, and an answer that is not the script's have not passed.
	for _, bad := range []markerGuest{
		{err: errors.New("exit status 1: connection to guest agent lost")},
		{answer: ""},
		{answer: ".aws/credentials\n"},
		{answer: "sh: not found\n"},
	} {
		g.answer, g.err = bad.answer, bad.err
		if err := cfg.guestIdentityRefusal([]string{"aws"}); err == nil || !strings.Contains(err.Error(), "could not check") {
			t.Errorf("answer %q, err %v: passed the check: %v", bad.answer, bad.err, err)
		}
	}
	// And passes on the script's own answer with no path in it.
	g.answer, g.err = identityChecked+"\n", nil
	if err := cfg.guestIdentityRefusal([]string{"aws"}); err != nil {
		t.Errorf("a guest home with no identity was refused: %v", err)
	}
	g.spec = runtime.ExecSpec{}
	if err := cfg.guestIdentityRefusal(nil); err != nil || g.spec.Cmd != nil {
		t.Errorf("a run with no check asked the guest %q: %v", g.spec.Cmd, err)
	}
}

// The script itself, on this machine: its first line says it looked, and
// each path that is there follows, a link included. The exec succeeds either
// way, since a runtime hands back no output for one that failed.
func TestTheGuestIdentityScriptSaysItLookedThenWhatItFound(t *testing.T) {
	home := t.TempDir()
	run := func() (string, error) {
		g := &gitGuest{}
		return g.Output(runtime.ExecSpec{Cmd: append([]string{"sh", "-c", guestIdentityScript, "sh", home},
			awsIdentityFiles...)})
	}
	if out, err := run(); err != nil || strings.TrimSpace(out) != identityChecked {
		t.Fatalf("an empty home answered %q, %v", out, err)
	}
	mustMkdir(t, filepath.Join(home, ".aws", "cli"))
	if out, err := run(); err != nil || strings.TrimSpace(out) != identityChecked {
		t.Fatalf("the CLI's own cache answered %q, %v", out, err)
	}
	// A dangling link is still a file an SDK may follow later.
	if err := os.Symlink("/nowhere", filepath.Join(home, ".aws", "credentials")); err != nil {
		t.Fatal(err)
	}
	out, err := run()
	if err != nil || strings.TrimSpace(out) != identityChecked+"\n.aws/credentials" {
		t.Errorf("a linked credentials file answered %q, %v, want the line and the file", out, err)
	}
}

// BRIG_WORKSPACE named a host directory to mount as the guest home. It is
// refused, and the refusal says what to do: a run that ignored it would boot
// on an image's empty home with no word about the directory the user named.
func TestLoadRefusesBRIGWorkspace(t *testing.T) {
	isolateHome(t)
	p, _ := profile.Lookup("claude-code")
	for _, name := range []string{"BRIG_WORKSPACE", "BRIG_CLAUDE_CODE_WORKSPACE"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv(name, dir)
			_, err := Load(p, Options{}, nil)
			if err == nil {
				t.Fatalf("%s was accepted", name)
			}
			for _, want := range []string{name, "has been removed", "brig run <ref> <dir>", "docs/migration.md"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the refusal does not say %q: %v", want, err)
				}
			}
			if entries, _ := os.ReadDir(dir); len(entries) != 0 {
				t.Errorf("the refused run wrote to the directory it named: %v", entries)
			}
		})
	}
}

// What `brig rm` deletes and what it leaves. The persist directory is found
// by the sandbox's name and goes. The home an older release kept, whether
// the index still names it or it is only the default of those releases on
// disk, is reported and never deleted. A directory a caller named, which an
// entry of this release records, is neither.
func TestRemoveDeletesThePersistDirectoryAndNeverAnOlderHome(t *testing.T) {
	state, _ := isolateHome(t)
	const vm = "brig-claude-code"
	persist := filepath.Join(state, "persist", vm)
	oldDefault := filepath.Join(state, "homes", vm)
	named := t.TempDir()
	for _, dir := range []string{persist, oldDefault} {
		mustMkdir(t, dir)
		if err := os.WriteFile(filepath.Join(dir, "work"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	if got := OldHomeOf(vm); got != oldDefault {
		t.Errorf("OldHomeOf = %q, want the default home of older releases %q", got, oldDefault)
	}
	// The home the index records wins over the default one.
	if err := writeSessionIndex(map[string]sessionEntry{"claude-code": {Home: named, Sandbox: vm}}); err != nil {
		t.Fatal(err)
	}
	if got := OldHomeOf(vm); got != named {
		t.Errorf("OldHomeOf = %q, want the home an older release recorded, %q", got, named)
	}
	// An entry of this release names a persist directory, not a home.
	if err := writeSessionIndex(map[string]sessionEntry{"claude-code": {Home: named, Sandbox: vm, Persist: true}}); err != nil {
		t.Fatal(err)
	}
	if got := OldHomeOf(vm); got != oldDefault {
		t.Errorf("OldHomeOf = %q for a directory a caller named, want %q", got, oldDefault)
	}

	got, err := DropEphemeralHome(vm)
	if err != nil || got != persist {
		t.Fatalf("DropEphemeralHome = %q, %v, want %q", got, err, persist)
	}
	if _, err := os.Lstat(persist); !os.IsNotExist(err) {
		t.Errorf("the persist directory is still there: %v", err)
	}
	for _, dir := range []string{oldDefault, named} {
		if _, err := os.Stat(dir); err != nil {
			t.Errorf("%s was deleted: %v", dir, err)
		}
	}
	if _, err := os.Stat(filepath.Join(oldDefault, "work")); err != nil {
		t.Errorf("the files of the older home went: %v", err)
	}
}

// The first run of a session an older release started says that its home is
// no longer mounted and where it is. Once the persist directory exists the
// session has been told, and the notice is not repeated.
func TestTheOldHomeNoticeIsSaidOnce(t *testing.T) {
	state, _ := isolateHome(t)
	old := filepath.Join(state, "homes", "brig-claude-code")
	mustMkdir(t, old)

	var errOut bytes.Buffer
	c := mustLoad(t, Options{})
	c.Err, c.Verbosity = &errOut, Normal
	c.oldHomeNotice()
	for _, want := range []string{old, "no longer mounts", "docs/migration.md"} {
		if !strings.Contains(errOut.String(), want) {
			t.Errorf("the notice does not say %q:\n%s", want, errOut.String())
		}
	}

	errOut.Reset()
	if err := c.PrepareWorkspace(); err != nil {
		t.Fatal(err)
	}
	c.oldHomeNotice()
	if errOut.Len() != 0 {
		t.Errorf("the notice repeats after the first run:\n%s", errOut.String())
	}

	// A session with no older home is told nothing.
	fresh := mustLoad(t, Options{Name: "new"})
	fresh.Err, fresh.Verbosity = &errOut, Normal
	fresh.oldHomeNotice()
	if errOut.Len() != 0 {
		t.Errorf("a new session was told of an older home:\n%s", errOut.String())
	}
}

// The home has to be there before anything is mounted in it, and it is made
// by the image's user: a home root made would not be the agent's to write.
// An image whose user cannot make it stops the run with the directory named.
func TestTheGuestHomeIsMadeByTheImagesUser(t *testing.T) {
	g := newGuestFake()
	c := deliveryConfig(t, g)
	if err := c.deliverSecretFiles(); err != nil {
		t.Fatal(err)
	}
	if len(g.asUser) == 0 || !strings.HasSuffix(g.asUser[0], " sh /home/x") || !strings.Contains(g.asUser[0], guestHomeScript) {
		t.Errorf("the home was not made first, as the image's user: %v", g.asUser)
	}

	g = newGuestFake()
	g.fail[guestHomeScript] = errors.New("exit status 1")
	c = deliveryConfig(t, g)
	err := c.deliverSecretFiles()
	if err == nil || !strings.Contains(err.Error(), "/home/x") || !strings.Contains(err.Error(), "guestHome:") {
		t.Fatalf("err = %v, want one that names the home and the profile key", err)
	}
	for _, line := range g.log {
		if strings.HasPrefix(line, "mount") {
			t.Errorf("something was mounted in a home that is not there: %q", line)
		}
	}
}

// The script itself, on this machine: it makes a home that is missing and
// leaves one that is there as it is.
func TestTheGuestHomeScriptMakesAMissingHome(t *testing.T) {
	home := filepath.Join(t.TempDir(), "root", "work")
	c := bindingConfig(t, "")
	c.Profile.GuestHome, c.Runtime = home, &gitGuest{}
	for range 2 {
		if err := c.ensureGuestHome(); err != nil {
			t.Fatal(err)
		}
	}
	if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
		t.Errorf("the home was not made: %v", err)
	}
}
