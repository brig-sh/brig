package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/profile"
)

// A profile that puts anything at ~/.aws in the guest is refused on a run
// with a route that vends: a volume, a files: binding, the onboarding file, a
// seed into .aws, or a seed copied from the host's own ~/.aws, in any case. A name that
// only starts with .aws is not .aws, and a run with no route that vends is not
// refused.
func TestAVendingRunRefusesAWSPutInTheGuestHome(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.MkdirAll(filepath.Join(home, awsDir), 0o700); err != nil {
		t.Fatal(err)
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(c *Config){
		"volume": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: ".aws"})
		},
		"tmpfs at": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "tmpfs", Path: "x", At: c.Profile.GuestHome + "/.aws/sso"})
		},
		"file": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.aws", Path: ".aws/credentials"})
		},
		"onboarding": func(c *Config) {
			c.Profile.Onboarding = &profile.Onboarding{File: ".aws/credentials", Seed: map[string]any{"x": "y"}}
		},
		"seed into": func(c *Config) { c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: ".aws"}) },
		"host ~/.aws": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".aws", "sso"), Rel: "cfg"})
		},
		// macOS file systems are case-insensitive, so these land in ~/.aws too.
		"file, mixed case": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.aws", Path: ".AWS/credentials"})
		},
		"onboarding, mixed case": func(c *Config) {
			c.Profile.Onboarding = &profile.Onboarding{File: ".Aws/credentials", Seed: map[string]any{"x": "y"}}
		},
		"host ~/.Aws": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".Aws"), Rel: "cfg"})
		},
		// A seed into the home itself copies the host directory's .aws
		// along with the rest.
		"seed into the home": func(c *Config) { c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: "."}) },
		// A seed of a directory that holds ~/.aws copies it along.
		"host ~": func(c *Config) { c.HostConfig = append(c.HostConfig, hostSeed{Host: home, Rel: "copy"}) },
		// The seed copies through links, so the path it resolves to counts.
		"host ~/.aws by its real path": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(realHome, awsDir), Rel: "cfg"})
		},
		"host ~/.aws through a link": func(c *Config) {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(filepath.Join(home, awsDir), link); err != nil {
				t.Fatal(err)
			}
			c.HostConfig = append(c.HostConfig, hostSeed{Host: link, Rel: "cfg"})
		},
	}
	for name, add := range cases {
		cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
		add(cfg)
		if err := cfg.routeRefusal(); err == nil || !strings.Contains(err.Error(), "~/.aws") {
			t.Errorf("%s: routeRefusal = %v, want the ~/.aws refusal", name, err)
		}
		plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
		add(plain)
		if err := plain.awsHomeRefusal(); err != nil {
			t.Errorf("%s: a run with no route that vends was refused: %v", name, err)
		}
	}
	near := routedConfig(t, awsEndpoint, &hullRecorder{})
	near.Profile.Volumes = append(near.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: ".awsome"})
	if err := near.awsHomeRefusal(); err != nil {
		t.Errorf(".awsome was taken for .aws: %v", err)
	}
	other := routedConfig(t, awsEndpoint, &hullRecorder{})
	other.Profile.Volumes = append(other.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: "日本語"})
	if err := other.awsHomeRefusal(); err != nil {
		t.Errorf("a name with no ASCII was taken for .aws: %v", err)
	}
}

// A guest home that already holds ~/.aws/credentials or ~/.aws/config, such
// as `--home ~`, is refused on a run with a route that vends, before brig
// writes anything into it. A .aws that is a planted link is refused as well,
// and its target is not touched. The CLI's own cache, which the aws CLI in
// the guest writes to ~/.aws/cli, is not an identity and is allowed.
func TestAVendingRunRefusesAGuestHomeWithAWS(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	for _, planted := range []bool{false, true} {
		cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
		if err := os.MkdirAll(cfg.Workspace, 0o755); err != nil {
			t.Fatal(err)
		}
		outside := filepath.Join(t.TempDir(), "creds")
		if err := os.WriteFile(outside, []byte("[default]\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if planted {
			if err := os.Symlink(filepath.Dir(outside), filepath.Join(cfg.Workspace, ".aws")); err != nil {
				t.Fatal(err)
			}
		} else {
			if err := os.MkdirAll(filepath.Join(cfg.Workspace, ".aws"), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(cfg.Workspace, ".aws", "config"), []byte("[default]\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		err := cfg.PrepareWorkspace()
		if err == nil || !strings.Contains(err.Error(), ".aws") {
			t.Fatalf("planted=%v: PrepareWorkspace = %v, want the .aws refusal", planted, err)
		}
		if _, err := os.Stat(filepath.Join(cfg.Workspace, markerFile)); !os.IsNotExist(err) {
			t.Errorf("planted=%v: the refused run wrote its marker: %v", planted, err)
		}
		if b, _ := os.ReadFile(outside); string(b) != "[default]\n" {
			t.Errorf("planted=%v: the file behind the link changed: %q", planted, b)
		}
	}

	cache := routedConfig(t, awsEndpoint, &hullRecorder{})
	if err := os.MkdirAll(filepath.Join(cache.Workspace, ".aws", "cli", "cache"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := cache.PrepareWorkspace(); err != nil {
		t.Errorf("a guest home with only the CLI's cache in .aws was refused: %v", err)
	}

	plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
	if err := os.MkdirAll(filepath.Join(plain.Workspace, ".aws"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := plain.PrepareWorkspace(); err != nil {
		t.Errorf("a run with no route that vends was refused for its ~/.aws: %v", err)
	}
}

// A .aws that is a regular file holds no identity file, so a vending run on
// that home is not refused for it.
func TestAVendingRunAllowsAGuestHomeWhoseAWSIsAFile(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
	if err := os.MkdirAll(cfg.Workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(cfg.Workspace, ".aws"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := cfg.PrepareWorkspace(); err != nil {
		t.Errorf("a guest home whose .aws is a file was refused: %v", err)
	}
}

// A profile or BRIG_FORWARD_ENV HOME other than the guest home is refused on
// a run with a route that vends: it moves ~/.aws away from the guest home,
// where the checks of the profile and of the workspace look, so an identity
// under it would win over the route unchecked. A value from a ref is not known
// before the run, so it is refused too. The guest home itself is not, and a
// run with no route that vends is not refused for HOME.
func TestAVendingRunThatMovesHOMEIsRefused(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	for _, b := range []profile.EnvBinding{
		{Name: "HOME", Value: "/root/alt"},
		{Name: "HOME"},
		{Name: "HOME", Ref: "env.ALT_HOME"},
		{Name: "HOME", Refs: []string{"env.ALT_HOME", "secrets.alt-home"}},
	} {
		cfg := routedConfig(t, awsEndpoint, &hullRecorder{})
		cfg.Env = append(cfg.Env, b)
		err := cfg.awsShadowRefusal()
		if err == nil || !strings.Contains(err.Error(), "HOME must be the guest home") {
			t.Errorf("%+v: awsShadowRefusal = %v, want the HOME refusal", b, err)
		}
	}

	same := routedConfig(t, awsEndpoint, &hullRecorder{})
	same.Env = append(same.Env, profile.EnvBinding{Name: "HOME", Value: same.Profile.GuestHome + "/"})
	if err := same.awsShadowRefusal(); err != nil {
		t.Errorf("a HOME set to the guest home was refused: %v", err)
	}

	plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
	plain.Env = append(plain.Env, profile.EnvBinding{Name: "HOME", Value: "/root/alt"})
	if err := plain.awsShadowRefusal(); err != nil {
		t.Errorf("a run with no route that vends was refused for HOME: %v", err)
	}
}
