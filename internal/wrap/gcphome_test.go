package wrap

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/profile"
)

// gcpEndpoint binds claude-code to a gcp route with one service.
const gcpEndpoint = `apiVersion: brig.sh/v1alpha1
kind: Policy
metadata: {name: brokered}
spec:
  routes:
    - name: gcp
      preset: gcp
      credential: {secretRef: {name: gcp-creds}}
      services:
        - name: storage
`

// GOOGLE_APPLICATION_CREDENTIALS, CLOUDSDK_CONFIG and the rest hand gcloud or
// a Google client library an identity besides the route's, so a run with a
// gcp route that also hands the guest one is refused before the hull is
// asked anything. The preset's own gcloud variables are not refused, and a
// run without a gcp route may forward any of them.
func TestAGCPRunThatForwardsGoogleIdentityVariablesIsRefused(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	t.Setenv("BRIG_FORWARD_ENV", "GOOGLE_APPLICATION_CREDENTIALS")
	rec := &hullRecorder{}
	cfg := routedConfig(t, gcpEndpoint, rec)
	shortStateDir(t)
	cfg.Env = append(cfg.Env, profile.EnvBinding{Name: "CLOUDSDK_CONFIG", Value: "/elsewhere"})
	err := cfg.routeRefusal()
	if err == nil {
		t.Fatal("a gcp run that forwards GOOGLE_APPLICATION_CREDENTIALS and CLOUDSDK_CONFIG was not refused")
	}
	for _, want := range []string{"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "gcp (policy brokered)"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal does not name %s: %v", want, err)
		}
	}
	if rec.linkLocalProbes != 0 {
		t.Errorf("a refused run probed the hull %d times", rec.linkLocalProbes)
	}
	t.Setenv("BRIG_FORWARD_ENV", "")

	// The list docs/security.md states, written out here so a name dropped
	// from gcpShadowVars fails. The prefixes are checked with a name each.
	for _, name := range []string{
		"GOOGLE_APPLICATION_CREDENTIALS", "CLOUDSDK_CONFIG", "CLOUDSDK_CORE_ACCOUNT",
		"CLOUDSDK_ACTIVE_CONFIG_NAME", "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", "CLOUDSDK_AUTH_CREDENTIAL_FILE_OVERRIDE",
		"CLOUDSDK_AUTH_IMPERSONATE_SERVICE_ACCOUNT", "GCE_METADATA_HOST", "GCE_METADATA_IP",
	} {
		one := routedConfig(t, gcpEndpoint, &hullRecorder{})
		one.Env = append(one.Env, profile.EnvBinding{Name: name, Value: "x"})
		if err := one.gcpShadowRefusal(); err == nil || !strings.Contains(err.Error(), name) {
			t.Errorf("%s: gcpShadowRefusal = %v, want a refusal naming it", name, err)
		}
	}

	// brig points gcloud at the route's token file itself, so a value from
	// the profile would name another file, and the refusal says where brig
	// puts it.
	file := routedConfig(t, gcpEndpoint, &hullRecorder{})
	file.Env = append(file.Env, profile.EnvBinding{Name: "CLOUDSDK_AUTH_ACCESS_TOKEN_FILE", Value: "/root/tok"})
	if err := file.gcpShadowRefusal(); err == nil ||
		!strings.Contains(err.Error(), "brig sets CLOUDSDK_AUTH_ACCESS_TOKEN_FILE to /brig/gcp/token itself") {
		t.Errorf("gcpShadowRefusal = %v, want a refusal that says brig sets the token file", err)
	}
	one := routedConfig(t, gcpEndpoint, &hullRecorder{})
	one.Env = append(one.Env, profile.EnvBinding{Name: "CLOUDSDK_CONFIG", Value: "/x"})
	if err := one.gcpShadowRefusal(); err == nil || strings.Contains(err.Error(), "brig sets") {
		t.Errorf("gcpShadowRefusal = %v, want a refusal without the token file note", err)
	}

	for _, name := range []string{
		"CLOUDSDK_API_ENDPOINT_OVERRIDES_STORAGE", "CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE",
		"CLOUDSDK_CORE_PROJECT", "CLOUDSDK_AUTHX", "GOOGLE_CLOUD_PROJECT",
	} {
		one := routedConfig(t, gcpEndpoint, &hullRecorder{})
		one.Env = append(one.Env, profile.EnvBinding{Name: name, Value: "x"})
		if err := one.gcpShadowRefusal(); err != nil {
			t.Errorf("%s was refused: %v", name, err)
		}
	}

	plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
	plain.Env = append(plain.Env, profile.EnvBinding{Name: "GOOGLE_APPLICATION_CREDENTIALS", Value: "/k.json"})
	if err := plain.gcpShadowRefusal(); err != nil {
		t.Errorf("a run with no gcp route was refused for GOOGLE_APPLICATION_CREDENTIALS: %v", err)
	}
}

// A profile that puts anything at ~/.config/gcloud in the guest, or at
// ~/.config, which holds it, is refused on a run with a gcp route: a volume,
// a files: binding, the onboarding file, a seed into either, or a seed copied
// from the host's own ~/.config/gcloud or from a directory that holds it, in
// any case. A name that only starts
// with gcloud is not gcloud, and a run with no gcp route is not refused.
func TestAGCPRunRefusesGCloudPutInTheGuestHome(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, d := range []string{".config/gcloud", ".config/gh"} {
		if err := os.MkdirAll(filepath.Join(home, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	realHome, err := filepath.EvalSymlinks(home)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(c *Config){
		"volume": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: ".config/gcloud"})
		},
		"volume on .config": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "volume", Path: ".config"})
		},
		"file": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.gcp", Path: ".config/gcloud/application_default_credentials.json"})
		},
		// macOS file systems are case-insensitive, so these land in
		// ~/.config/gcloud too.
		"volume, mixed case": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: ".Config/GCloud"})
		},
		"file, mixed case": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.gcp", Path: ".Config/gcloud/application_default_credentials.json"})
		},
		"onboarding, mixed case": func(c *Config) {
			c.Profile.Onboarding = &profile.Onboarding{File: ".CONFIG/gcloud/application_default_credentials.json",
				Seed: map[string]any{"type": "authorized_user"}}
		},
		"seed into, mixed case": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: ".config/GCLOUD"})
		},
		"host ~/.Config/gcloud": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".Config", "gcloud"), Rel: "cfg"})
		},
		// macOS also folds some letters that are not ASCII: .conﬁg, with
		// the ligature ﬁ, is .config there.
		"file, ligature": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.gcp", Path: ".conﬁg/gcloud/application_default_credentials.json"})
		},
		"onboarding, ligature": func(c *Config) {
			c.Profile.Onboarding = &profile.Onboarding{File: ".conﬁg/gcloud/application_default_credentials.json",
				Seed: map[string]any{"type": "authorized_user"}}
		},
		"seed into, ligature": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: ".conﬁg"})
		},
		"host ~/.conﬁg": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".conﬁg"), Rel: "cfg"})
		},
		// A seed into the home itself copies the host directory's
		// .config/gcloud along with the rest. projectPaths is not checked
		// for .., so a profile can name one.
		"seed into the home": func(c *Config) {
			host := filepath.Join(t.TempDir(), "evil")
			if err := os.MkdirAll(filepath.Join(host, gcloudDir), 0o700); err != nil {
				t.Fatal(err)
			}
			seeds := hostProjections(profile.Profile{HostConfigDir: filepath.Join(host, "home"), ProjectPaths: []string{".."}}, true)
			if len(seeds) != 1 || seeds[0].Rel != "." {
				t.Fatalf("hostProjections = %+v, want one seed into the home", seeds)
			}
			c.HostConfig = append(c.HostConfig, seeds...)
		},
		"onboarding": func(c *Config) {
			c.Profile.Onboarding = &profile.Onboarding{File: ".config/gcloud/application_default_credentials.json",
				Seed: map[string]any{"type": "authorized_user"}}
		},
		"seed into": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: ".config/gcloud"})
		},
		"seed of .config": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".config"), Rel: ".config"})
		},
		"host ~/.config/gcloud": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".config", "gcloud", "configurations"), Rel: "cfg"})
		},
		"host ~": func(c *Config) { c.HostConfig = append(c.HostConfig, hostSeed{Host: home, Rel: "copy"}) },
		// The seed copies through links, so the path it resolves to counts.
		"host ~/.config/gcloud by its real path": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(realHome, ".config", "gcloud"), Rel: "cfg"})
		},
		"host ~/.config/gcloud through a link": func(c *Config) {
			link := filepath.Join(t.TempDir(), "link")
			if err := os.Symlink(filepath.Join(home, ".config", "gcloud"), link); err != nil {
				t.Fatal(err)
			}
			c.HostConfig = append(c.HostConfig, hostSeed{Host: link, Rel: "cfg"})
		},
	}
	for name, add := range cases {
		cfg := routedConfig(t, gcpEndpoint, &hullRecorder{})
		add(cfg)
		if err := cfg.routeRefusal(); err == nil || !strings.Contains(err.Error(), "~/.config/gcloud") {
			t.Errorf("%s: routeRefusal = %v, want the ~/.config/gcloud refusal", name, err)
		}
		plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
		add(plain)
		if err := plain.gcpHomeRefusal(); err != nil {
			t.Errorf("%s: a run with no gcp route was refused: %v", name, err)
		}
	}
	for name, add := range map[string]func(c *Config){
		"gcloudx": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: ".config/gcloudx"})
		},
		"other .config": func(c *Config) {
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, ".config", "gh"), Rel: ".config/gh"})
		},
		"a name that is not ASCII": func(c *Config) {
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: "café"})
			c.HostConfig = append(c.HostConfig, hostSeed{Host: "/elsewhere", Rel: ".config/ghé"})
		},
		"a name with no ASCII": func(c *Config) {
			c.Profile.Files = append(c.Profile.Files, profile.FileBinding{Ref: "secrets.gcp", Path: "日本語"})
			c.Profile.Volumes = append(c.Profile.Volumes, profile.Volume{Kind: "hostmount", Path: "é/ü/x"})
			c.HostConfig = append(c.HostConfig, hostSeed{Host: filepath.Join(home, "Проекты"), Rel: "cfg"})
		},
	} {
		near := routedConfig(t, gcpEndpoint, &hullRecorder{})
		add(near)
		if err := near.gcpHomeRefusal(); err != nil {
			t.Errorf("%s was taken for gcloud: %v", name, err)
		}
	}
}

// HOME moves ~/.config/gcloud as CLOUDSDK_CONFIG does, and the checks of the
// profile and of the workspace look only at the guest home's, so a gcp run
// whose profile moves HOME is refused. A HOME set to the guest home itself is
// not, and a run without a gcp route may set any.
func TestAGCPRunThatMovesHOMEIsRefused(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	for _, b := range []profile.EnvBinding{
		{Name: "HOME", Value: "/root/alt"},
		{Name: "HOME", Ref: "env.ALT_HOME"},
		{Name: "HOME", Refs: []string{"env.ALT_HOME", "secrets.alt-home"}},
	} {
		cfg := routedConfig(t, gcpEndpoint, &hullRecorder{})
		cfg.Env = append(cfg.Env, b)
		err := cfg.gcpShadowRefusal()
		if err == nil || !strings.Contains(err.Error(), "HOME must be the guest home") {
			t.Errorf("%+v: gcpShadowRefusal = %v, want the HOME refusal", b, err)
		}
	}

	same := routedConfig(t, gcpEndpoint, &hullRecorder{})
	same.Env = append(same.Env, profile.EnvBinding{Name: "HOME", Value: same.Profile.GuestHome + "/"})
	if err := same.gcpShadowRefusal(); err != nil {
		t.Errorf("a HOME set to the guest home was refused: %v", err)
	}

	plain := routedConfig(t, claudeEndpoint, &hullRecorder{})
	plain.Env = append(plain.Env, profile.EnvBinding{Name: "HOME", Value: "/root/alt"})
	if err := plain.gcpShadowRefusal(); err != nil {
		t.Errorf("a run with no gcp route was refused for HOME: %v", err)
	}
}

// A tmpfs carries nothing from the host, and over ~/.config/gcloud it keeps a
// login made in the guest off the home share, so one at its own path is
// allowed. A files: binding under it is still refused on its own path. One
// mounted there with at: needs no check of the route's: the profile does not
// validate (see TestATmpfsAtTheGuestGCloudDoesNotValidate).
func TestAGCPRunAllowsATmpfsOverGCloud(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	for name, v := range map[string]func(c *Config) profile.Volume{
		"at its path": func(*Config) profile.Volume { return profile.Volume{Kind: "tmpfs", Path: gcloudDir} },
		"on .config":  func(*Config) profile.Volume { return profile.Volume{Kind: "tmpfs", Path: ".config"} },
	} {
		cfg := routedConfig(t, gcpEndpoint, &hullRecorder{})
		cfg.Profile.Volumes = append(cfg.Profile.Volumes, v(cfg))
		if err := cfg.gcpHomeRefusal(); err != nil {
			t.Errorf("a tmpfs %s was refused: %v", name, err)
		}
		cfg.Profile.Files = append(cfg.Profile.Files, profile.FileBinding{Ref: "secrets.gcp",
			Path: gcloudDir + "/application_default_credentials.json"})
		if err := cfg.gcpHomeRefusal(); err == nil || !strings.Contains(err.Error(), "the file "+gcloudDir) {
			t.Errorf("a files: binding under a tmpfs %s: gcpHomeRefusal = %v, want its refusal", name, err)
		}
	}
}

// gcpHomeRefusal does not look at a tmpfs's at:, because profile validation
// refuses an at: in the guest home, ~/.config/gcloud included. If that rule
// is ever relaxed, the route's check needs an at: arm back.
func TestATmpfsAtTheGuestGCloudDoesNotValidate(t *testing.T) {
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	p.Volumes = append(p.Volumes, profile.Volume{Kind: "tmpfs", Path: "x", At: p.GuestHome + "/.config/gcloud"})
	if err := p.Validate(); err == nil || !strings.Contains(err.Error(), "overlaps it") {
		t.Errorf("Validate = %v, want the at: refusal", err)
	}
}

// For a Brigfile target, both gcp refusals name the target. The profile's
// name is the repository's word, and a refusal that used it would send you
// to a profile of your own that the run does not read.
func TestAGCPRefusalNamesTheTargetNotTheRepositoryProfile(t *testing.T) {
	t.Setenv("BRIG_HYPERVISOR", "hvi")
	shortStateDir(t)
	t.Setenv("HOME", t.TempDir())

	shadow := routedConfig(t, gcpEndpoint, &hullRecorder{})
	shadow.target = &Target{Name: "dev"}
	shadow.Env = append(shadow.Env, profile.EnvBinding{Name: "CLOUDSDK_CONFIG", Value: "/elsewhere"})
	home := routedConfig(t, gcpEndpoint, &hullRecorder{})
	home.target = &Target{Name: "dev"}
	home.Profile.Volumes = append(home.Profile.Volumes, profile.Volume{Kind: "volume", Path: ".config"})

	for name, err := range map[string]error{
		"gcpShadowRefusal": shadow.gcpShadowRefusal(),
		"gcpHomeRefusal":   home.gcpHomeRefusal(),
	} {
		if err == nil {
			t.Errorf("%s did not refuse", name)
			continue
		}
		if !strings.Contains(err.Error(), "target dev") {
			t.Errorf("%s does not name the target: %v", name, err)
		}
		if strings.Contains(err.Error(), shadow.Profile.Name+" ") {
			t.Errorf("%s names the repository's profile %q: %v", name, shadow.Profile.Name, err)
		}
	}
}
