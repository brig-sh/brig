package runtime

import (
	"errors"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"testing"
)

// The tag names the release and the guest platform, <version>-<os>-<arch>, the
// immutable tag brig-sh/boot-assets publishes and hull defaults to. A mismatch
// here asks the registry for something that does not exist.
func TestBootAssetsRefNamesThePlatform(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "")
	want := "ghcr.io/brig-sh/boot-assets:0.2.7-" + goruntime.GOOS + "-" + goruntime.GOARCH
	if got := bootAssetsRef(); got != want {
		t.Fatalf("bootAssetsRef() = %q, want %q", got, want)
	}
}

func TestBootAssetsRefHonoursOverride(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "ghcr.io/example/assets:v9-linux-amd64")
	if got := bootAssetsRef(); got != "ghcr.io/example/assets:v9-linux-amd64" {
		t.Fatalf("bootAssetsRef() = %q, want the override", got)
	}
}

// oras missing is the common case on a fresh Linux box, and it must produce
// something actionable rather than an exec error.
func TestOrasFetchWithoutOrasExplainsItself(t *testing.T) {
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return "", errors.New("not found") }

	err := orasFetch(t.TempDir(), nil, nil)
	if err == nil {
		t.Fatal("expected an error when oras is not installed")
	}
	for _, want := range []string{"oras", "oras.land", "BRIG_BOOT_ASSETS"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("error does not mention %q: %v", want, err)
		}
	}
	// The reference belongs in the message: it is what someone fetching by
	// hand has to ask for.
	if !strings.Contains(err.Error(), BootAssetsRepo) {
		t.Fatalf("error does not name the bundle to fetch: %v", err)
	}
}

// The directory brig resolved is the one that must be created and written to,
// not one the fetcher derives for itself.
func TestOrasFetchCreatesTheDirectoryItWasGiven(t *testing.T) {
	stub := filepath.Join(t.TempDir(), "bin", "oras")
	if err := os.MkdirAll(filepath.Dir(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return stub, nil }

	dir := filepath.Join(t.TempDir(), "not", "yet", "there")
	if err := orasFetch(dir, nil, nil); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		t.Fatalf("fetcher did not create %s: %v", dir, err)
	}
}

// A failing oras must surface as a fetch failure, with the reference in it.
func TestOrasFetchReportsFailure(t *testing.T) {
	stub := filepath.Join(t.TempDir(), "bin", "oras")
	if err := os.MkdirAll(filepath.Dir(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stub, []byte("#!/bin/sh\nexit 1\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return stub, nil }

	err := orasFetch(t.TempDir(), nil, nil)
	if err == nil {
		t.Fatal("expected a failing oras to be reported")
	}
	if !strings.Contains(err.Error(), "oras pull") {
		t.Fatalf("error does not say what was attempted: %v", err)
	}
}

// fakeOras is an oras that records the Docker config it ran with and exits 0.
func fakeOras(t *testing.T) (bin, seen string) {
	t.Helper()
	dir := t.TempDir()
	seen = filepath.Join(dir, "seen")
	bin = filepath.Join(dir, "oras")
	script := "#!/bin/sh\n" +
		"{ echo \"DOCKER_CONFIG=$DOCKER_CONFIG\"; cat \"$DOCKER_CONFIG/config.json\"; echo; } > '" + seen + "'\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return bin, nil }
	return bin, seen
}

// hostDockerConfig points DOCKER_CONFIG and HOME at a host whose Docker config
// names a credential helper that is not installed, the leftover of a Docker
// Desktop that was removed.
func hostDockerConfig(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	body := `{"credsStore":"brigtestnosuchhelper","auths":{"ghcr.io":{"auth":"c2VjcmV0"}}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DOCKER_CONFIG", dir)
	t.Setenv("HOME", t.TempDir())
	return dir
}

// The bundle brig publishes is public. oras must not see the host's Docker
// config when it pulls one, so a credential helper set there that is gone
// cannot fail the pull, and the empty config it gets is removed after.
func TestOrasPullOfAPublishedBundleSkipsTheHostDockerConfig(t *testing.T) {
	for _, ref := range []string{"", BootAssetsRepo + ":0.2.3-linux-amd64",
		"GHCR.io/brig-sh/boot-assets:0.2.3-linux-amd64",
		"ghcr.io:443/brig-sh/boot-assets:0.2.3-linux-amd64"} {
		t.Run(ref, func(t *testing.T) {
			t.Setenv("BRIG_BOOT_ASSETS_REF", "")
			host := hostDockerConfig(t)
			_, seen := fakeOras(t)

			if err := orasPull(t.TempDir(), BootFetch{Ref: ref}, nil, nil); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(seen)
			if err != nil {
				t.Fatal(err)
			}
			out := string(b)
			for _, leak := range []string{host, "brigtestnosuchhelper", "c2VjcmV0"} {
				if strings.Contains(out, leak) {
					t.Errorf("oras saw %q from the host's Docker config:\n%s", leak, out)
				}
			}
			line, _, _ := strings.Cut(out, "\n")
			dir := strings.TrimPrefix(line, "DOCKER_CONFIG=")
			if dir == "" {
				t.Fatalf("oras ran with DOCKER_CONFIG unset, so it read ~/.docker:\n%s", out)
			}
			if _, err := os.Stat(dir); !os.IsNotExist(err) {
				t.Errorf("the Docker config made for oras is still there: %s (%v)", dir, err)
			}
		})
	}
}

// A BRIG_BOOT_ASSETS_REF that names another registry can be a private mirror,
// and its credentials are in the host's Docker config, so oras keeps it. So
// does a repository that only starts with the published one's name.
func TestOrasPullOfAnotherRegistryKeepsTheHostDockerConfig(t *testing.T) {
	for _, ref := range []string{"registry.example.com/team/assets:v9-linux-amd64",
		BootAssetsRepo + "-mirror:0.2.3-linux-amd64",
		"ghcr.io:5000/brig-sh/boot-assets:0.2.3-linux-amd64"} {
		t.Run(ref, func(t *testing.T) {
			host := hostDockerConfig(t)
			_, seen := fakeOras(t)

			if err := orasPull(t.TempDir(), BootFetch{Ref: ref}, nil, nil); err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(seen)
			if err != nil {
				t.Fatal(err)
			}
			if out := string(b); !strings.Contains(out, "DOCKER_CONFIG="+host+"\n") ||
				!strings.Contains(out, "brigtestnosuchhelper") {
				t.Errorf("oras did not run with the host's Docker config:\n%s", out)
			}
		})
	}
}

// deniedOras is an oras that records the Docker config it ran with, appending
// so every run shows, and answers as a registry that refused the pull.
func deniedOras(t *testing.T) (seen string) {
	t.Helper()
	dir := t.TempDir()
	seen = filepath.Join(dir, "seen")
	bin := filepath.Join(dir, "oras")
	script := "#!/bin/sh\n" +
		"{ echo \"DOCKER_CONFIG=$DOCKER_CONFIG\"; cat \"$DOCKER_CONFIG/config.json\"; echo; } >> '" + seen + "'\n" +
		"echo 'Error response from registry: denied: requested access to the resource is denied' >&2\n" +
		"exit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := lookPath
	t.Cleanup(func() { lookPath = orig })
	lookPath = func(string) (string, error) { return bin, nil }
	return seen
}

// A denied pull of the published bundle is final. No login is read for it, so
// the error suggests none, and oras is not run again with the host's config.
func TestADeniedPullOfAPublishedBundleRunsOrasOnceAndSuggestsNoLogin(t *testing.T) {
	t.Setenv("BRIG_BOOT_ASSETS_REF", "")
	host := hostDockerConfig(t)
	seen := deniedOras(t)

	err := orasPull(t.TempDir(), BootFetch{}, nil, nil)
	if err == nil {
		t.Fatal("a denied pull was not reported")
	}
	for _, want := range []string{"oras pull " + BootAssetsRepo, "denied"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the error does not contain %q: %v", want, err)
		}
	}
	for _, not := range []string{"oras login", "private"} {
		if strings.Contains(err.Error(), not) {
			t.Errorf("the error suggests %q for a bundle no login is read for: %v", not, err)
		}
	}
	b, rerr := os.ReadFile(seen)
	if rerr != nil {
		t.Fatal(rerr)
	}
	out := string(b)
	if n := strings.Count(out, "DOCKER_CONFIG="); n != 1 {
		t.Errorf("a denied pull ran oras %d times, want 1:\n%s", n, out)
	}
	for _, leak := range []string{host, "brigtestnosuchhelper", "c2VjcmV0"} {
		if strings.Contains(out, leak) {
			t.Errorf("oras saw %q from the host's Docker config:\n%s", leak, out)
		}
	}
}

// A pull from another registry ran with the host's config, so a login is what
// can change the answer, and the error says so.
func TestAFailedPullFromAnotherRegistrySuggestsALogin(t *testing.T) {
	host := hostDockerConfig(t)
	seen := deniedOras(t)

	err := orasPull(t.TempDir(), BootFetch{Ref: "registry.example.com/team/assets:v9-linux-amd64"}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "oras login") {
		t.Fatalf("the error does not suggest oras login: %v", err)
	}
	b, rerr := os.ReadFile(seen)
	if rerr != nil {
		t.Fatal(rerr)
	}
	out := string(b)
	if n := strings.Count(out, "DOCKER_CONFIG="); n != 1 {
		t.Errorf("the pull ran oras %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "DOCKER_CONFIG="+host+"\n") {
		t.Errorf("oras did not run with the host's Docker config:\n%s", out)
	}
}
