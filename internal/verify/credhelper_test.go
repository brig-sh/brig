package verify

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// isolateDocker points DOCKER_CONFIG and HOME at empty directories, so no test
// reads the Docker config of the machine it runs on. It returns the
// DOCKER_CONFIG directory.
func isolateDocker(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("DOCKER_CONFIG", dir)
	t.Setenv("HOME", t.TempDir())
	return dir
}

func writeDockerConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// timedOutResolve is Verify for a reference whose resolve cosign did not answer,
// under a replaced policy. Only a replaced policy runs cosign with the host's
// Docker config, so only there can a helper be what cosign waited on.
func timedOutResolve(t *testing.T, ref string) Result {
	t.Helper()
	digestStub(t, deprecation+"\n", timedOut, nil)
	return replacedIdentity().Verify(ref, "")
}

// replacedIdentity is DefaultPolicy with BRIG_VERIFY_IDENTITY set.
func replacedIdentity() Policy {
	p := DefaultPolicy()
	p.Identity = `^https://github\.com/example/images/\.github/workflows/build\.yml@refs/heads/main$`
	return p
}

// Docker Desktop not running, with credsStore set to it, is the reported
// cause: cosign asks the helper for ghcr.io credentials and the helper never
// answers. The timeout names the helper, where it is set, and the way round it.
func TestATimeoutNamesTheCredentialHelper(t *testing.T) {
	for _, tc := range []struct {
		what, ref, body string
		want            []string
		not             []string
		defaultPath     bool
	}{
		{
			what: "credsStore", ref: "ghcr.io/brig-sh/claude-code:arm64",
			body: `{"credsStore":"desktop"}`,
			want: []string{"docker-credential-desktop", "credsStore", "DOCKER_CONFIG", "config.json holds only {}"},
		},
		{
			what: "credHelpers for the host", ref: "ghcr.io/brig-sh/claude-code:arm64",
			body: `{"credsStore":"desktop","credHelpers":{"ghcr.io":"osxkeychain"}}`,
			want: []string{"docker-credential-osxkeychain", "credHelpers", "DOCKER_CONFIG"},
			not:  []string{"docker-credential-desktop"},
		},
		{
			// The host is matched in the spelling Docker keys it on.
			what: "credHelpers for another spelling of the host", ref: "GHCR.io:443/brig-sh/claude-code:arm64",
			body: `{"credHelpers":{"ghcr.io":"osxkeychain"}}`,
			want: []string{"docker-credential-osxkeychain", "credHelpers"},
		},
		{
			what: "the default path", ref: "ghcr.io/brig-sh/claude-code:arm64",
			body: `{"credsStore":"desktop"}`, defaultPath: true,
			want: []string{"docker-credential-desktop", "credsStore", "DOCKER_CONFIG"},
		},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := isolateDocker(t)
			if tc.defaultPath {
				t.Setenv("DOCKER_CONFIG", "")
				dir = filepath.Join(os.Getenv("HOME"), ".docker")
				if err := os.Mkdir(dir, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			path := writeDockerConfig(t, dir, tc.body)
			got := timedOutResolve(t, tc.ref)
			msg := got.Message()
			for _, w := range append(tc.want, path, "did not answer") {
				if !strings.Contains(msg, w) {
					t.Errorf("the message does not name %q: %q", w, msg)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(msg, n) {
					t.Errorf("the message names %q: %q", n, msg)
				}
			}
		})
	}
}

// The file cosign's helper is named in can also hold registry credentials, in
// auths. The hint reads two fields and prints nothing else from it.
func TestTheTimeoutHintNeverEchoesDockerAuths(t *testing.T) {
	dir := isolateDocker(t)
	writeDockerConfig(t, dir, `{"credsStore":"desktop","auths":{"ghcr.io":{"auth":"c2VjcmV0LXRva2Vu"}}}`)
	msg := timedOutResolve(t, "ghcr.io/brig-sh/claude-code:arm64").Message()
	if !strings.Contains(msg, "docker-credential-desktop") {
		t.Errorf("the message does not name the helper: %q", msg)
	}
	for _, leak := range []string{"c2VjcmV0LXRva2Vu", "secret-token", "auths"} {
		if strings.Contains(msg, leak) {
			t.Errorf("the message echoes %q from the Docker config: %q", leak, msg)
		}
	}
}

// With no helper to name, the timeout names none, and nothing from a file it
// cannot make sense of reaches the message.
func TestATimeoutWithNoUsableDockerConfigNamesNoHelper(t *testing.T) {
	for _, tc := range []struct{ what, body string }{
		{"no config.json", ""},
		{"malformed JSON", `{"credsStore": "desk`},
		{"credHelpers for another host", `{"credHelpers":{"quay.io":"ecr-login"}}`},
		{"an empty credsStore", `{"credsStore":""}`},
	} {
		t.Run(tc.what, func(t *testing.T) {
			dir := isolateDocker(t)
			if tc.body != "" {
				writeDockerConfig(t, dir, tc.body)
			}
			msg := timedOutResolve(t, "ghcr.io/brig-sh/claude-code:arm64").Message()
			if !strings.Contains(msg, "did not answer") {
				t.Errorf("the message does not say cosign did not answer: %q", msg)
			}
			for _, n := range []string{"docker-credential", "quay.io", "ecr-login", "desk", "config.json"} {
				if strings.Contains(msg, n) {
					t.Errorf("the message names %q: %q", n, msg)
				}
			}
		})
	}
}

// The hint is for a cosign that hung. A cosign that failed for another reason
// said why, and a credential helper in the Docker config is beside the point.
func TestANonTimeoutFailureNamesNoCredentialHelper(t *testing.T) {
	dir := isolateDocker(t)
	writeDockerConfig(t, dir, `{"credsStore":"desktop"}`)
	// A replaced policy, the one kind whose cosign reads the host's Docker
	// config, so the helper could be named here at all.
	p := replacedIdentity()

	digestStub(t, deprecation+"\n"+denied+"\n", errExit1, nil)
	resolve := p.Verify("ghcr.io/brig-sh/claude-code:arm64", "")
	stub(t, true, deprecation+"\n"+denied+"\n", errExit1)
	check := p.Image("ghcr.io/brig-sh/claude-code:arm64")

	for what, got := range map[string]Result{"resolve": resolve, "signature check": check} {
		if got.TimedOut {
			t.Errorf("%s: a failure that did not time out is marked TimedOut", what)
		}
		for _, s := range []string{got.Detail, got.Message()} {
			if strings.Contains(s, "docker-credential") || strings.Contains(s, "DOCKER_CONFIG") {
				t.Errorf("%s: names a credential helper it did not wait on: %q", what, s)
			}
		}
	}
}

// The hint is built after cosign has already cost the user 30s, and it must
// not add a hang of its own. A config.json that is a FIFO blocks open(2) until
// a writer appears, so it is not read at all, and the timeout names no helper.
func TestATimeoutDoesNotHangOnAConfigThatIsNotAFile(t *testing.T) {
	dir := isolateDocker(t)
	path := filepath.Join(dir, "config.json")
	if err := syscall.Mkfifo(path, 0o600); err != nil {
		t.Skipf("cannot make a FIFO here: %v", err)
	}
	// A reader stuck in open(2) is released by a writer opening the FIFO, so a
	// failing run does not leave a blocked thread behind for the tests after it.
	t.Cleanup(func() {
		if w, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			w.Close()
		}
	})

	done := make(chan string, 1)
	go func() {
		_, helper, _ := credentialHelper("ghcr.io/brig-sh/claude-code:arm64")
		done <- helper
	}()
	select {
	case helper := <-done:
		if helper != "" {
			t.Errorf("a FIFO config named helper %q", helper)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("credentialHelper blocked on a config.json that is a FIFO")
	}
}

// Under a shipped policy cosign does not read the host's Docker config, so a
// helper set there did not make it hang, and the timeout does not blame one.
func TestATimeoutUnderTheShippedPolicyNamesNoHelper(t *testing.T) {
	dir := isolateDocker(t)
	writeDockerConfig(t, dir, `{"credsStore":"desktop"}`)
	digestStub(t, deprecation+"\n", timedOut, nil)
	msg := DefaultPolicy().Verify("ghcr.io/brig-sh/claude-code:arm64", "").Message()
	if !strings.Contains(msg, "did not answer") {
		t.Errorf("the message does not say cosign did not answer: %q", msg)
	}
	for _, n := range []string{"docker-credential", "DOCKER_CONFIG", "config.json"} {
		if strings.Contains(msg, n) {
			t.Errorf("the message names %q: %q", n, msg)
		}
	}
}

// fakeCosign is a cosign that records the Docker config it was run with and
// then answers as a cosign that verified would. It goes through the real run,
// because a stubbed run cannot see the child's environment.
func fakeCosign(t *testing.T) (bin, seen string) {
	t.Helper()
	return recordingCosign(t, "echo 'ghcr.io/brig-sh/claude-code:sha256-"+strings.Repeat("a", 64)+".sig'\n")
}

// recordingCosign is a cosign that records the Docker config it was run with,
// then runs answer, a line of shell.
func recordingCosign(t *testing.T, answer string) (bin, seen string) {
	t.Helper()
	dir := t.TempDir()
	seen = filepath.Join(dir, "seen")
	bin = filepath.Join(dir, "cosign")
	script := "#!/bin/sh\n" +
		"{ echo \"DOCKER_CONFIG=$DOCKER_CONFIG\"; cat \"$DOCKER_CONFIG/config.json\"; echo; } >> '" + seen + "'\n" +
		answer
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, seen
}

// A credsStore whose helper is not installed, left behind by a Docker Desktop
// that was removed, failed every check of a public brig-sh image with "error
// getting credentials". cosign under a shipped policy must not see the host's
// Docker config at all, for the resolve and for the signature check, and the
// empty one it gets is removed after.
func TestTheShippedPolicyRunsCosignWithoutTheHostDockerConfig(t *testing.T) {
	host := isolateDocker(t)
	writeDockerConfig(t, host, `{"credsStore":"brigtestnosuchhelper","auths":{"ghcr.io":{"auth":"c2VjcmV0"}}}`)
	bin, seen := fakeCosign(t)
	p := DefaultPolicy()
	p.Cosign = bin

	if got := p.Verify("ghcr.io/brig-sh/claude-code:arm64", ""); got.Outcome != Verified {
		t.Fatalf("Verify outcome = %v (%s), want Verified", got.Outcome, got.Detail)
	}
	if got := p.Image("ghcr.io/brig-sh/claude-code:arm64"); got.Outcome != Verified {
		t.Fatalf("Image outcome = %v (%s), want Verified", got.Outcome, got.Detail)
	}

	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	out := string(b)
	if n := strings.Count(out, "DOCKER_CONFIG="); n != 3 {
		t.Fatalf("cosign ran %d times, want 3 (triangulate, verify, verify):\n%s", n, out)
	}
	for _, leak := range []string{host, "brigtestnosuchhelper", "c2VjcmV0", "credsStore"} {
		if strings.Contains(out, leak) {
			t.Errorf("cosign saw %q from the host's Docker config:\n%s", leak, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		dir, ok := strings.CutPrefix(line, "DOCKER_CONFIG=")
		if !ok {
			continue
		}
		if dir == "" {
			t.Errorf("cosign ran with DOCKER_CONFIG unset, so it read ~/.docker:\n%s", out)
			continue
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("the Docker config made for cosign is still there: %s (%v)", dir, err)
		}
	}
}

// A replaced policy can point at a private registry, and its credentials are
// in the host's Docker config, so cosign keeps that config there.
func TestAReplacedPolicyRunsCosignWithTheHostDockerConfig(t *testing.T) {
	host := isolateDocker(t)
	writeDockerConfig(t, host, `{"credsStore":"brigtesthelper"}`)
	bin, seen := fakeCosign(t)
	p := replacedIdentity()
	p.Cosign = bin

	p.Image("ghcr.io/brig-sh/claude-code:arm64")

	b, err := os.ReadFile(seen)
	if err != nil {
		t.Fatal(err)
	}
	if out := string(b); !strings.Contains(out, "DOCKER_CONFIG="+host+"\n") ||
		!strings.Contains(out, "brigtesthelper") {
		t.Errorf("cosign did not run with the host's Docker config:\n%s", out)
	}
}

// ghcr answers a private package and one that does not exist with the same
// DENIED. Trying again with the host's config would run the credential helper
// for every mistyped image, so a denial under a shipped policy is final: cosign
// runs once per step, and never with the host's config.
func TestADenialUnderTheShippedPolicyRunsCosignOnceWithoutTheHostDockerConfig(t *testing.T) {
	host := isolateDocker(t)
	writeDockerConfig(t, host, `{"credsStore":"brigtestnosuchhelper","auths":{"ghcr.io":{"auth":"c2VjcmV0"}}}`)
	bin, seen := recordingCosign(t, "echo '"+denied+"' >&2\nexit 1\n")
	p := DefaultPolicy()
	p.Cosign = bin
	ref := "ghcr.io/brig-sh/claude-code:arm64"

	recorded := func() string {
		t.Helper()
		b, err := os.ReadFile(seen)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if got := p.Verify(ref, ""); got.Outcome != Unresolved || got.TimedOut {
		t.Fatalf("Verify = %v, TimedOut %v; want Unresolved, not timed out", got.Outcome, got.TimedOut)
	}
	if n := strings.Count(recorded(), "DOCKER_CONFIG="); n != 1 {
		t.Fatalf("a denied resolve ran cosign %d times, want 1:\n%s", n, recorded())
	}
	if got := p.Image(ref); got.Outcome != Failed || got.TimedOut {
		t.Fatalf("Image = %v, TimedOut %v; want Failed, not timed out", got.Outcome, got.TimedOut)
	}
	out := recorded()
	if n := strings.Count(out, "DOCKER_CONFIG="); n != 2 {
		t.Fatalf("a denied check ran cosign %d times in all, want 2:\n%s", n, out)
	}
	for _, leak := range []string{host, "brigtestnosuchhelper", "c2VjcmV0", "credsStore"} {
		if strings.Contains(out, leak) {
			t.Errorf("cosign saw %q from the host's Docker config:\n%s", leak, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		dir, ok := strings.CutPrefix(line, "DOCKER_CONFIG=")
		if !ok {
			continue
		}
		if dir == "" {
			t.Errorf("cosign ran with DOCKER_CONFIG unset, so it read ~/.docker:\n%s", out)
			continue
		}
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Errorf("the Docker config made for cosign is still there: %s (%v)", dir, err)
		}
	}
}

// The boot assets policy names a repository, and its prefix test also takes a
// repository whose name only starts the same. The pull reads a mirror like that
// with the host's Docker config, so the check has to as well, or a private
// mirror is pulled and then refused. The signature is still checked. The
// repository brig publishes to is checked without the host's config, in any
// spelling.
func TestABootAssetsMirrorIsCheckedWithTheHostDockerConfig(t *testing.T) {
	for ref, wantHost := range map[string]bool{
		"ghcr.io/brig-sh/boot-assets-mirror:0.2.3-linux-amd64":          true,
		"ghcr.io/brig-sh/boot-assets:0.2.3-linux-amd64":                 false,
		"GHCR.io:443/brig-sh/boot-assets:0.2.3-linux-amd64":             false,
		"ghcr.io/brig-sh/boot-assets@sha256:" + strings.Repeat("a", 64): false,
	} {
		t.Run(ref, func(t *testing.T) {
			host := isolateDocker(t)
			writeDockerConfig(t, host, `{"credsStore":"brigtesthelper"}`)
			bin, seen := fakeCosign(t)
			p := BootAssetsPolicy()
			p.Cosign = bin

			if got := p.Verify(ref, ""); got.Outcome != Verified {
				t.Fatalf("Verify outcome = %v (%s), want Verified", got.Outcome, got.Detail)
			}
			if got := p.Image(ref); got.Outcome != Verified {
				t.Fatalf("Image outcome = %v (%s), want Verified", got.Outcome, got.Detail)
			}
			b, err := os.ReadFile(seen)
			if err != nil {
				t.Fatal(err)
			}
			want := 0
			if wantHost {
				want = 3 // triangulate, verify, verify
			}
			if n := strings.Count(string(b), "DOCKER_CONFIG="+host+"\n"); n != want {
				t.Errorf("cosign ran %d times with the host's Docker config, want %d:\n%s", n, want, b)
			}
		})
	}
}

// A runtime pulls with no credentials only a package brig publishes, under a
// shipped policy. A replaced policy, and an image brig does not publish, keep
// the host's Docker config, where a private image's login is.
func TestAnonymousPullsOnlyBrigsOwnPackages(t *testing.T) {
	ours := "ghcr.io/brig-sh/claude-code-stock:root"
	if !DefaultPolicy().Anonymous(ours) {
		t.Errorf("the shipped policy pulls %s with credentials", ours)
	}
	for _, other := range []string{"docker.io/library/ubuntu:latest", "registry.example.com/team/agent:1",
		"ghcr.io/brig-sh-fork/agent:1"} {
		if DefaultPolicy().Anonymous(other) {
			t.Errorf("the shipped policy pulls %s, which brig does not publish, without credentials", other)
		}
	}
	if !DefaultPolicy().Anonymous("GHCR.io:443/brig-sh/codex-stock:root") {
		t.Error("another spelling of a brig-sh package is pulled with credentials")
	}
	if replacedIdentity().Anonymous(ours) {
		t.Errorf("a replaced policy pulls %s without credentials", ours)
	}
	if !BootAssetsPolicy().Anonymous("ghcr.io/brig-sh/boot-assets:0.2.7-darwin-arm64") {
		t.Error("the boot assets policy pulls the published bundle with credentials")
	}
}
