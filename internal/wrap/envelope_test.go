package wrap

import (
	"bytes"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/profile"
)

// envelopeConfig is a run resolved far enough to print its envelope: a named
// session on a profile that delivers one credential as a file, with a runtime
// that answers the one question the block asks of it.
func envelopeConfig() *Config {
	return &Config{
		RawName:   "review",
		VMName:    "brig-claude-code-review",
		Workspace: "/Users/me/src/brig",
		Image:     "ghcr.io/brig-sh/claude-code:latest",
		Pull:      "missing",
		Runtime:   fakeRuntime{},
		Profile: profile.Profile{
			Name:      "claude-code",
			GuestHome: "/root",
			Files: []profile.FileBinding{{
				Ref:  "secrets.claude-credentials",
				Path: ".claude/.credentials.json",
				Mode: "0600",
			}},
		},
		Out: &bytes.Buffer{},
		Err: &bytes.Buffer{},
		// A settings lookup that finds nothing, so the isolation row reports
		// the backend a host with no BRIG_HYPERVISOR set would boot. Load
		// always builds one; a zero Env has no lookup function at all.
		env: NewEnv("claude-code", func(string) (string, bool) { return "", false }),
	}
}

// The block names the boundary a run is about to trust: the session, the
// profile, the sandbox and its runtime, where the home is, the image, and every
// credential handed in -- the file-delivered one and the environment one alike.
func TestEnvelopeNamesTheBoundary(t *testing.T) {
	c := envelopeConfig()
	c.secrets = creds.Resolution{Values: map[string]string{"claude-credentials": "sk-fixture"}}
	var set creds.Set
	set.Add("GH_TOKEN", "gh-fixture", "GH_TOKEN")

	out := &bytes.Buffer{}
	c.renderEnvelope(out, set)
	got := out.String()

	for _, want := range []string{
		"SESSION      review",
		"PROFILE      claude-code",
		"SANDBOX      brig-claude-code-review (hull)",
		"ISOLATION    microVM (hull, hvi backend, rootfs hull default)",
		"HOME         /root (in the sandbox, goes when it stops)",
		"IMAGE        ghcr.io/brig-sh/claude-code:latest (pull missing)",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the block does not carry %q:\n%s", want, got)
		}
	}
	// Both delivery paths reach the CREDENTIALS row: the store secret written as
	// a file, and the variable forwarded through the environment.
	if !strings.Contains(got, "claude-credentials") || !strings.Contains(got, "GH_TOKEN") {
		t.Errorf("the CREDENTIALS row is missing a credential:\n%s", got)
	}
	// This profile keeps nothing, so no host directory is behind the home
	// and the block must not name one.
	if strings.Contains(got, "KEPT") || strings.Contains(got, c.Workspace) {
		t.Errorf("a profile that keeps nothing was shown a host directory:\n%s", got)
	}
}

// A profile that keeps paths across boots shares its persist directory, and
// the block says which host directory that is and which paths of the home
// are bound from it. It is the one part of the home that is on the host.
func TestEnvelopeNamesTheKeptPaths(t *testing.T) {
	c := envelopeConfig()
	c.Profile.Volumes = []profile.Volume{
		{Kind: profile.VolumeTmpfs, Path: ".claude"},
		{Kind: profile.VolumeHostMount, Path: ".claude/sessions"},
		{Kind: profile.VolumeHostMount, Path: ".claude/history.jsonl", File: true},
	}
	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})
	want := "KEPT         /Users/me/src/brig (read-write): ~/.claude/sessions, ~/.claude/history.jsonl"
	if !strings.Contains(out.String(), want) {
		t.Errorf("the block does not carry %q:\n%s", want, out.String())
	}
	if !strings.Contains(out.String(), "HOME         /root (in the sandbox, goes when it stops)") {
		t.Errorf("the block does not say the home is in the sandbox:\n%s", out.String())
	}
}

// An unnamed run has no session of its own, so the row is left out rather than
// printed empty -- the profile and sandbox rows already say what a bare run is.
func TestEnvelopeOmitsSessionWhenUnnamed(t *testing.T) {
	c := envelopeConfig()
	c.RawName = ""
	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})
	if strings.Contains(out.String(), "SESSION") {
		t.Errorf("an unnamed run printed a SESSION row:\n%s", out.String())
	}
}

// A profile that forwards nothing says so, rather than trailing an empty row.
func TestEnvelopeSaysNoneWhenNothingIsForwarded(t *testing.T) {
	c := envelopeConfig()
	c.Profile.Files = nil
	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})
	if !strings.Contains(out.String(), "CREDENTIALS  (none)") {
		t.Errorf("the empty credential case is not reported:\n%s", out.String())
	}
}

// The single promise of the whole block: it names credentials, never their
// values. The fixture value is recognisable on purpose, and it must not appear
// in the block or in the full `brig info` report -- neither through the
// environment set nor through the file-delivered secret whose value the row is
// built beside.
func TestEnvelopeNeverPrintsACredentialValue(t *testing.T) {
	const recognisable = "sk-secret-value-do-not-print-me"
	c := envelopeConfig()
	c.secrets = creds.Resolution{Values: map[string]string{"claude-credentials": recognisable}}
	var set creds.Set
	set.AddSecret("ANTHROPIC_API_KEY", recognisable, "ANTHROPIC_API_KEY(secret)")

	block := &bytes.Buffer{}
	c.renderEnvelope(block, set)
	if strings.Contains(block.String(), recognisable) {
		t.Errorf("the block printed a credential value:\n%s", block.String())
	}

	// Info is the block plus the full report; the same value must not surface
	// anywhere in it either.
	report := &bytes.Buffer{}
	c.Out = report
	c.Info(set)
	if strings.Contains(report.String(), recognisable) {
		t.Errorf("brig info printed a credential value:\n%s", report.String())
	}
}

// brig info and brig env answer without a runtime on PATH: the runtime is one
// line of the report, and the person reading it is often the one whose runtime
// is what broke. The SANDBOX row names the runtime kind, so it is the row that
// has to say "unavailable" rather than dereference a runtime that is not there.
func TestEnvelopeReportsWithoutARuntime(t *testing.T) {
	c := testConfig(t, t.TempDir(), t.TempDir())
	c.Runtime = nil
	out := &bytes.Buffer{}
	c.Out = out

	c.renderEnvelope(out, creds.Set{})

	got := out.String()
	if !strings.Contains(got, "SANDBOX") {
		t.Fatalf("the envelope dropped the sandbox row without a runtime:\n%s", got)
	}
	if !strings.Contains(got, "unavailable") {
		t.Errorf("the sandbox row does not mark the runtime unavailable:\n%s", got)
	}
}

// A malformed file ref cannot reach here through a loaded profile: Validate
// refuses one at load, for a file profile and a built-in alike. If one ever
// did, the envelope must not name a credential it cannot identify, and the run
// must not proceed on the strength of a report that stayed quiet: writeSecretFiles
// hard-errors on the same ref. So the contract is under-report, then fail --
// never report a file as delivered when the binding naming it is unreadable.
func TestEnvelopeUnderReportsAMalformedFileRefAndTheRunThenFails(t *testing.T) {
	c := envelopeConfig()
	c.Profile.Files = []profile.FileBinding{{
		Ref:  "no-namespace-here",
		Path: ".claude/.credentials.json",
		Mode: "0600",
	}}
	c.secrets = creds.Resolution{Values: map[string]string{"claude-credentials": "v"}}

	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})

	got := block.String()
	if !strings.Contains(got, "CREDENTIALS  (none)") {
		t.Errorf("the envelope named a credential it could not identify:\n%s", got)
	}
	if strings.Contains(got, "claude-credentials") {
		t.Errorf("the envelope reported a file the malformed ref never named:\n%s", got)
	}

	// The other half: the run does not quietly carry on past it.
	if err := c.writeSecretFiles(); err == nil {
		t.Error("a malformed file ref was written rather than failing the run")
	}
}

// The row reports the boundary this run would get, so it has to be built from
// the backend this run resolved to rather than from the runtime's default. The
// preflight and the spec read the same resolution, which is what stops the
// block describing a sandbox other than the one about to boot.
func TestEnvelopeNamesTheResolvedHypervisor(t *testing.T) {
	c := envelopeConfig()
	c.env = NewEnv(c.Profile.Name, oneVar("BRIG_HYPERVISOR", "hvi"))

	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})

	got := block.String()
	if !strings.Contains(got, "ISOLATION    microVM (hull, hvi backend, rootfs hull default)") {
		t.Errorf("the isolation row does not name the backend the run resolved to:\n%s", got)
	}
}

// A row that guesses is worse than no row: it is the row a reader would rely
// on. With no runtime there is nothing to ask, so the block says it cannot
// tell rather than repeating the microVM the documentation promises.
func TestEnvelopeDoesNotClaimIsolationItCannotEstablish(t *testing.T) {
	c := testConfig(t, t.TempDir(), t.TempDir())
	c.Runtime = nil
	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})

	got := block.String()
	if !strings.Contains(got, "ISOLATION") {
		t.Fatalf("the envelope dropped the isolation row without a runtime:\n%s", got)
	}
	if !strings.Contains(got, "cannot tell") {
		t.Errorf("the isolation row does not say it cannot tell:\n%s", got)
	}
	if strings.Contains(got, "microVM") {
		t.Errorf("the isolation row claimed a microVM with no runtime to establish one:\n%s", got)
	}
}

// The posture is a fact about the sandbox, so it belongs in the block that
// names the boundary rather than in a setting a reader has to go looking for.
func TestEnvelopeNamesTheNetworkPosture(t *testing.T) {
	for _, tc := range []struct{ posture, want string }{
		{"shared", "shared"},
		{"offline", "offline"},
	} {
		c := envelopeConfig()
		c.Network = Network(tc.posture)
		block := &bytes.Buffer{}
		c.renderEnvelope(block, creds.Set{})
		got := block.String()
		if !strings.Contains(got, "NETWORK") {
			t.Fatalf("%s: no NETWORK row:\n%s", tc.posture, got)
		}
		if !strings.Contains(got, tc.want) {
			t.Errorf("%s: the row does not name the posture:\n%s", tc.posture, got)
		}
	}
	// Offline says what it means for the reader, not only the word.
	c := envelopeConfig()
	c.Network = NetOffline
	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})
	if !strings.Contains(block.String(), "no egress") {
		t.Errorf("the offline row does not say what it costs:\n%s", block.String())
	}
}

// The PROJECT row prints the resolved path. The question it answers is which
// host directory the sandbox gets, and a reader who is shown the path they
// typed learns nothing about where it leads.
func TestEnvelopeNamesTheProjectItResolvedTo(t *testing.T) {
	c := envelopeConfig()
	c.Project = "/tmp/monorepo/frontend"
	c.ProjectReal = "/private/tmp/monorepo/frontend"
	c.GuestProject = "/work/frontend"

	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})
	got := out.String()

	want := "PROJECT      /private/tmp/monorepo/frontend (read-write, mounted at /work/frontend)"
	if !strings.Contains(got, want) {
		t.Errorf("the block does not carry %q:\n%s", want, got)
	}
	// The typed path is not what the row reports. Asserted as its own failure
	// so a regression that prints both still fails here rather than passing on
	// a substring of the line above.
	if strings.Contains(got, "PROJECT      /tmp/monorepo/frontend") {
		t.Errorf("the PROJECT row reports the path as typed:\n%s", got)
	}
}

// A run that named no project has no second host directory to report, so the
// row is left out rather than printed empty.
func TestEnvelopeOmitsProjectWhenThereIsNone(t *testing.T) {
	c := envelopeConfig()
	out := &bytes.Buffer{}
	c.renderEnvelope(out, creds.Set{})
	if strings.Contains(out.String(), "PROJECT") {
		t.Errorf("a run with no project printed a PROJECT row:\n%s", out.String())
	}
}

// The row names the rootfs type the boot is handed, so it reads the one
// resolution the run reads: BRIG_ROOTFS_TYPE over the profile's own field. brig
// info --json carries the same line.
func TestEnvelopeNamesTheRootfsTypeTheRunPasses(t *testing.T) {
	c := envelopeConfig()
	c.Profile.RootfsType = "virtiofs"
	if got := c.isolationLine(); !strings.Contains(got, "rootfs virtiofs") {
		t.Errorf("the row does not name the profile's rootfs type: %s", got)
	}

	c.env = NewEnv(c.Profile.Name, oneVar("BRIG_ROOTFS_TYPE", "block"))
	if got := c.backendSpec(c.hypervisor()).RootfsType; got != "block" {
		t.Errorf("the boot is handed rootfs %q, want the setting's block", got)
	}
	block := &bytes.Buffer{}
	c.renderEnvelope(block, creds.Set{})
	if !strings.Contains(block.String(), "rootfs block") {
		t.Errorf("the row does not name the rootfs type the setting passes:\n%s", block)
	}
	if strings.Contains(block.String(), "virtiofs") {
		t.Errorf("the row names the profile's rootfs type, which the setting replaced:\n%s", block)
	}
	if got := c.InfoData(creds.Set{}).Isolation; got != c.isolationLine() {
		t.Errorf("brig info --json isolation = %q, want the row %q", got, c.isolationLine())
	}
}

// Nothing set, nothing passed: the row says hull picks rather than naming a
// type brig never handed it.
func TestEnvelopeNamesNoRootfsTypeItDidNotPass(t *testing.T) {
	c := envelopeConfig()
	got := c.isolationLine()
	for _, never := range []string{"block", "virtiofs", "9pfs"} {
		if strings.Contains(got, never) {
			t.Errorf("the row names %s with no rootfs type set: %s", never, got)
		}
	}
}

// BRIG_ROOTFS_MODE reaches the spec the check, the boot and the ISOLATION row
// share. The check reads it there, so the join path refuses a mode the runtime
// does not know.
func TestBackendSpecCarriesTheRootfsMode(t *testing.T) {
	c := envelopeConfig()
	if got := c.backendSpec(c.hypervisor()).RootfsMode; got != "" {
		t.Errorf("RootfsMode = %q with nothing set", got)
	}
	c.env = NewEnv(c.Profile.Name, oneVar("BRIG_ROOTFS_MODE", "overlay-block"))
	if got := c.backendSpec(c.hypervisor()).RootfsMode; got != "overlay-block" {
		t.Errorf("RootfsMode = %q, want the setting's overlay-block", got)
	}
}
