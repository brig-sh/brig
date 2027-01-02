package wrap

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/verify"
)

// The record of a verified boot names the digest the runtime was told to
// boot and the trust policy the signature checked out under.
func TestBootRecordNamesTheVerifiedDigestAndItsTrust(t *testing.T) {
	cosign := fakeCosign(t, testDigest, false)
	c := digestConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Require, cosign, testDigest)
	if err := c.verifyImage(); err != nil {
		t.Fatalf("a verified image was refused: %v", err)
	}
	rec := c.bootRecord(time.Now())
	if rec.Image.Ref != "ghcr.io/brig-sh/claude-code:arm64" || rec.Image.Digest != testDigest {
		t.Errorf("image = %+v, want the ref and the digest that booted", rec.Image)
	}
	v := rec.Image.Verification
	if v.Mode != "require" || v.Outcome != "verified" {
		t.Errorf("verification = %+v, want require and verified", v)
	}
	shipped := verify.DefaultPolicy()
	if v.Trust == nil || v.Trust.Registry != shipped.Registry || v.Trust.Identity != shipped.Identity ||
		v.Trust.Issuer != shipped.Issuer || v.Trust.Replaced {
		t.Errorf("trust = %+v, want the shipped policy, not replaced", v.Trust)
	}
}

// An image nobody claimed to publish boots under warn, and its record must
// not read as a verification: no digest brig vouched for on the tag path, and
// an outcome that says what the check found.
func TestBootRecordDoesNotCallAThirdPartyImageVerified(t *testing.T) {
	c := verifyConfig(t, "docker.io/library/ubuntu:24.04", verify.Warn)
	if err := c.verifyImage(); err != nil {
		t.Fatalf("a third-party image was refused under warn: %v", err)
	}
	rec := c.bootRecord(time.Now())
	if got := rec.Image.Verification.Outcome; got == "verified" || got == "" {
		t.Errorf("outcome = %q, want what the check found and never verified", got)
	}
	if rec.Image.Digest != "" {
		t.Errorf("digest = %q on the tag path, want none", rec.Image.Digest)
	}
}

// A failed signature boots only when the person at the terminal says yes,
// and then the record keeps the failure rather than the boot's success.
func TestBootRecordKeepsTheOutcomeOfAFailedSignature(t *testing.T) {
	c := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Warn)
	stubCheck(t, verify.Result{Outcome: verify.Failed, Ours: true, Digest: testDigest})
	_ = c.verifyImage()
	if got := c.bootRecord(time.Now()).Image.Verification.Outcome; got != "failed" {
		t.Errorf("outcome = %q, want failed", got)
	}
}

// A policy the user replaced is recorded as replaced, so a reader can tell a
// check that accepts one signer from one that accepts another.
func TestBootRecordSaysWhenTheTrustPolicyWasReplaced(t *testing.T) {
	cosign := fakeCosign(t, testDigest, false)
	c := digestConfig(t, "registry.example.com/team/agent:1", verify.Require, cosign, testDigest)
	c.VerifyPolicy.Registry = "registry.example.com/team/"
	c.VerifyPolicy.Identity = `^https://ci\.example\.com/team/agent$`
	if err := c.verifyImage(); err != nil {
		t.Fatalf("an image under the replaced policy was refused: %v", err)
	}
	trust := c.bootRecord(time.Now()).Image.Verification.Trust
	if trust == nil || !trust.Replaced || trust.Registry != "registry.example.com/team/" {
		t.Errorf("trust = %+v, want the replaced policy marked replaced", trust)
	}
}

// BRIG_VERIFY=off checked nothing, and the record says so rather than naming
// a trust policy nothing was held to.
func TestBootRecordUnderOffClaimsNoCheck(t *testing.T) {
	c := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
	if err := c.verifyImage(); err != nil {
		t.Fatal(err)
	}
	v := c.bootRecord(time.Now()).Image.Verification
	if v.Mode != "off" || v.Outcome != "unchecked" || v.Trust != nil {
		t.Errorf("verification = %+v, want off, unchecked and no trust", v)
	}
}

func egressPolicy(name string, hosts ...string) policy.Policy {
	var p policy.Policy
	p.APIVersion, p.Kind = policy.APIVersion, "Policy"
	p.Metadata.Name = name
	e := &policy.Egress{Default: "deny"}
	for _, h := range hosts {
		e.Allow = append(e.Allow, policy.Rule{Host: h})
	}
	p.Spec.Egress = e
	return p
}

// Each bound policy is named with a digest of its rules, in the order bound,
// and a rule changed since gives another digest.
func TestBootRecordDigestsTheBoundPolicies(t *testing.T) {
	c := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
	c.policyDocs = []policy.Policy{egressPolicy("github", "github.com"), egressPolicy("npm", "registry.npmjs.org")}
	got := c.bootRecord(time.Now()).Policies
	if len(got) != 2 || got[0].Name != "github" || got[1].Name != "npm" {
		t.Fatalf("policies = %+v, want github then npm", got)
	}
	for _, p := range got {
		if !strings.HasPrefix(p.Digest, "sha256:") || len(p.Digest) != len("sha256:")+64 {
			t.Errorf("policy %s digest = %q, want a sha256", p.Name, p.Digest)
		}
	}
	c.policyDocs[0] = egressPolicy("github", "github.com", "example.com")
	if again := c.bootRecord(time.Now()).Policies; again[0].Digest == got[0].Digest {
		t.Error("a policy with another rule kept its digest")
	}
}

// No policy is an empty list, so a reader never has to tell null from none.
func TestBootRecordWithNoPolicyListsNone(t *testing.T) {
	c := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
	blob, err := json.Marshal(c.bootRecord(time.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(blob), `"policies":[]`) {
		t.Errorf("record = %s, want an empty policies list", blob)
	}
}

// The record is kept per sandbox, read back by ls, and goes with the sandbox.
func TestBootRecordsAreKeptPrunedAndForgotten(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	a := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
	a.VMName = "brig-a"
	b := verifyConfig(t, "ghcr.io/brig-sh/codex:arm64", verify.Off)
	b.VMName = "brig-b"
	a.recordBoot()
	b.recordBoot()
	all := BootRecords()
	if all["brig-a"].Image.Ref != a.Image || all["brig-b"].Image.Ref != b.Image {
		t.Fatalf("records = %+v, want one per sandbox", all)
	}
	PruneBoots([]string{"brig-a"}, time.Now())
	if _, ok := BootRecords()["brig-b"]; ok {
		t.Error("the record of a sandbox the runtime no longer lists was kept")
	}
	ForgetBoot("brig-a")
	if len(BootRecords()) != 0 {
		t.Errorf("records = %+v after the last sandbox was forgotten", BootRecords())
	}
}

// A boot refused by verification, or one the runtime failed, records
// nothing: the record says what booted, and nothing did.
func TestARefusedOrFailedBootRecordsNothing(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	refused := verifyConfig(t, "docker.io/library/ubuntu:24.04", verify.Require)
	refused.Workspace = t.TempDir()
	refused.Cwd = refused.Workspace
	if err := refused.EnsureRunning(creds.Set{}); err == nil {
		t.Fatal("require booted a third-party image")
	}
	cosign := fakeCosign(t, testDigest, false)
	failed := digestConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Require, cosign, testDigest)
	failed.Workspace = t.TempDir()
	// An image that boots its own kernel, so the run reaches the runtime.
	failed.Profile.GenericBoot = false
	failed.Cwd = failed.Workspace
	if err := failed.EnsureRunning(creds.Set{}); err == nil || !strings.Contains(err.Error(), "not booting") {
		t.Fatalf("err = %v, want the stub runtime's failure to boot", err)
	}
	if got := BootRecords(); len(got) != 0 {
		t.Errorf("records = %+v, want none for boots that did not happen", got)
	}
}

// A boot recorded while another sandbox's record is forgotten keeps both
// outcomes. Each reads the whole file and writes it back, so without a lock
// one of them writes over the other: a lost record of a sandbox that booted
// is a running sandbox a host agent refuses to contain, and a forgotten one
// that comes back is a removed boot it takes for current.
func TestConcurrentBootRecordsAndForgetsKeepEveryChange(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	const pairs = 4
	booting := make([]*Config, pairs)
	for i := range booting {
		booting[i] = verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
		booting[i].VMName = fmt.Sprintf("brig-boot-%d", i)
	}
	for round := 0; round < 25; round++ {
		gone := map[string]BootRecord{}
		for i := 0; i < pairs; i++ {
			gone[fmt.Sprintf("brig-gone-%d", i)] = BootRecord{BootedAt: time.Now().UTC(), Policies: []BootPolicy{}}
		}
		if err := writeIndex(bootRecordName, gone); err != nil {
			t.Fatal(err)
		}
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := 0; i < pairs; i++ {
			wg.Add(2)
			go func(c *Config) {
				defer wg.Done()
				<-start
				c.recordBoot()
			}(booting[i])
			go func(name string) {
				defer wg.Done()
				<-start
				ForgetBoot(name)
			}(fmt.Sprintf("brig-gone-%d", i))
		}
		close(start)
		wg.Wait()
		all := BootRecords()
		for i := 0; i < pairs; i++ {
			if _, ok := all[fmt.Sprintf("brig-boot-%d", i)]; !ok {
				t.Fatalf("round %d: the record of brig-boot-%d was lost: %v", round, i, keysOf(all))
			}
			if _, ok := all[fmt.Sprintf("brig-gone-%d", i)]; ok {
				t.Fatalf("round %d: the forgotten record of brig-gone-%d came back: %v", round, i, keysOf(all))
			}
		}
	}
}

// keysOf is the sandbox names of records.
func keysOf(records map[string]BootRecord) []string {
	out := make([]string, 0, len(records))
	for name := range records {
		out = append(out, name)
	}
	return out
}

// The home of a boot is recorded before it, for a host agent that meets the
// sandbox while it boots, and brig ls keeps it. The record of a boot that fails,
// or of one whose brig died, changes nothing for a later run.
func TestTheHomeOfABootIsRecordedBeforeIt(t *testing.T) {
	isolateState(t)
	g := &sourceGuest{livenessRuntime: &livenessRuntime{}}
	load := func() *Config {
		c, err := Load(testProfile(t, ""), Options{NoProject: true}, g)
		if err != nil {
			t.Fatal(err)
		}
		c.Verify, c.Out, c.Err, c.Progress = verify.Off, &bytes.Buffer{}, &bytes.Buffer{}, &bytes.Buffer{}
		g.workspace = c.Workspace
		return c
	}
	type resolved struct {
		home                          string
		ephemeral, remembered, marked bool
	}
	of := func(c *Config) resolved {
		return resolved{c.Workspace, c.EphemeralHome, c.homeRemembered, c.NoHostCredentials}
	}
	first := of(load())

	// One whose brig died, on a home that the run named.
	died := load()
	died.Workspace = t.TempDir()
	died.recordBootHome()
	if got := of(load()); got != first {
		t.Errorf("after a brig that died a run resolves %+v, want %+v", got, first)
	}

	var during BootRecord
	g.onRun = func() {
		PruneBoots(nil, time.Now())
		during = BootRecords()["brig-x"]
	}
	g.runErr = errors.New("the runtime went away")
	if _, err := bringUp(load()); err == nil {
		t.Fatal("the boot did not fail")
	}
	if n := len(BootRecords()); n != 0 {
		t.Errorf("%d records are left of a boot that failed", n)
	}
	if got := of(load()); got != first {
		t.Errorf("after a boot that failed a run resolves %+v, want %+v", got, first)
	}
	c := load()
	if _, err := bringUp(c); err != nil {
		t.Fatal(err)
	}
	if during.Home != c.Workspace || !during.BootedAt.IsZero() {
		t.Errorf("during the boot the record is %+v, want the home %s and no boot", during, c.Workspace)
	}
	if rec := BootRecords()["brig-x"]; rec.Home != c.Workspace || rec.BootedAt.IsZero() {
		t.Errorf("the record of the boot is %+v, want its home and its time", rec)
	}
}

// A boots.json that is there and cannot be read, or does not parse, is left
// as it is. Read as empty and written back with the one change, it would
// lose the record of every other sandbox, each one a host agent then cannot
// contain. The boot that could not be recorded is said, and still returned.
func TestABootsFileThatDoesNotReadIsNotRewritten(t *testing.T) {
	for name, plant := range map[string]func(t *testing.T, path string) []byte{
		"corrupt": func(t *testing.T, path string) []byte {
			blob := []byte(`{"brig-other": {"bootedAt": "2026-01-02T03:04:05Z"`)
			if err := os.WriteFile(path, blob, 0o600); err != nil {
				t.Fatal(err)
			}
			return blob
		},
		"unreadable": func(t *testing.T, path string) []byte {
			blob := []byte(`{"brig-other": {"bootedAt": "2026-01-02T03:04:05Z", "policies": []}}` + "\n")
			if err := os.WriteFile(path, blob, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
			if _, err := os.ReadFile(path); err == nil {
				t.Skip("a file of mode 0000 reads for this user")
			}
			return blob
		},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			t.Setenv("BRIG_STATE_DIR", dir)
			path := filepath.Join(dir, bootRecordName)
			want := plant(t, path)
			c := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
			errOut := &bytes.Buffer{}
			c.Err = errOut
			if rec := c.recordBoot(); rec.BootedAt.IsZero() {
				t.Error("the boot that could not be recorded was not returned")
			}
			if !strings.Contains(errOut.String(), "could not record what "+c.VMName+" was booted with") {
				t.Errorf("the run did not say the record failed:\n%s", errOut.String())
			}
			ForgetBoot("brig-other")
			PruneBoots(nil, time.Now())
			forgetBootOf("brig-other", time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
			_ = os.Chmod(path, 0o600)
			if got, err := os.ReadFile(path); err != nil || !bytes.Equal(got, want) {
				t.Errorf("boots.json is now %q, %v; want it left as %q", got, err, want)
			}
		})
	}
}

// A sandbox that boots while the runtime answers a list is not in that list.
// Its record is kept, because a host agent binds a create to it and a kill
// needs it. One that booted before the list was asked for and is not in it is
// gone, and its record goes.
func TestPruneBootsKeepsABootMadeSinceTheListWasAskedFor(t *testing.T) {
	t.Setenv("BRIG_STATE_DIR", t.TempDir())
	old := verifyConfig(t, "ghcr.io/brig-sh/claude-code:arm64", verify.Off)
	old.VMName = "brig-old"
	old.recordBoot()
	// Apart by more than the clock's step, so the two sides of asked differ.
	time.Sleep(2 * time.Millisecond)
	asked := time.Now()
	time.Sleep(2 * time.Millisecond)
	fresh := verifyConfig(t, "ghcr.io/brig-sh/codex:arm64", verify.Off)
	fresh.VMName = "brig-fresh"
	booted := fresh.recordBoot()

	// The list named neither.
	PruneBoots(nil, asked)

	all := BootRecords()
	if _, ok := all["brig-old"]; ok {
		t.Error("the record of a sandbox that booted before the list and is not in it was kept")
	}
	if got, ok := all["brig-fresh"]; !ok || !got.BootedAt.Equal(booted.BootedAt) {
		t.Errorf("the record of a boot made since the list was asked for = %+v, %v, want it kept", got, ok)
	}

	// A later list that still does not name it is of a sandbox that is gone.
	PruneBoots(nil, time.Now().Add(time.Second))
	if _, ok := BootRecords()["brig-fresh"]; ok {
		t.Error("the record was kept past a list asked for after its boot")
	}
}
