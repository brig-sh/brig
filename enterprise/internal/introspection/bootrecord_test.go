// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package introspection

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/brig-sh/brig/internal/verify"
)

// The name the release's checksums.txt lists the package's boot record under.
const testBootRecordName = testPkgTop + ".boot-assets.sha256"

var (
	testGuestKernel = []byte("the telemetry kernel")
	testGuestInitrd = []byte("the initrd with the producer")
)

// testBootRecord is the package's data/boot/SHA256SUMS for the guest files.
func testBootRecord() []byte {
	return []byte(strings.TrimPrefix(sha(testGuestKernel), "sha256:") + "  Image\n" +
		strings.TrimPrefix(sha(testGuestInitrd), "sha256:") + "  container-initrd\n")
}

// testReleaseChecksums is a checksums.txt that lists record under the
// package's record name, and the other lines given.
func testReleaseChecksums(record []byte, more string) []byte {
	return []byte(more + strings.TrimPrefix(sha(record), "sha256:") + "  " + testBootRecordName + "\n")
}

// writeGuest lays out the package's guest under prefix as install-macos.sh
// leaves it: the kernel, the initrd and the record of both.
func writeGuest(t *testing.T, prefix string) {
	t.Helper()
	boot := filepath.Join(prefix, "data", "boot")
	if err := os.MkdirAll(boot, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"Image": testGuestKernel, "container-initrd": testGuestInitrd, verify.RecordFile: testBootRecord(),
	} {
		if err := os.WriteFile(filepath.Join(boot, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// testCosign is a cosign that answers verify-blob with answer, "ok" or "bad",
// and appends each call to the log it returns.
func testCosign(t *testing.T, answer string) (bin, log string) {
	t.Helper()
	dir := t.TempDir()
	bin, log = filepath.Join(dir, "cosign"), filepath.Join(dir, "calls")
	reply := map[string]string{
		"ok":  "echo 'Verified OK' >&2",
		"bad": "echo 'Error: none of the expected identities matched what was in the certificate' >&2; exit 1",
	}[answer]
	script := "#!/bin/bash\necho \"$*\" >> " + log + "\ncase \"$1\" in\n  verify-blob) " + reply + " ;;\nesac\nexit 0\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return bin, log
}

func readLog(t *testing.T, log string) string {
	t.Helper()
	b, err := os.ReadFile(log)
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// signedInstall is a MacInstaller run whose install-macos.sh lays out the
// guest, and a request whose artifact carries checksums.txt with its
// signature files.
func signedInstall(t *testing.T, answer string, checksums []byte) (MacInstaller, macInstallerFixture, string) {
	t.Helper()
	installer := "#!/usr/bin/env bash\necho install-macos\n"
	fx := newMacInstallerFixture(t, installer, installer)
	for name, body := range map[string][]byte{
		checksumsName: checksums, checksumsSigName: []byte("sig"), checksumsCertName: []byte("cert"),
	} {
		if err := os.WriteFile(filepath.Join(fx.work, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fx.req.IdentityRegexp, fx.req.Issuer = testIdentity, testIssuer
	fx.req.Checksums = filepath.Join(fx.work, checksumsName)
	fx.req.ChecksumsSig = filepath.Join(fx.work, checksumsSigName)
	fx.req.ChecksumsCert = filepath.Join(fx.work, checksumsCertName)
	bin, log := testCosign(t, answer)
	m := MacInstaller{Prefix: fx.prefix, TempDir: fx.tmp, Cosign: bin, Run: func(*exec.Cmd) error {
		writeGuest(t, fx.prefix)
		return nil
	}}
	return m, fx, log
}

// After install-macos.sh, the artifact's checksums.txt and its signature
// files are kept beside the package's guest, regular files of mode 0644, so
// the guest has a complete signed record a run checks. The record is checked
// at install against the descriptor's signer, and what stood there before is
// replaced.
func TestMacInstallerKeepsThePackagesSignedBootRecord(t *testing.T) {
	checksums := testReleaseChecksums(testBootRecord(), strings.TrimPrefix(sha([]byte("tarball")), "sha256:")+"  "+testPkgTop+".tar.gz\n")
	m, fx, log := signedInstall(t, "ok", checksums)
	run := m.Run
	m.Run = func(c *exec.Cmd) error {
		if err := run(c); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(fx.prefix, "data", "boot", checksumsName), []byte("stale"), 0o600)
	}
	if err := m.Install(context.Background(), fx.req); err != nil {
		t.Fatalf("Install: %v", err)
	}
	boot := filepath.Join(fx.prefix, "data", "boot")
	for name, want := range map[string]string{checksumsName: string(checksums), checksumsSigName: "sig", checksumsCertName: "cert"} {
		fi, err := os.Lstat(filepath.Join(boot, name))
		if err != nil {
			t.Fatalf("%s was not kept: %v", name, err)
		}
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0o644 {
			t.Fatalf("%s: mode %v, want a regular file of 0644", name, fi.Mode())
		}
		if got, _ := os.ReadFile(filepath.Join(boot, name)); string(got) != want {
			t.Fatalf("%s holds %q, want %q", name, got, want)
		}
	}
	if !verify.HasSignedRecord(boot) {
		t.Fatal("the guest has no complete signed record")
	}
	calls := readLog(t, log)
	if !strings.Contains(calls, "verify-blob") || !strings.Contains(calls, "--certificate-identity-regexp "+testIdentity) ||
		!strings.Contains(calls, "--certificate-oidc-issuer "+testIssuer) || !strings.Contains(calls, filepath.Join(boot, checksumsName)) {
		t.Fatalf("cosign did not check the kept checksums.txt against the descriptor's signer:\n%s", calls)
	}
}

// A record that does not verify fails the install, and what was copied is
// removed again, so no run meets a record that refuses it: a signature that
// does not verify, a checksums.txt that does not list the record, a guest
// file that is not what the record lists, and a record that lists no kernel.
func TestMacInstallerRefusesABootRecordThatDoesNotVerify(t *testing.T) {
	cases := map[string]struct {
		answer    string
		checksums []byte
		after     func(t *testing.T, prefix string)
		want      string
	}{
		"the signature does not verify": {"bad", testReleaseChecksums(testBootRecord(), ""), nil, "none of the expected identities"},
		"checksums.txt does not list the record": {"ok", []byte(strings.TrimPrefix(sha([]byte("another record")), "sha256:") +
			"  " + testBootRecordName + "\n"), nil, "does not list"},
		"a guest file differs": {"ok", testReleaseChecksums(testBootRecord(), ""), func(t *testing.T, p string) {
			if err := os.WriteFile(filepath.Join(p, "data", "boot", "Image"), []byte("another kernel"), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "Image is sha256:" + strings.TrimPrefix(sha([]byte("another kernel")), "sha256:")},
		"the record lists no kernel": {"ok", testReleaseChecksums([]byte(strings.TrimPrefix(sha(testGuestInitrd), "sha256:")+"  container-initrd\n"), ""),
			func(t *testing.T, p string) {
				rec := strings.TrimPrefix(sha(testGuestInitrd), "sha256:") + "  container-initrd\n"
				if err := os.WriteFile(filepath.Join(p, "data", "boot", verify.RecordFile), []byte(rec), 0o644); err != nil {
					t.Fatal(err)
				}
			}, "lists no Image"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			m, fx, _ := signedInstall(t, c.answer, c.checksums)
			if c.after != nil {
				run := m.Run
				m.Run = func(cmd *exec.Cmd) error {
					if err := run(cmd); err != nil {
						return err
					}
					c.after(t, fx.prefix)
					return nil
				}
			}
			err := m.Install(context.Background(), fx.req)
			if !errors.Is(err, ErrBootRecord) || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("got %v, want ErrBootRecord naming %q", err, c.want)
			}
			boot := filepath.Join(fx.prefix, "data", "boot")
			for _, name := range []string{checksumsName, checksumsSigName, checksumsCertName} {
				if _, err := os.Lstat(filepath.Join(boot, name)); !os.IsNotExist(err) {
					t.Fatalf("%s was left beside the guest: %v", name, err)
				}
			}
			if verify.HasSignedRecord(boot) {
				t.Fatal("a record that did not verify was kept")
			}
		})
	}
}

// A link in place of a file the record is copied to is refused, not
// followed, and the file outside is untouched.
func TestMacInstallerDoesNotFollowALinkBesideTheGuest(t *testing.T) {
	m, fx, _ := signedInstall(t, "ok", testReleaseChecksums(testBootRecord(), ""))
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	run := m.Run
	m.Run = func(c *exec.Cmd) error {
		if err := run(c); err != nil {
			return err
		}
		return os.Symlink(outside, filepath.Join(fx.prefix, "data", "boot", checksumsSigName))
	}
	if err := m.Install(context.Background(), fx.req); !errors.Is(err, ErrLinkInPlace) {
		t.Fatalf("got %v, want ErrLinkInPlace", err)
	}
	if b, _ := os.ReadFile(outside); string(b) != "untouched" {
		t.Fatalf("the file outside holds %q", b)
	}
	if verify.HasSignedRecord(filepath.Join(fx.prefix, "data", "boot")) {
		t.Fatal("a record was kept")
	}
}

// Nothing is kept, nothing is checked and the install succeeds as before for
// a package with no record of its guest (rc11, rc12), for an artifact that
// carries no signature of its checksums.txt, and for a key signer, whose
// signature the core's keyless record check cannot take. Release files an
// earlier install left beside the guest are removed: beside this package's
// SHA256SUMS they would be a record that no longer binds.
func TestMacInstallerKeepsNoRecordWithoutOne(t *testing.T) {
	cases := map[string]func(m *MacInstaller, fx *macInstallerFixture){
		"a package with no record": func(m *MacInstaller, fx *macInstallerFixture) {
			m.Run = func(*exec.Cmd) error {
				writeGuest(t, fx.prefix)
				return os.Remove(filepath.Join(fx.prefix, "data", "boot", verify.RecordFile))
			}
		},
		"an artifact with no signature": func(m *MacInstaller, fx *macInstallerFixture) {
			fx.req.Checksums, fx.req.ChecksumsSig, fx.req.ChecksumsCert = "", "", ""
		},
		"a key signer": func(m *MacInstaller, fx *macInstallerFixture) {
			fx.req.IdentityRegexp, fx.req.Issuer = "", ""
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			m, fx, log := signedInstall(t, "bad", testReleaseChecksums(testBootRecord(), ""))
			change(&m, &fx)
			run := m.Run
			m.Run = func(c *exec.Cmd) error {
				if err := run(c); err != nil {
					return err
				}
				// An earlier install's release files, which install-macos.sh
				// may leave beside the guest.
				for _, name := range []string{checksumsName, checksumsSigName, checksumsCertName} {
					if err := os.WriteFile(filepath.Join(fx.prefix, "data", "boot", name), []byte("stale"), 0o644); err != nil {
						return err
					}
				}
				return nil
			}
			if err := m.Install(context.Background(), fx.req); err != nil {
				t.Fatalf("Install: %v", err)
			}
			boot := filepath.Join(fx.prefix, "data", "boot")
			for _, name := range []string{checksumsName, checksumsSigName, checksumsCertName} {
				if _, err := os.Lstat(filepath.Join(boot, name)); !os.IsNotExist(err) {
					t.Fatalf("%s was kept: %v", name, err)
				}
			}
			if calls := readLog(t, log); calls != "" {
				t.Fatalf("cosign ran:\n%s", calls)
			}
		})
	}
}

// signedMacEnable is newMacEnableFixture with an artifact that carries the
// signature of its checksums.txt and a package whose installer lays out the
// guest and its record.
func signedMacEnable(t *testing.T, answer string) (*enableFixture, string, string) {
	t.Helper()
	fx, prefix, _ := newMacEnableFixture(t)
	sums := testReleaseChecksums(testBootRecord(), string(fx.files.checksums))
	fx.files.checksums = sums
	fx.stmt = statementFor(fx.files, func(st map[string]any) {
		bundleField("platform", PlatformDarwinARM64)(st)
		fileField("installer", "name", "install-macos.sh")(st)
	})
	fx.pulled[checksumsName] = sums
	fx.pulled[checksumsSigName] = []byte("sig")
	fx.pulled[checksumsCertName] = []byte("cert")
	inst := fx.deps.Installer.(MacInstaller)
	run := inst.Run
	inst.Run = func(c *exec.Cmd) error {
		if err := run(c); err != nil {
			return err
		}
		writeGuest(t, prefix)
		return nil
	}
	bin, log := testCosign(t, answer)
	inst.Cosign = bin
	fx.deps.Installer = inst
	return fx, prefix, log
}

// Enable keeps the package's record beside its guest and records the
// descriptor's signer, and a run then has the core check the guest against
// that signer: BRIG_VERIFY=require boots it.
func TestEnableOnAMacKeepsTheGuestsRecordAndItsSigner(t *testing.T) {
	fx, prefix, _ := signedMacEnable(t, "ok")
	if _, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	if !verify.HasSignedRecord(filepath.Join(prefix, "data", "boot")) {
		t.Fatal("the guest has no complete signed record after enable")
	}
	r, ok := ReadRuntimeRecord(fx.deps.StateDir)
	if !ok || r.SignerIdentity != testIdentity || r.SignerIssuer != testIssuer {
		t.Fatalf("record %+v, %v: want the descriptor's signer", r, ok)
	}
	act := Activate(fx.deps.StateDir, fx.rec.Deployment, PlatformDarwinARM64, envOf(map[string]string{"BRIG_VERIFY": "require"}))
	if act.Notice != "" || !slices.Contains(act.Env, "BRIG_VERIFY_RUNTIME_IDENTITY="+testIdentity) ||
		!slices.Contains(act.Env, "BRIG_VERIFY_RUNTIME_ISSUER="+testIssuer) {
		t.Fatalf("activation under require %+v", act)
	}
}

// A record that does not verify fails enable, before the runtime record is
// written, so no run boots on a package whose guest it would refuse. An
// artifact with one signature file and not the other installs nothing.
func TestEnableOnAMacFailsOnABootRecordThatDoesNotVerify(t *testing.T) {
	fx, prefix, _ := signedMacEnable(t, "bad")
	if _, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok"); !errors.Is(err, ErrBootRecord) {
		t.Fatalf("got %v, want ErrBootRecord", err)
	}
	if _, ok := ReadRuntimeRecord(fx.deps.StateDir); ok {
		t.Fatal("the runtime record was written for a package whose record did not verify")
	}
	if verify.HasSignedRecord(filepath.Join(prefix, "data", "boot")) {
		t.Fatal("the record that did not verify was kept")
	}

	fx, _, _ = signedMacEnable(t, "ok")
	delete(fx.pulled, checksumsCertName)
	_, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok")
	if err == nil || !strings.Contains(err.Error(), "not the other") || fx.installs != 0 {
		t.Fatalf("one signature file: %v, installs %d", err, fx.installs)
	}
}

// signedRuntimeFixture is runtimeFixture whose package keeps a complete signed
// record of its guest and whose record names the package's signer.
func signedRuntimeFixture(t *testing.T) (stateDir, prefix string) {
	t.Helper()
	stateDir, prefix = runtimeFixture(t)
	writeGuest(t, prefix)
	boot := filepath.Join(prefix, "data", "boot")
	for name, body := range map[string][]byte{
		checksumsName: testReleaseChecksums(testBootRecord(), ""), checksumsSigName: []byte("sig"), checksumsCertName: []byte("cert"),
	} {
		if err := os.WriteFile(filepath.Join(boot, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeTestRuntimeRecord(t, stateDir, RuntimeRecord{Deployment: testDeployment, Platform: PlatformDarwinARM64,
		Prefix: prefix, Version: "v0.7.0", SignerIdentity: testIdentity, SignerIssuer: testIssuer})
	return stateDir, prefix
}

func hasRuntimeSigner(env []string) bool {
	for _, kv := range env {
		if strings.HasPrefix(kv, "BRIG_VERIFY_RUNTIME_") {
			return true
		}
	}
	return false
}

// With a complete signed record and a signer recorded, the run hands the core
// the package's signer, and require, in either spelling and per agent, boots
// the package: the core verifies the guest against its record.
func TestActivateHandsTheCoreThePackagesSigner(t *testing.T) {
	stateDir, _ := signedRuntimeFixture(t)
	for name, env := range map[string]map[string]string{
		"warn":              nil,
		"require":           {"BRIG_VERIFY": "require"},
		"strict":            {"BRIG_VERIFY": "strict"},
		"the agent's":       {"BRIG_CLAUDE_CODE_VERIFY": "require"},
		"the same identity": {"BRIG_VERIFY_RUNTIME_IDENTITY": testIdentity, "BRIG_VERIFY": "require"},
	} {
		t.Run(name, func(t *testing.T) {
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(env), "claude-code")
			if act.Notice != "" || act.Runtime == "" {
				t.Fatalf("not introspected: %+v", act)
			}
			n := len(act.Env)
			if n < 2 || act.Env[n-2] != "BRIG_VERIFY_RUNTIME_IDENTITY="+testIdentity || act.Env[n-1] != "BRIG_VERIFY_RUNTIME_ISSUER="+testIssuer {
				t.Fatalf("env %v, want the package's signer last", act.Env)
			}
		})
	}
}

// Without a complete signed record the run gets no signer and require keeps it off the package, as before the record: the
// core checks a directory with no record against brig's published boot
// assets, which do not list the telemetry kernel.
func TestActivateHandsNoSignerWithoutACompleteRecord(t *testing.T) {
	cases := map[string]func(t *testing.T, stateDir, prefix string){
		"no " + checksumsName:     func(t *testing.T, _, p string) { mustRemove(t, filepath.Join(p, "data/boot", checksumsName)) },
		"no " + checksumsSigName:  func(t *testing.T, _, p string) { mustRemove(t, filepath.Join(p, "data/boot", checksumsSigName)) },
		"no " + checksumsCertName: func(t *testing.T, _, p string) { mustRemove(t, filepath.Join(p, "data/boot", checksumsCertName)) },
		"no " + verify.RecordFile: func(t *testing.T, _, p string) { mustRemove(t, filepath.Join(p, "data/boot", verify.RecordFile)) },
		"a link in place of the signature": func(t *testing.T, _, p string) {
			sig := filepath.Join(p, "data/boot", checksumsSigName)
			other := filepath.Join(t.TempDir(), "sig")
			if err := os.WriteFile(other, []byte("sig"), 0o644); err != nil {
				t.Fatal(err)
			}
			mustRemove(t, sig)
			if err := os.Symlink(other, sig); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			stateDir, prefix := signedRuntimeFixture(t)
			change(t, stateDir, prefix)
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, noEnv)
			if act.Runtime == "" || hasRuntimeSigner(act.Env) {
				t.Fatalf("activation %+v, want the package and no signer", act)
			}
			act = Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(map[string]string{"BRIG_VERIFY": "require"}))
			if act.Env != nil || !strings.HasPrefix(act.Notice, "brig: this run is not introspected: BRIG_VERIFY is require") {
				t.Fatalf("require without a complete record: %+v", act)
			}
		})
	}
}

// A signer the person set is a setting of theirs: it is not overridden, the
// run is not introspected, and the one line names the variable, per agent as
// the core reads it. Without a record there is nothing for it to conflict
// with, and the run is introspected.
func TestThePersonsRuntimeSignerIsNotOverridden(t *testing.T) {
	stateDir, _ := signedRuntimeFixture(t)
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"the global identity":    {map[string]string{"BRIG_VERIFY_RUNTIME_IDENTITY": `^https://github\.com/me/fork/`}, `BRIG_VERIFY_RUNTIME_IDENTITY is ^https://github\.com/me/fork/`},
		"the global issuer":      {map[string]string{"BRIG_VERIFY_RUNTIME_ISSUER": "https://issuer.example"}, "BRIG_VERIFY_RUNTIME_ISSUER is https://issuer.example"},
		"the agent's identity":   {map[string]string{"BRIG_CLAUDE_CODE_VERIFY_RUNTIME_IDENTITY": "^x"}, "BRIG_CLAUDE_CODE_VERIFY_RUNTIME_IDENTITY is ^x"},
		"the agent's beats ours": {map[string]string{"BRIG_CLAUDE_CODE_VERIFY_RUNTIME_ISSUER": "https://i", "BRIG_VERIFY_RUNTIME_ISSUER": testIssuer}, "BRIG_CLAUDE_CODE_VERIFY_RUNTIME_ISSUER is https://i"},
	} {
		t.Run(name, func(t *testing.T) {
			act := Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(c.env), "claude-code")
			if act.Env != nil || act.Runtime != "" {
				t.Fatalf("the run was pointed at the package over %v: %+v", c.env, act)
			}
			if !strings.HasPrefix(act.Notice, "brig: this run is not introspected: "+c.want+",") || strings.Contains(act.Notice, "\n") {
				t.Fatalf("notice %q, want one line naming %q", act.Notice, c.want)
			}
		})
	}

	plain, _ := runtimeFixture(t)
	act := Activate(plain, testDeployment, PlatformDarwinARM64, envOf(map[string]string{"BRIG_VERIFY_RUNTIME_IDENTITY": "^x"}))
	if act.Runtime == "" || act.Notice != "" || hasRuntimeSigner(act.Env) {
		t.Fatalf("without a record, a person's signer: %+v", act)
	}
}

// A record beside the guest is checked against its release by hashing the
// two files a run boots. A further name in SHA256SUMS is no file a run reads,
// and does not fail enable.
func TestMacInstallerHashesOnlyTheGuestsFiles(t *testing.T) {
	record := append(testBootRecord(), []byte(strings.TrimPrefix(sha([]byte("not shipped")), "sha256:")+"  KVER\n")...)
	m, fx, _ := signedInstall(t, "ok", testReleaseChecksums(record, ""))
	run := m.Run
	m.Run = func(c *exec.Cmd) error {
		if err := run(c); err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(fx.prefix, "data", "boot", verify.RecordFile), record, 0o644)
	}
	if err := m.Install(context.Background(), fx.req); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if !verify.HasSignedRecord(filepath.Join(fx.prefix, "data", "boot")) {
		t.Fatal("the record was not kept")
	}
}

// A record that no longer binds, a checksums.txt that does not list the
// SHA256SUMS beside it, as after a package reinstalled by hand over a kept
// one, does not stop the run: the core would refuse it in every mode but
// off, so the run boots on the stock runtime and one line says why and what
// installs it again. So does a record with no signer recorded, which the core
// would check against the wrong workflow. A kernel that differs from a record
// that binds is not fenced here: Activate hashes nothing, and the core
// refuses it, as a change to the files should be.
func TestActivateFencesABootRecordThatNoLongerBinds(t *testing.T) {
	cases := map[string]struct {
		change func(t *testing.T, stateDir, prefix string)
		want   string
	}{
		"another release's SHA256SUMS": {func(t *testing.T, _, p string) {
			rec := strings.TrimPrefix(sha([]byte("rc14 kernel")), "sha256:") + "  Image\n"
			if err := os.WriteFile(filepath.Join(p, "data", "boot", verify.RecordFile), []byte(rec), 0o644); err != nil {
				t.Fatal(err)
			}
		}, "does not match its release"},
		"no signer recorded": {func(t *testing.T, s, p string) {
			writeTestRuntimeRecord(t, s, RuntimeRecord{Deployment: testDeployment, Platform: PlatformDarwinARM64, Prefix: p, Version: "v0.7.0"})
		}, "has no signer recorded"},
	}
	for name, c := range cases {
		for _, env := range []map[string]string{nil, {"BRIG_VERIFY": "require"}} {
			t.Run(name+" "+env["BRIG_VERIFY"], func(t *testing.T) {
				stateDir, prefix := signedRuntimeFixture(t)
				c.change(t, stateDir, prefix)
				act := Activate(stateDir, testDeployment, PlatformDarwinARM64, envOf(env))
				if env == nil && (act.Env != nil || act.Runtime != "") {
					t.Fatalf("a record the core would refuse was handed to it: %+v", act)
				}
				if env == nil && (!strings.HasPrefix(act.Notice, "brig: this run is not introspected and boots on the stock runtime: ") ||
					!strings.Contains(act.Notice, c.want) || !strings.Contains(act.Notice, "brig host introspection enable installs it again") ||
					strings.Contains(act.Notice, "\n")) {
					t.Fatalf("notice %q, want one line naming %q", act.Notice, c.want)
				}
				if env != nil && act.Env != nil {
					t.Fatalf("under require a record that does not bind was used: %+v", act)
				}
			})
		}
	}

	stateDir, prefix := signedRuntimeFixture(t)
	if err := os.WriteFile(filepath.Join(prefix, "data", "boot", "Image"), []byte("a changed kernel"), 0o644); err != nil {
		t.Fatal(err)
	}
	if act := Activate(stateDir, testDeployment, PlatformDarwinARM64, noEnv); act.Runtime == "" || !hasRuntimeSigner(act.Env) {
		t.Fatalf("a changed kernel beside a record that binds was fenced, which takes hashing it: %+v", act)
	}
}

// Enable installs again a package whose boot record no longer binds, as it
// does a package with a file missing, so the notice's "enable installs it
// again" holds, and the record is kept anew.
func TestEnableReinstallsAPackageWhoseBootRecordNoLongerBinds(t *testing.T) {
	fx, prefix, _ := signedMacEnable(t, "ok")
	if _, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	stale := strings.TrimPrefix(sha([]byte("rc14 kernel")), "sha256:") + "  Image\n"
	if err := os.WriteFile(filepath.Join(prefix, "data", "boot", verify.RecordFile), []byte(stale), 0o644); err != nil {
		t.Fatal(err)
	}
	if MacPackageInstalled(prefix)() {
		t.Fatal("a package whose record does not bind counts as installed")
	}
	res, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok")
	if err != nil || !res.Installed || fx.installs != 2 {
		t.Fatalf("Enable over a record that does not bind: %v, res %+v, installs %d", err, res, fx.installs)
	}
	if err := CheckPackage(prefix); err != nil {
		t.Fatalf("after enable: %v", err)
	}
	if act := Activate(fx.deps.StateDir, fx.rec.Deployment, PlatformDarwinARM64, noEnv); !hasRuntimeSigner(act.Env) {
		t.Fatalf("after enable the run does not check the record: %+v", act)
	}
}

// A package an earlier Brig installed at the same digest kept no record. When
// Brig is upgraded, enable installs it again so the record is kept, and
// records the signer. A package with no SHA256SUMS at all (rc11, rc12) is not
// installed again, and no signer is recorded for it.
func TestEnableKeepsTheRecordOfAPackageAnEarlierBrigInstalled(t *testing.T) {
	fx, prefix, _ := signedMacEnable(t, "ok")
	if _, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok"); err != nil {
		t.Fatalf("Enable: %v", err)
	}
	for _, name := range []string{checksumsName, checksumsSigName, checksumsCertName} {
		mustRemove(t, filepath.Join(prefix, "data", "boot", name))
	}
	writeTestRuntimeRecord(t, fx.deps.StateDir, RuntimeRecord{Deployment: fx.rec.Deployment, Platform: PlatformDarwinARM64, Prefix: prefix})
	res, err := Enable(context.Background(), fx.deps, fx.rec, grantingLease(fx), "tok")
	if err != nil || !res.Installed || fx.installs != 2 {
		t.Fatalf("Enable after an upgrade: %v, res %+v, installs %d", err, res, fx.installs)
	}
	if r, _ := ReadRuntimeRecord(fx.deps.StateDir); !verify.HasSignedRecord(filepath.Join(prefix, "data", "boot")) || r.SignerIdentity != testIdentity {
		t.Fatalf("the record was not kept, or its signer not recorded: %+v", r)
	}

	old, oldPrefix, _ := newMacEnableFixture(t)
	for i := 0; i < 2; i++ {
		if _, err := Enable(context.Background(), old.deps, old.rec, grantingLease(old), "tok"); err != nil {
			t.Fatalf("Enable %d of a package without a record: %v", i, err)
		}
	}
	if old.installs != 1 {
		t.Fatalf("a package without a record installed %d times", old.installs)
	}
	if r, _ := ReadRuntimeRecord(old.deps.StateDir); r.SignerIdentity != "" || r.SignerIssuer != "" {
		t.Fatalf("a signer was recorded with no record beside the guest: %+v", r)
	}
	if verify.HasSignedRecord(filepath.Join(oldPrefix, "data", "boot")) {
		t.Fatal("a record appeared")
	}
}
