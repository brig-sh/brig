package wrap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// The boot record: what each sandbox was booted with, keyed by sandbox name.
//
// The run says what verification found and which policies apply, and then the
// terminal scrolls away. A person who comes back to a running sandbox, or a
// program that watches a host's sandboxes, had no way to ask which image
// digest is running in it, whether its signature checked out, under which
// trust policy, or which policies were bound when it booted. `brig --json ls`
// answers that from this record.
//
// Written once per boot and nowhere else, the way the network posture is: a
// command that finds the sandbox up did not boot it, and recording what that
// command would have checked would describe a boot that never happened. A
// policy edited since is not in force until the next boot, so the record keeps
// the digest of the document as it was bound, not the file as it is now.
//
// A file of its own, for the reason networks.json gives: an older release
// rewrites sessions.json with the fields it knows. Unlike sessions.json, every
// read-modify-write holds a lock on boots.json.lock. A host agent refuses to
// contain a sandbox it has no record for, so a record lost to a race, such as
// a removal of one sandbox writing back the file it read before another
// sandbox's boot was recorded, leaves a running sandbox it cannot contain.
// The lock orders the writers of this build only: an older brig that shares
// the state directory writes boots.json without it, and can still lose a
// record that way.

// bootRecordName is the file, inside stateDir.
const bootRecordName = "boots.json"

// BootRecord is what one sandbox was booted with.
type BootRecord struct {
	// BootedAt is when the runtime reported the boot started, in UTC.
	BootedAt time.Time `json:"bootedAt"`
	Image    BootImage `json:"image"`
	// BootAssets is the kernel and initrd check of a profile that boots a
	// downloaded bundle, and nil for one that boots its own image.
	BootAssets *BootAssets `json:"bootAssets,omitempty"`
	// Policies are the policies bound to the sandbox when it booted, in the
	// order they were merged. Empty, never null, when none was.
	Policies []BootPolicy `json:"policies"`
	// Isolation is IsolationProcess for a sandbox booted as a host process,
	// and empty for a microVM, so the record of a microVM boot, and every
	// record an older release wrote, keeps its bytes. A later line that
	// names no isolation reads it and joins the sandbox as what it is.
	Isolation string `json:"isolation,omitempty"`
	// AgentBinary is the host binary a process sandbox execs as its agent,
	// from the profile's process.execHost, with the sha256 it had at boot, on
	// macOS and on Linux alike. Every exec checks the file against it. Nil
	// when the agent is the image's.
	AgentBinary *BootAgentBinary `json:"agentBinary,omitempty"`
	// LoopbackPorts are the host loopback ports hull allowed a process
	// sandbox on macOS to reach, which its Seatbelt profile fixes at boot. A
	// later line whose routes use another port restarts the sandbox.
	LoopbackPorts []int `json:"loopbackPorts,omitempty"`
}

// BootAgentBinary is the agent binary a process sandbox was booted to exec,
// and its sha256 at boot, in hex.
type BootAgentBinary struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// BootImage is the guest image as it was checked and booted.
type BootImage struct {
	// Ref is the reference the run named.
	Ref string `json:"ref"`
	// Digest is the digest the runtime was told to boot. Omitted when the tag
	// booted: a runtime that cannot boot by digest, or a check that resolved
	// none. A digest here is one brig handed the runtime, never one it read
	// back.
	Digest       string           `json:"digest,omitempty"`
	Verification BootVerification `json:"verification"`
}

// BootVerification is the signature decision the boot went ahead under.
type BootVerification struct {
	// Mode is BRIG_VERIFY: off, warn or require.
	Mode string `json:"mode"`
	// Outcome is what the check found: verified, not-ours, no-tooling,
	// unresolved, mismatch or failed, and unchecked under off. Under require
	// only verified boots. no-image is a boot of no image, which nothing
	// checks: a process sandbox on macOS that runs process.execHost. Any other outcome under warn booted because warn
	// boots it, or because the person at the terminal said yes.
	Outcome string `json:"outcome"`
	// Trust is the policy the check ran under, omitted when nothing was
	// checked.
	Trust *BootTrust `json:"trust,omitempty"`
}

// BootTrust is the trust policy a check ran under: which registry prefix
// counts as the publisher's, and which signer identity and issuer it accepts.
type BootTrust struct {
	Registry string `json:"registry"`
	Identity string `json:"identity"`
	Issuer   string `json:"issuer"`
	// Replaced is set when BRIG_VERIFY_REGISTRY, BRIG_VERIFY_IDENTITY or
	// BRIG_VERIFY_ISSUER replaced the policy brig ships.
	Replaced bool `json:"replaced"`
}

// BootAssets is the kernel and initrd check of a genericBoot profile.
type BootAssets struct {
	// Verified is set when the bundle's signature verified and the files that
	// booted matched it.
	Verified bool `json:"verified"`
	// Digest is the bundle digest whose signature verified, omitted when none
	// did.
	Digest string `json:"digest,omitempty"`
}

// BootPolicy is one policy bound to the sandbox when it booted.
type BootPolicy struct {
	Name string `json:"name"`
	// Digest is the sha256 of the document as brig parsed it, in its JSON
	// form, so two files that parse to the same policy share it and an edit
	// that changes a rule changes it.
	Digest string `json:"digest"`
}

// outcomeNoImage is the record's outcome for a boot that booted no image: a
// process sandbox on macOS that runs process.execHost in its place.
const outcomeNoImage = "no-image"

// outcomeWords are the record's words for each outcome.
var outcomeWords = map[verify.Outcome]string{
	verify.Verified:   "verified",
	verify.NotOurs:    "not-ours",
	verify.NoTooling:  "no-tooling",
	verify.Failed:     "failed",
	verify.Mismatch:   "mismatch",
	verify.Unresolved: "unresolved",
}

// bootRecord is the record of the boot this run is about to make.
func (c *Config) bootRecord(now time.Time) BootRecord {
	rec := BootRecord{
		BootedAt: now.UTC(),
		Image: BootImage{
			Ref:          c.Image,
			Digest:       c.BootDigest,
			Verification: BootVerification{Mode: string(c.Verify), Outcome: "unchecked"},
		},
		Policies: policyDigests(c.policyDocs),
	}
	// No image booted, and none was checked: the outcome says so rather
	// than read as a check that was skipped.
	if c.macExecHost() {
		rec.Image.Verification.Outcome = outcomeNoImage
	}
	if res := c.imageCheck; res != nil {
		rec.Image.Verification.Outcome = outcomeWords[res.Outcome]
		p := res.Policy
		rec.Image.Verification.Trust = &BootTrust{Registry: p.Registry, Identity: p.Identity,
			Issuer: p.Issuer, Replaced: p.Replaced()}
	}
	// A process sandbox boots no kernel, so it has no boot assets to record,
	// and its record says what it is, so a later line joins it as one.
	if c.processIsolation() {
		rec.Isolation = IsolationProcess
		if c.macProcess() {
			rec.LoopbackPorts = slices.Clone(c.routePorts)
		}
		rec.AgentBinary = c.agentPin
		if rec.AgentBinary == nil {
			// A record built without EnsureRunning's read, as a test builds
			// one. A file that cannot be read is pinned to nothing, which no
			// exec matches.
			pin, err := c.agentBinaryPin()
			if err != nil {
				pin = &BootAgentBinary{Path: c.agentPinPath()}
			}
			rec.AgentBinary = pin
		}
		return rec
	}
	if c.Profile.GenericBoot && c.Verify != verify.Off {
		rec.BootAssets = &BootAssets{Verified: slices.Contains(c.verified, "boot assets"),
			Digest: c.bundleDigest}
	}
	return rec
}

// agentBinaryPin reads the agent binary a process sandbox execs from the
// host, the profile's process.execHost (at its real path on Linux, see
// agentPinPath), and returns it with its sha256: what the boot record keeps
// and every exec checks. Nil when the run names none.
func (c *Config) agentBinaryPin() (*BootAgentBinary, error) {
	bin := c.agentPinPath()
	if bin == "" {
		return nil, nil
	}
	sum, err := fileSHA256(bin)
	if err != nil {
		return nil, fmt.Errorf("process.execHost names %s, and brig cannot read it to pin it: %w",
			c.execHostNamed(bin), err)
	}
	return &BootAgentBinary{Path: bin, SHA256: sum}, nil
}

// execHostNamed is process.execHost as a refusal names it: as the profile
// writes it, and with bin, the file brig pins, after it when that differs.
func (c *Config) execHostNamed(bin string) string {
	if named := c.execHost(); named != bin {
		return named + " (" + bin + ")"
	}
	return bin
}

// fileSHA256 is the sha256 of the file at p, in hex.
func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// checkAgentBinary refuses an exec into a sandbox whose agent binary is not
// the file it was booted to run: the boot record pinned the sha256 of
// process.execHost, and the file on the host now has another. nil when the
// record pins none, which is every sandbox but a process one that names its
// agent. On Linux the sandbox reads the same file, bound by hull or through
// the directory shared read-only, so the host's file is the one the exec
// runs.
//
// A hull whose --idle takes --exec-host pins the binary too, and checks it
// at every hull exec. brig keeps this check beside hull's, for three reasons.
// An older hull pins nothing on Linux, and only /bin/sleep on macOS. A
// profile edited since the boot can name another binary, which hull's pin
// does not cover. And this refusal comes before hull is asked anything, with
// the command that pins anew.
func (c *Config) checkAgentBinary() error {
	rec, ok := BootRecords()[c.VMName]
	// The binary the exec runs is the profile's today, and the pin is of the
	// one the sandbox was booted with: a profile edited to name another
	// binary since, or on Linux a link moved to another file, would
	// otherwise run it unpinned.
	if want := c.agentPinPath(); want != "" {
		if !ok || rec.AgentBinary == nil || rec.AgentBinary.Path != want {
			pinned := "no agent binary"
			if ok && rec.AgentBinary != nil {
				pinned = rec.AgentBinary.Path
			}
			return fmt.Errorf("process.execHost names %s, and the sandbox %s was booted pinning %s; "+
				"`%s` and run again, which pins it anew", c.execHostNamed(want), c.VMName, pinned,
				c.stopCommand())
		}
	}
	if !ok || rec.AgentBinary == nil {
		return nil
	}
	pin := rec.AgentBinary
	now, err := fileSHA256(pin.Path)
	if err != nil {
		now = "unreadable: " + err.Error()
	}
	if pin.SHA256 != "" && now == pin.SHA256 {
		return nil
	}
	recorded := pin.SHA256
	if recorded == "" {
		recorded = "none"
	}
	return fmt.Errorf("the agent binary %s changed since the sandbox was booted (recorded %s, now %s); "+
		"`%s` and run again, which pins it anew", pin.Path, recorded, now, c.stopCommand())
}

// policyDigests names each bound policy with the digest of its document.
func policyDigests(docs []policy.Policy) []BootPolicy {
	out := make([]BootPolicy, 0, len(docs))
	for _, d := range docs {
		digest := ""
		if blob, err := json.Marshal(d); err == nil {
			sum := sha256.Sum256(blob)
			digest = "sha256:" + hex.EncodeToString(sum[:])
		}
		out = append(out, BootPolicy{Name: d.Metadata.Name, Digest: digest})
	}
	return out
}

// recordBoot records what this run booted, and returns the record. A warning
// when the write fails: the sandbox is up, and only `brig ls` loses the
// record. The record is returned all the same, because the boot happened.
func (c *Config) recordBoot() BootRecord {
	rec := c.bootRecord(time.Now())
	err := updateBoots(func(all map[string]BootRecord) bool {
		all[c.VMName] = rec
		return true
	})
	if err != nil {
		c.warnf("could not record what %s was booted with: %v", c.VMName, err)
		return rec
	}
	c.bootRecordedAt = rec.BootedAt
	return rec
}

// updateBoots reads the boot records, lets change edit them, and writes them
// back when change reports that it did, all under an exclusive lock beside
// boots.json, so two brig processes that each change one record keep both
// changes. change must not call updateBoots: the lock is not reentrant.
//
// A file that is there and cannot be read, or does not parse, fails the
// update and is left as it is. readIndex takes such a file for an empty one,
// which suits a read, but the write after it would keep only this change and
// drop the record of every other sandbox, each a sandbox a host agent then
// cannot contain.
func updateBoots(change func(all map[string]BootRecord) bool) error {
	path, err := indexPath(bootRecordName)
	if err != nil {
		return err
	}
	unlock, err := runtime.LockBeside(path)
	if err != nil {
		return err
	}
	defer unlock()
	all := map[string]BootRecord{}
	blob, err := readStateFile(bootRecordName)
	if err != nil {
		return fmt.Errorf("%s cannot be read, so brig leaves it as it is: %w", path, err)
	}
	if blob != nil {
		if err := json.Unmarshal(blob, &all); err != nil {
			return fmt.Errorf("%s does not hold boot records, so brig leaves it as it is: %w", path, err)
		}
		if all == nil {
			all = map[string]BootRecord{}
		}
	}
	if !change(all) {
		return nil
	}
	return writeIndex(bootRecordName, all)
}

// BootedRun describes a boot to a build's Booted hook. It carries names, a
// time and digests, nothing a hook could use to change the run.
type BootedRun struct {
	// Sandbox is the name of the sandbox that booted.
	Sandbox string
	// Ref is the agent, or agent@name, as the run names it: the Ref the
	// build's attach hook is given for the same run. For a Brigfile target it
	// is the profile the target boots.
	Ref string
	// Boot is the record of the boot, as boots.json holds it.
	Boot BootRecord
}

// bootedRef is the Ref of BootedRun.
func (c *Config) bootedRef() string {
	if c.RawName == "" {
		return c.Profile.Name
	}
	return c.Profile.Name + "@" + c.RawName
}

// BootRecords is every sandbox's boot record, keyed by sandbox name. A
// sandbox booted by an older release has none.
func BootRecords() map[string]BootRecord {
	return readIndex[BootRecord](bootRecordName)
}

// ForgetBoot drops the record of a removed sandbox. Errors are dropped, as
// ForgetBootedNet drops its own.
func ForgetBoot(name string) {
	// Read first without the lock, so a command with nothing to forget
	// creates no lock file in a state directory it would not write.
	if _, ok := BootRecords()[name]; !ok {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		if _, ok := all[name]; !ok {
			return false
		}
		delete(all, name)
		return true
	})
}

// recordedBoot is the BootedAt of the boot recorded for name, and zero when
// none is.
func recordedBoot(name string) time.Time {
	return BootRecords()[name].BootedAt
}

// forgetBootOf drops the record of name only while it is the boot booted at
// bootedAt, and drops nothing when bootedAt is zero. A run reads the boot it
// replaces before it removes the old guest, and drops its record only after
// the checks before its own boot. A record that changed in between is for a
// boot another run made of the name since, and stays.
//
// The check and the removal are one update under the lock, so a record
// written between them is not dropped either.
func forgetBootOf(name string, bootedAt time.Time) {
	if bootedAt.IsZero() {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		if rec, ok := all[name]; !ok || !rec.BootedAt.Equal(bootedAt) {
			return false
		}
		delete(all, name)
		return true
	})
}

// PruneBoots drops the record of every sandbox not in keep, so a sandbox
// removed outside brig does not hand its record to the next one of its name.
func PruneBoots(keep []string) {
	// As ForgetBoot, nothing recorded is nothing to lock.
	if len(BootRecords()) == 0 {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		pruned := false
		for name := range all {
			if !slices.Contains(keep, name) {
				delete(all, name)
				pruned = true
			}
		}
		return pruned
	})
}
