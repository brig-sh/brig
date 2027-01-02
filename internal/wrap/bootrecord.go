package wrap

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
	// BootedAt is when the runtime reported the boot started, in UTC. It is zero
	// in a record written before a boot, which holds no more than Home and
	// NoHostCredentials.
	BootedAt time.Time `json:"bootedAt"`
	// Home is the guest home of the boot. It is recorded before the boot too,
	// while the session index says nothing yet: a host agent goes by it to leave
	// a person's sandbox alone while it boots. Empty in a record of an older
	// release. A run never reads it, so one left by a boot that failed changes
	// nothing.
	Home  string    `json:"home,omitempty"`
	Image BootImage `json:"image"`
	// BootAssets is the kernel and initrd check of a profile that boots a
	// downloaded bundle, and nil for one that boots its own image.
	BootAssets *BootAssets `json:"bootAssets,omitempty"`
	// Policies are the policies bound to the sandbox when it booted, in the
	// order they were merged. Empty, never null, when none was.
	Policies []BootPolicy `json:"policies"`
	// Relaxation is what a relaxation of the supplied policy let the sandbox
	// be booted with, and nil when there was none. A host agent ends its
	// routes by it, and a later run goes by it for a sandbox that is up.
	Relaxation *BootRelaxation `json:"relaxation,omitempty"`
	// HomeChecks are the cloud identity checks the guest home passed before
	// this boot: "aws" for a route that vends, "gcp" for a gcp route. A later
	// run attaches past an identity in that home only when the check it would
	// make was among them, since only then did the identity appear after the
	// boot. See attachableHome.
	HomeChecks []string `json:"homeChecks,omitempty"`
	// NoHostCredentials is set when the sandbox was booted to hold no
	// credential of this host. Every later run on it holds to that, until brig
	// rm. See hostcreds.go.
	NoHostCredentials bool `json:"noHostCredentials,omitempty"`
	// Replacing is set with NoHostCredentials while brig replaces the sandbox:
	// from before the old guest is removed until the new boot is recorded. It
	// stays when the boot in between fails. See holdNoHostCredentials.
	Replacing bool `json:"replacing,omitempty"`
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
	// only verified boots. Any other outcome under warn booted because warn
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
		Home:     c.Workspace,
		Image: BootImage{
			Ref:          c.Image,
			Digest:       c.BootDigest,
			Verification: BootVerification{Mode: string(c.Verify), Outcome: "unchecked"},
		},
		Policies:   policyDigests(c.policyDocs),
		Relaxation: c.bootRelaxation(),
		HomeChecks: c.homeChecks(),

		NoHostCredentials: c.NoHostCredentials,
	}
	if res := c.imageCheck; res != nil {
		rec.Image.Verification.Outcome = outcomeWords[res.Outcome]
		p := res.Policy
		rec.Image.Verification.Trust = &BootTrust{Registry: p.Registry, Identity: p.Identity,
			Issuer: p.Issuer, Replaced: p.Replaced()}
	}
	if c.Profile.GenericBoot && c.Verify != verify.Off {
		rec.BootAssets = &BootAssets{Verified: slices.Contains(c.verified, "boot assets"),
			Digest: c.bundleDigest}
	}
	return rec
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

// recordBootHome records the guest home of the sandbox about to boot, and
// returns what drops it again after a boot that failed. The record of a boot
// that the runtime could not say is over stays as it is. A write that fails is
// not said here: recordBoot writes the same file next, and says it.
func (c *Config) recordBootHome() (undo func()) {
	_ = updateBoots(func(all map[string]BootRecord) bool {
		rec := all[c.VMName]
		if !rec.BootedAt.IsZero() {
			return false
		}
		rec.Home = c.Workspace
		all[c.VMName] = rec
		return true
	})
	return func() {
		// A boot can fail and leave the sandbox, which has that home still.
		if exists, err := sandboxExists(c.Runtime, c.VMName); err == nil && exists {
			return
		}
		_ = updateBoots(func(all map[string]BootRecord) bool {
			rec, ok := all[c.VMName]
			if !ok || !rec.BootedAt.IsZero() || rec.Home != c.Workspace {
				return false
			}
			if rec.Home = ""; rec.NoHostCredentials {
				all[c.VMName] = rec
			} else {
				delete(all, c.VMName)
			}
			return true
		})
	}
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
		c.endUnrecorded()
	}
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
// cannot contain, or one that a later run would pass the credentials it was
// made to hold none of.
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
	all, err := loadBoots()
	if err != nil {
		return err
	}
	if !change(all) {
		return nil
	}
	return writeIndex(bootRecordName, all)
}

// loadBoots is BootRecords for a caller that must not take a file it cannot
// read, or one that does not parse, for an empty one. A file that is not there
// is empty.
func loadBoots() (map[string]BootRecord, error) {
	path, err := indexPath(bootRecordName)
	if err != nil {
		return nil, err
	}
	all := map[string]BootRecord{}
	blob, err := readStateFile(bootRecordName)
	if err != nil {
		return nil, fmt.Errorf("%s cannot be read, so brig leaves it as it is: %w", path, err)
	}
	if blob != nil {
		if err := json.Unmarshal(blob, &all); err != nil {
			return nil, fmt.Errorf("%s does not hold boot records, so brig leaves it as it is: %w", path, err)
		}
		if all == nil {
			all = map[string]BootRecord{}
		}
	}
	return all, nil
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

// ForgetUnbooted drops the record of name only while it holds no boot: what a
// create wrote before a boot that then failed. The host agent calls it
// for a create of its own that left no sandbox. A record of a boot stays, as it
// says whose boot was last under the name.
func ForgetUnbooted(name string) {
	if rec, ok := BootRecords()[name]; !ok || !rec.BootedAt.IsZero() {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		if rec, ok := all[name]; !ok || !rec.BootedAt.IsZero() {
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
//
// The mark that the sandbox holds no credential of the host stays, with no boot
// beside it. The run can still fail before it boots, and the next one has to
// know. A boot that has no such mark replaces the record.
func forgetBootOf(name string, bootedAt time.Time) {
	if bootedAt.IsZero() {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		rec, ok := all[name]
		if !ok || !rec.BootedAt.Equal(bootedAt) {
			return false
		}
		if rec.NoHostCredentials {
			all[name] = BootRecord{NoHostCredentials: true, Replacing: rec.Replacing}
		} else {
			delete(all, name)
		}
		return true
	})
}

// PruneBoots drops the record of every sandbox not in keep, so a sandbox
// removed outside brig does not hand its record to the next one of its name.
//
// A record with no boot yet stays, and so does the one of a sandbox that brig is
// replacing. The first was written before the boot, and the runtime lists neither
// sandbox while it pulls the image. Dropped then, a
// brig that dies before it records the boot leaves the sandbox up with no mark
// that it holds no credential of the host, and a host agent cannot tell a
// person's sandbox while it boots. brig rm, the next boot of the name and the
// host agent's cleanup of a failed create drop such a record.
//
// So does the record of a boot made at or after listed, the moment the caller
// asked the runtime for keep. That sandbox was started while the list was read,
// or after it, so the list could not name it. Dropped then, a host agent that
// started it finds no boot to bind its create to and fails the create, and a
// kill or a credential revoke of the sandbox is refused as of one unknown.
func PruneBoots(keep []string, listed time.Time) {
	// As ForgetBoot, nothing recorded is nothing to lock.
	if len(BootRecords()) == 0 {
		return
	}
	_ = updateBoots(func(all map[string]BootRecord) bool {
		pruned := false
		for name, rec := range all {
			if rec.BootedAt.IsZero() || rec.Replacing || !rec.BootedAt.Before(listed) {
				continue
			}
			if !slices.Contains(keep, name) {
				delete(all, name)
				pruned = true
			}
		}
		return pruned
	})
}
