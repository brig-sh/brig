package wrap

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/verify"
)

// VerifyRefusedError marks a boot brig stopped because the guest image or the
// kernel it boots did not verify: a bad signature, a mismatch, or a "could not
// check" under BRIG_VERIFY=require, plus the interactive refusals of the same.
//
// It carries the underlying message unchanged and only adds a class a caller can
// match, so a run refused for this reason gets an exit code of its own rather
// than folding into the general failure. EnsureRunning wraps the verify step's
// error in it, which is the one place both the image and the boot-asset checks
// pass through.
type VerifyRefusedError struct{ Err error }

func (e *VerifyRefusedError) Error() string { return e.Err.Error() }
func (e *VerifyRefusedError) Unwrap() error { return e.Err }

// checkTag and checkDigest are the two checks behind verifyImage, as variables
// so a test can hand the decision a result that a real cosign reaches only
// after cosignTimeout, such as one that timed out.
var (
	checkTag    = verify.Policy.Image
	checkDigest = verify.Policy.Verify
)

// waitNotice says once in this run that a check waits for another cosign, on
// the line a long operation is reported on.
func (c *Config) waitNotice() *verify.WaitNotice {
	if c.cosignWait == nil {
		c.cosignWait = verify.NewWaitNotice(func(what string) (end func()) {
			if s := c.spinner(); s != nil {
				return s.Spin(what)
			}
			if w := c.runtimeNotice(); w != nil {
				fmt.Fprintf(w, "brig: %s...\n", what)
			}
			return func() {}
		})
	}
	return c.cosignWait
}

// verifyImage checks the guest image before booting it, and decides what to
// do about the answer.
//
// The rule is deliberately asymmetric. An image nobody claimed to publish is
// reported and booted: bring-your-own images are a supported way to use brig,
// and blocking one would make the feature useless. An image that sits under
// our registry and fails verification is the one case that stops, because
// that combination has no innocent reading -- it means something is
// pretending to be us.
//
// There are two checks behind this one method, and the runtime decides which.
// A runtime whose store is addressable by digest (containerd on Linux, hull
// from 0.1.0-rc23) can boot the exact bytes cosign checked, so it takes
// verifyDigest: resolve the tag to a digest, verify that digest, compare it
// against the copy on disk, and hand the digest on to boot. One whose store is
// not stays on verifyTag, which checks the tag as brig always has -- because
// claiming a digest was pinned when it was not is worse than the gap the claim
// would paper over -- and says so, because a user who reads "verified" on that
// path is owed the difference. See runtime.Runtime.PinsDigest.
func (c *Config) verifyImage() error {
	if c.Verify == verify.Off {
		// Said out loud rather than passed over in silence. This was the only
		// state no command mentioned: the check returned here, before any
		// output, so a sandbox booted unchecked and nothing on screen said so.
		// The quietest path was the one that most needed a line.
		//
		// Unless the envelope has already said it. The VERIFY row carries the
		// mode, so on a run that printed the block this line is the same fact a
		// second time, four lines apart -- and a fact stated twice is one a
		// reader starts skipping. Said exactly once at every level: by the row
		// when there is one, by this line when there is not, which is every
		// default run, every -q run and every cold `brig sh`.
		//
		// A genericBoot run skips the kernel's checks too, and says so in the
		// same line, so the setting is still named once.
		if !c.envelopeShown {
			if c.Profile.GenericBoot {
				c.alertf("BRIG_VERIFY=off, so the signature and digest checks are skipped: " +
					"the guest image and the kernel it boots are not checked")
			} else {
				c.alertf("BRIG_VERIFY=off, so the guest image is not checked before it boots")
			}
		}
		return nil
	}
	if c.Runtime.PinsDigest() {
		return c.verifyDigest()
	}
	// An alert rather than a warning, on the same rule as "could not check": it
	// is a caveat on the claim, not a note beside it. What verified and what
	// boots are not provably the same bytes here -- under the default pull
	// policy they need not be, which is the limitation docs/security.md
	// records -- so a reader told nothing would believe a digest was pinned
	// when none was. The upgrade advice in it is incidental; the substance is
	// that brig's guarantee is weaker on this host than it otherwise is.
	c.alertf("%s", notice.New("this "+c.Runtime.Kind()+" cannot boot by digest").
		Note("brig verifies and boots the tag, not a pinned digest").
		Do("to boot by digest, upgrade to hull 0.1.0-rc23 or newer", ""))
	return c.verifyTag()
}

// verifyTag is the tag-level check, kept for a runtime that cannot boot by
// digest. It is brig's original behaviour, unchanged: the tag is what cosign
// sees and what the runtime boots, and under the default pull policy those need
// not be the same bytes -- the limitation documented in docs/security.md.
func (c *Config) verifyTag() error {
	end := c.phase("verifying " + c.Image)
	policy := c.VerifyPolicy
	policy.Waiting = c.waitNotice()
	res := checkTag(policy, c.Image)
	end()
	c.imageCheck = &res

	switch res.Outcome {
	case verify.Verified:
		// The per-check detail narrates rather than warns: a signature that
		// checked out is nothing to act on, and one line per check on every
		// boot is noise. What the default run gets instead is
		// one summary line for the whole step, which is what recording it here
		// is for. See sayVerified.
		c.verified = append(c.verified, "image")
		c.progressf("%s", res.Message())
		return nil

	case verify.NotOurs, verify.NoTooling:
		if c.Verify == verify.Require {
			return errors.New(res.Refusal())
		}
		c.alertf("%s", res.Notice())
		return nil

	default:
		c.alertf("%s", res.Notice())
		if res.TimedOut {
			return c.cosignHung(res, "Boot it unverified?")
		}
		if c.Verify == verify.Require {
			return errors.New("refusing to boot an image that failed verification")
		}
		if !c.confirm("Boot it anyway?") {
			// Not "turn the check off". A signature that is present and does
			// not check out is the one outcome with no innocent reading, and
			// disabling the control that caught it is not a remedy. Pulling
			// again fixes a stale or truncated copy; naming a digest the user
			// has checked themselves is the deliberate way past it.
			return errors.New("aborted: the image failed verification. Pull it again " +
				"(BRIG_PULL=always), or set BRIG_IMAGE to a digest you have checked " +
				"yourself")
		}
		return nil
	}
}

// verifyDigest is the digest-level check, for a runtime that boots the object
// it is handed rather than a name. It resolves the reference to the digest the
// registry serves, verifies that digest, and -- when the resolve succeeds --
// records it in BootDigest so EnsureRunning boots that exact object.
//
// The decision table is the same shape as verifyTag's, with two rows the tag
// path cannot express. Unresolved (a registry that could not be reached) joins
// NoTooling: nothing could be checked, so it warns and boots the tag, and only
// Require refuses. Mismatch (the local store holds a different digest than the
// one verified) joins the failure row, and splits the way Failed and NotOurs
// do: our own image stops to ask, a third party's warns. Either way brig boots
// the digest it resolved, not the copy on disk, so a "yes" boots the verified
// object rather than the suspect one.
func (c *Config) verifyDigest() error {
	// What the store already holds for this reference, so the resolve can be
	// compared against it. A runtime that cannot say returns "", which reads as
	// "no local copy" and raises no mismatch.
	end := c.phase("verifying " + c.Image)
	local, _ := c.Runtime.LocalDigest(c.Image)
	policy := c.VerifyPolicy
	policy.Waiting = c.waitNotice()
	res := checkDigest(policy, c.Image, local)
	end()
	c.imageCheck = &res

	switch res.Outcome {
	case verify.Verified, verify.NotOurs:
		// Both boot the digest we resolved. A third party's carries no signature
		// of ours, but pinning the digest still boots the bytes the registry
		// serves rather than a stale local tag.
		c.BootDigest = res.Digest
		if res.Outcome == verify.NotOurs && c.Verify == verify.Require {
			return errors.New(res.Refusal())
		}
		// The two outcomes part company here. A signature that checked out is
		// nothing to act on and narrates; an image nobody claimed to publish is
		// a gap in what was checked, and that stays on screen.
		if res.Outcome == verify.Verified {
			c.verified = append(c.verified, "image")
			c.progressf("%s", res.Message())
			return nil
		}
		c.alertf("%s", res.Notice())
		return nil

	case verify.NoTooling:
		// Nothing could be checked or pinned, so the tag boots as given. Leaving
		// BootDigest empty is what makes that happen. A missing cosign is a gap
		// in the machine's setup, said so on every boot, not something that
		// changes between one run and the next.
		if c.Verify == verify.Require {
			return errors.New(res.Refusal())
		}
		c.alertf("%s", res.Notice())
		return nil

	case verify.Unresolved:
		// The registry could not be reached, so one of our own images could not
		// be checked. That is the outage case, and it stops exactly as it did
		// before the digest check existed, when the same outage failed inside
		// `cosign verify` and asked. A boot that goes ahead here on its own
		// would let anyone who can make the registry unreachable, a captive
		// portal or a sinkhole, turn the default mode into "unchecked". Nothing
		// is pinned either way: a yes boots the cached tag.
		c.alertf("%s", res.Notice())
		if res.TimedOut {
			return c.cosignHung(res, "Boot the cached copy unverified?")
		}
		if c.Verify == verify.Require {
			return errors.New("refusing to boot an image that could not be verified " +
				"(BRIG_VERIFY=require)")
		}
		if !c.confirm("Boot the cached copy unverified?") {
			return errors.New("aborted: the registry could not be reached, so the image " +
				"could not be verified. Try again with the registry reachable, or set " +
				"BRIG_VERIFY=off to boot the cached copy unchecked")
		}
		return nil

	case verify.Mismatch:
		// Boot the resolved digest whatever we decide below: the object on disk
		// is the one we are refusing to trust, so a "yes" must not boot it.
		c.BootDigest = res.Digest
		c.alertf("%s", res.Notice())
		if !res.Ours {
			// A third party's copy differing from the registry is said and
			// booted, the same weight as NotOurs -- unless Require, which
			// trusts nothing it cannot positively verify.
			if c.Verify == verify.Require {
				return errors.New("refusing under BRIG_VERIFY=require: the local image " +
					"is not the digest the registry serves")
			}
			return nil
		}
		// Our own tag over a copy that is not the one that verified has no
		// innocent reading, so it stops exactly as a failed signature does.
		if c.Verify == verify.Require {
			return errors.New("refusing to boot: the local copy is not the verified digest")
		}
		if !c.confirm("The local copy is not the verified image. Boot the verified digest anyway?") {
			return errors.New("aborted: the local copy does not match the verified digest. " +
				"Set BRIG_PULL=always to replace it, or BRIG_VERIFY=off if you know why it differs")
		}
		return nil

	default: // verify.Failed
		c.BootDigest = res.Digest
		c.alertf("%s", res.Notice())
		if res.TimedOut {
			return c.cosignHung(res, "Boot it unverified?")
		}
		if c.Verify == verify.Require {
			return errors.New("refusing to boot an image that failed verification")
		}
		if !c.confirm("Boot it anyway?") {
			// Not "turn the check off". A signature that is present and does
			// not check out is the one outcome with no innocent reading, and
			// disabling the control that caught it is not a remedy. Pulling
			// again fixes a stale or truncated copy; naming a digest the user
			// has checked themselves is the deliberate way past it.
			return errors.New("aborted: the image failed verification. Pull it again " +
				"(BRIG_PULL=always), or set BRIG_IMAGE to a digest you have checked " +
				"yourself")
		}
		return nil
	}
}

// cosignHung decides an image check that cosign did not answer in time, on
// either path and at either step. It stops as the row it came from does: under
// require it refuses, otherwise it asks, and with nobody to ask it refuses.
//
// Only the words differ. No signature was read, so it does not say the image
// failed verification. A hung credential helper is a local cause, so it does
// not blame the registry. The detail goes in the error itself, so a caller that
// shows only the error still sees the credential helper cosign waited on when
// one is set.
func (c *Config) cosignHung(res verify.Result, question string) error {
	if c.Verify == verify.Require {
		return fmt.Errorf("refusing to boot an image that was not verified: %s "+
			"(BRIG_VERIFY=require)", res.Detail)
	}
	if !c.confirm(question) {
		return fmt.Errorf("aborted: the image was not verified: %s. Try again once "+
			"cosign answers, or set BRIG_VERIFY=off to boot it unchecked", res.Detail)
	}
	return nil
}

// sayVerified is the one line a default run prints about verification that
// held.
//
// It is the other half of the VERIFY row. The row names the policy before the
// sandbox boots, because that is all that is knowable then; this names the
// result after the checks have run. Without it a quiet run says nothing about
// verification at all, and "nothing was said" would have to be read as "it
// verified" -- an inference on an absence, about the one subject where a reader
// must never have to make one.
//
// A warning rather than narration, unlike the per-check lines it summarises.
// Those are detail about how the answer was reached and wait for --verbose;
// this is the answer, and the default run is where it belongs. -q drops it with
// everything else between an identifier and an error.
//
// One line for the whole step, not one per check. The image and the kernel are
// two checks under one policy, and a reader wants to know that what boots
// verified rather than to audit the checks -- which is also why nothing is said
// when nothing was positively checked. BRIG_VERIFY=off, an image nobody
// claimed to publish and a machine with no cosign have each already said so
// themselves, in the default output, and a run that added "verified" beside
// them would be false.
func (c *Config) sayVerified() {
	if len(c.verified) == 0 {
		return
	}
	c.warnf("%s verified", strings.Join(c.verified, " and "))
}

// confirm asks a yes/no question, defaulting to no.
//
// Without a terminal there is nobody to ask, and assuming yes would turn the
// one check that stops into one that does not. So it answers no and says
// which setting overrides it -- a scripted run that genuinely wants to
// proceed can say so in advance.
//
// A caller that has no terminal of its own says so with NoTerminal rather than
// leaving it to be guessed from this process's stdin. The two are not the same
// question for a daemon: brigd's stdin may well be a terminal, it is simply
// not the one the request came from, and asking there puts the question in
// front of nobody while the client waits.
func (c *Config) confirm(question string) bool {
	if c.NoTerminal || !IsTerminal(os.Stdin) {
		c.alertf("%s", notice.New("not a terminal, so there is nobody to ask: refusing").
			Do("to boot it regardless", "BRIG_VERIFY=off"))
		return false
	}
	c.notices().Ask(question)
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

// verifyBootAssets checks the kernel and initrd a genericBoot profile starts.
//
// brig verified the guest image and not the kernel that runs it, which is the
// more privileged of the two: the initrd carries the in-guest agent, and
// every one of the hvi profiles (docs/profiles.md) boots a bundle rather
// than its own image, so this is the ordinary path rather than an edge
// case. The bundle is signed; the check was simply never made.
//
// It is a trust root of its own, so it uses its own policy: another
// repository and another workflow, under a prefix of its own. Run through the
// image policy, it would be checked against the community-images workflow,
// which never signs a bundle, and every boot would fail. See
// verify.BootAssetsPolicy.
//
// The modes are the image's modes, so a reader has one rule to learn rather
// than two. The signature covers the bundle's manifest, not the files on
// disk, so a signature that verified records the digest and checkBootDigests
// compares the files with it once they are resolved. The summary names the
// boot assets only after that comparison.
//
// A check this process made for the same bundle in the last bootCheckWindow
// stands in for a new one. See bootmemo.go.
func (c *Config) verifyBootAssets() error { return c.checkBootSignature(false) }

// checkBootSignature is verifyBootAssets. With fresh it takes no remembered
// check for an answer.
func (c *Config) checkBootSignature(fresh bool) error {
	c.bundleRef, c.bundleDigest, c.bundleFiles, c.bundleFilesErr, c.bundleMemo = "", "", nil, nil, nil
	if c.Verify == verify.Off || !c.Profile.GenericBoot {
		return nil
	}
	// The Linux runtime bundle's kernel and initrd are its own, and the boot
	// bundle in the registry lists neither. Its release's signed record does,
	// and checkBootDigests checks that once the files are resolved, so a
	// signature on the boot bundle has nothing to say here.
	// The bundle runs on Linux alone, under hull on Linux. On
	// any other runtime, hull on macOS among them, a SHA256SUMS alone in a
	// named directory is somebody's build, or hull's own record beside what it
	// fetched, and gets the boot bundle's check. The runtime says which it is:
	// the name hull covers both.
	//
	// A directory that holds a release's complete signed record, the
	// checksums.txt and its signature files beside SHA256SUMS, is a release's
	// on any runtime, and its record is what vouches for it. The macOS
	// introspection package keeps one beside its telemetry guest, which the
	// boot bundle does not list, so without this every introspected run on a
	// Mac warned that nothing vouches for its kernel, and require refused it.
	if dir := os.Getenv("BRIG_BOOT_ASSETS"); dir != "" {
		// The runtime resolves the files from the absolute path, so the
		// record's directory is kept in the same form.
		abs, err := filepath.Abs(dir)
		if err == nil && (verify.HasSignedRecord(abs) ||
			runtime.BootsLinuxBundle(c.Runtime) && verify.HasBundleRecord(abs)) {
			c.bundleRecord = abs
			return nil
		}
	}
	ref := runtime.BootAssetsRef()
	// Its own identity and registry, but the same cosign binary: which tool to
	// run is a fact about the machine, set once by BRIG_COSIGN_BIN, and not
	// something each trust root should answer differently. Hardcoding it here
	// also made this unstubbable, so the check reached the real registry from a
	// unit test.
	policy := verify.BootAssetsPolicy()
	policy.Cosign = c.VerifyPolicy.Cosign
	end := c.phase("verifying the boot assets " + ref)
	key := bootCheckKey{ref: ref, mode: c.Verify, policy: policy}
	// After the key: who hears about a wait is no part of the question.
	policy.Waiting = c.waitNotice()
	run := func() bootCheck { return checkBootBundle(policy, ref) }
	var check bootCheck
	remembered := false
	if os.Getenv("BRIG_BOOT_ASSETS") != "" {
		// Somebody's build, which may change between two starts. Nothing about
		// a start from it is remembered or taken from another start.
		check = run()
	} else {
		check, remembered = bootChecks.check(key, fresh, run)
	}
	end()
	res := check.res

	switch res.Outcome {
	case verify.Verified:
		// Narration for the same reason the image's success line is: the
		// signature verified, and there is nothing here for anybody to do about
		// it. The summary waits for checkBootDigests, because the signature
		// vouches for a manifest and not yet for the files that boot.
		c.bundleRef, c.bundleDigest = ref, res.Digest
		c.bundleFiles, c.bundleFilesErr = check.files, check.filesErr
		if remembered {
			key.digest = res.Digest
			c.bundleMemo = &key
			c.progressf("boot assets %s: signature verified by this process %s ago", ref,
				bootCheckNow().Sub(check.at).Round(time.Second))
			return nil
		}
		c.progressf("boot assets %s: signature verified", ref)
		return nil

	case verify.NotOurs:
		// The bundle was pointed somewhere else, with BRIG_BOOT_ASSETS_REF or a
		// mirror. brig has nothing to check there and says so rather than
		// implying it checked.
		//
		// A pin on the repository the bundles moved away from verified before
		// the move and is unchecked after it, with nothing in the run to say
		// why. The message for that one names the fix, and under require the fix
		// replaces the hint to boot unchecked.
		moved := ""
		if verify.RetiredBootAssets(ref) {
			moved = fmt.Sprintf("BRIG_BOOT_ASSETS_REF names a repository that brig no longer "+
				"verifies. Unset it, or set it to a tag of %s", runtime.BootAssetsRepo)
		}
		if c.Verify == verify.Require {
			hint := "Set BRIG_VERIFY=warn to boot them unchecked"
			if moved != "" {
				hint = moved
			}
			return fmt.Errorf("refusing to boot: the boot assets at %s are not published "+
				"by brig, so their signature cannot be checked (BRIG_VERIFY=require). %s",
				ref, hint)
		}
		n := notice.New("boot assets " + ref + " are not published by brig").
			Note("nothing was checked about the kernel this sandbox boots")
		if moved != "" {
			n = n.Note("%s", moved)
		}
		c.alertf("%s", n)
		return nil

	case verify.NoTooling, verify.Unresolved:
		// Could not check, rather than failed. It follows the image's rule: said
		// out loud at every level by default, a refusal under require.
		//
		// The cause is named here. res.Message() is written about an image and
		// about booting it anyway; the subject here is the kernel, and the warn
		// line says it boots, in the words the NotOurs case above uses.
		cause := c.VerifyPolicy.CosignMissing()
		if res.Outcome == verify.Unresolved {
			// Unresolved covers every reference the resolve did not answer: a
			// registry out of reach, a tag that is not there, one that needs
			// credentials. Detail carries which of them it was.
			cause = fmt.Sprintf("the reference could not be resolved: %s", res.Detail)
		}
		if c.Verify == verify.Require {
			return fmt.Errorf("refusing to boot: the boot assets at %s could not be "+
				"verified: %s (BRIG_VERIFY=require). Set BRIG_VERIFY=warn to boot "+
				"them unchecked", ref, cause)
		}
		c.alertf("%s", notice.Newf("the boot assets at %s could not be verified: %s", ref, cause).
			Note("nothing was checked about the kernel this sandbox boots"))
		return nil

	default:
		// A signature that is present and wrong on the kernel brig is about to
		// boot. This one stops whatever the mode, short of off: there is no
		// reading of a bad signature here that is worth a prompt.
		//
		// A check cosign did not answer stops the same way, in words that do not
		// call it a bad signature.
		if res.TimedOut {
			return fmt.Errorf("refusing to boot: the boot assets at %s were not verified (%s). "+
				"Set BRIG_VERIFY=off to boot them regardless", ref, res.Detail)
		}
		return fmt.Errorf("refusing to boot: the boot assets at %s failed verification (%s). "+
			"Set BRIG_VERIFY=off to boot them regardless", ref, res.Detail)
	}
}

// registryDigests reads a bundle's per-file digests from its registry
// manifest. A variable so a unit test reads a bundle without a registry.
var registryDigests = verify.BundleDigests

// checkBootDigests compares the kernel and initrd brig hands the runtime with
// the digests the verified bundle lists for them, before the boot (#234).
//
// The signature verifyBootAssets checked covers the bundle's manifest, and
// the manifest lists each file's sha256. The files on disk are what boots,
// and nothing tied them to that manifest: a kernel swapped in the asset
// directory, or left there from an older bundle, booted under a line saying
// the boot assets verified.
//
// Who chose the directory decides what a difference means. brig chose it and
// fetched into it when BRIG_BOOT_ASSETS is unset, so a file that differs has
// no innocent reading and refuses in every mode but off. A directory named in
// BRIG_BOOT_ASSETS is somebody's build, so warn states the difference and
// boots, and require refuses. Digests brig cannot read are "cannot check",
// as elsewhere: said under warn, a refusal under require.
//
// Only a signature that verified gets here. A bundle that is not brig's, or
// one brig cannot check, has already said so, and there is no digest to
// bind.
//
// The files are hashed on every start, also when the signature check is a
// remembered one. Files that are not the ones its manifest lists end it, and
// this start makes the whole check.
func (c *Config) checkBootDigests(assets runtime.BootAssets) error {
	if c.Verify == verify.Off || !c.Profile.GenericBoot {
		return nil
	}
	if c.bundleRecord != "" {
		return c.checkBundleRecord(assets)
	}
	if c.bundleDigest == "" {
		return nil
	}
	bundle := fmt.Sprintf("%s (%s)", c.bundleRef, c.bundleDigest)
	if assets.Kernel == "" || assets.Initrd == "" {
		return c.bootDigestsUnread(assets, bundle,
			fmt.Errorf("this %s finds the kernel and initrd inside its own run", c.Runtime.Kind()))
	}

	comparing := "checking the kernel and initrd against " + c.bundleRef
	end := c.phase(comparing)
	// Another start may be fetching into the directory at this moment. Files
	// hashed half-written differ from every bundle, so the comparison, and the
	// question whose files they are, wait for that fetch and keep the next one
	// out.
	release := c.holdBootAssets(assets)
	differ, source, fallback, err := c.compareBootDigests(assets)
	stale := differ != "" && c.staleBundle(assets)
	release()
	end()
	if c.bundleMemo != nil && (differ != "" || err != nil || !c.rememberedCheckStands()) {
		bootChecks.drop(*c.bundleMemo)
		c.progressf("boot assets %s: the remembered check does not hold, checking again", c.bundleRef)
		if err := c.checkBootSignature(true); err != nil {
			return err
		}
		// Fresh, so bundleMemo is nil and this happens once.
		return c.checkBootDigests(assets)
	}
	// Files an earlier fetch left, of a bundle the tag named before it moved,
	// are fetched again: brig chose the directory and fetches into it, so
	// replacing them is its own business. A run after every publish refused
	// until somebody deleted them by hand.
	if stale {
		if rerr := c.refetchBootAssets(assets); rerr != nil {
			var hull *runtime.HullBundleError
			if errors.As(rerr, &hull) {
				return hull
			}
			return fmt.Errorf("refusing to boot: the boot assets in %s are an older bundle than the "+
				"one that verified, %s, and fetching that one failed: %v", filepath.Dir(assets.Kernel), bundle, rerr)
		}
		end := c.phase(comparing)
		// The fetch went through, so a registry that did not answer before it
		// may answer now.
		if c.bundleFilesErr != nil {
			c.bundleFiles, c.bundleFilesErr = registryDigests(c.bundleRef, c.bundleDigest)
		}
		release := c.holdBootAssets(assets)
		differ, source, fallback, err = c.compareBootDigests(assets)
		release()
		end()
	}
	switch {
	case err != nil:
		return c.bootDigestsUnread(assets, bundle, err)
	case differ != "":
		return c.bootAssetsDiffer(assets, bundle, differ)
	}
	if fallback != nil {
		return c.bootDigestsUnread(assets, bundle, recordOnly(fallback))
	}
	c.verified = append(c.verified, "boot assets")
	c.progressf("boot assets: %s and %s match the digests %s lists for %s",
		filepath.Base(assets.Kernel), filepath.Base(assets.Initrd), source, c.bundleDigest)
	return nil
}

// rememberedCheckStands reports whether the remembered check this run took its
// digest from is still there. The resolve after it can download for minutes, so
// the entry is asked for again, by the digest too: it may have run out, or a
// newer check may have found another bundle.
func (c *Config) rememberedCheckStands() bool {
	_, ok := bootChecks.lookup(*c.bundleMemo)
	return ok
}

// holdBootAssets keeps other starts from fetching over assets until release is
// called. A directory somebody named is never fetched into, so nothing is held
// there.
func (c *Config) holdBootAssets(assets runtime.BootAssets) (release func()) {
	if assets.Named {
		return func() {}
	}
	return runtime.HoldBootAssets(filepath.Dir(assets.Kernel), c.runtimeNotice())
}

// verifiedBootRef is the boot bundle at the digest whose signature verified,
// or "" when none did.
func (c *Config) verifiedBootRef() string {
	if c.bundleDigest == "" {
		return ""
	}
	return verify.RefWithDigest(c.bundleRef, c.bundleDigest)
}

// compareBootDigests compares the kernel and initrd with what the verified
// bundle lists. differ says how they differ, empty when they match, and
// source names where the list came from. fallback is the registry's error
// when that list is hull's record, as expectedBootDigests returns it. err is
// a list brig could not read.
func (c *Config) compareBootDigests(assets runtime.BootAssets) (differ, source string, fallback, err error) {
	expected, source, fallback, err := c.expectedBootDigests(filepath.Dir(assets.Kernel))
	var other *verify.OtherBundleError
	switch {
	case errors.As(err, &other):
		return other.Error(), "", nil, nil
	case err != nil:
		return "", "", nil, err
	}
	var lines []string
	for _, path := range []string{assets.Kernel, assets.Initrd} {
		name := filepath.Base(path)
		want := expected[name]
		if want == "" {
			return "", "", nil, fmt.Errorf("%s lists no digest for %s", source, name)
		}
		got, err := verify.FileDigest(path)
		if err != nil {
			return "", "", nil, err
		}
		if got != want {
			lines = append(lines, fmt.Sprintf("%s is %s, not the %s it lists", name, got, want))
		}
	}
	return strings.Join(lines, ". "), source, fallback, nil
}

// staleBundle reports whether the files are an older bundle's, in a directory
// brig chose: the record beside them names a bundle other than the one that
// verified, and they are the files it lists. Files that match no record are
// somebody's change, and stay a refusal.
func (c *Config) staleBundle(assets runtime.BootAssets) bool {
	if assets.Named {
		return false
	}
	recorded, files, err := verify.RecordedBundle(filepath.Dir(assets.Kernel))
	if err != nil || recorded == c.bundleDigest {
		return false
	}
	for _, path := range []string{assets.Kernel, assets.Initrd} {
		want := files[filepath.Base(path)]
		got, err := verify.FileDigest(path)
		if want == "" || err != nil || got != want {
			return false
		}
	}
	return true
}

// refetchBootAssets fetches the bundle that verified, by its digest, over an
// older bundle's files.
func (c *Config) refetchBootAssets(assets runtime.BootAssets) error {
	r, ok := c.Runtime.(runtime.BootResolver)
	if !ok {
		return fmt.Errorf("this %s cannot fetch them", c.Runtime.Kind())
	}
	c.progressf("boot assets in %s are an older bundle; fetching %s",
		filepath.Dir(assets.Kernel), c.verifiedBootRef())
	fresh, err := r.ResolveBootAssets(runtime.BootFetch{Ref: c.verifiedBootRef(), Replace: true},
		c.runtimeNotice(), c.runtimeOutput())
	if err != nil {
		return err
	}
	// The run boots the paths resolved before. A fetch that put the files
	// anywhere else leaves those paths holding the older bundle.
	if fresh.Kernel != assets.Kernel || fresh.Initrd != assets.Initrd {
		return fmt.Errorf("the fetch resolved %s and %s, not the files compared", fresh.Kernel, fresh.Initrd)
	}
	return nil
}

// expectedBootDigests is what the verified bundle lists for its files: the
// registry manifest at that digest first, and hull's provenance record in dir
// when the manifest could not be read. fallback is the registry's error when the
// list comes from the record, and nil when it comes from the registry. A
// record of another bundle comes back as verify.OtherBundleError, whatever the
// registry said.
//
// A registry that answered with a manifest brig refused gets no fallback. A
// record that agrees with the files would say nothing about the registry
// answering the signed digest with other bytes.
func (c *Config) expectedBootDigests(dir string) (files verify.BootDigests, source string, fallback, err error) {
	files, err = c.bundleFiles, c.bundleFilesErr
	if err == nil {
		return files, "the registry manifest", nil, nil
	}
	var refused *verify.ManifestRefusedError
	if errors.As(err, &refused) {
		return nil, "", nil, fmt.Errorf("brig refused the registry's answer for it: %w", err)
	}
	recorded, perr := verify.ProvenanceDigests(dir, c.bundleDigest)
	if perr == nil {
		return recorded, "hull's provenance record", err, nil
	}
	var other *verify.OtherBundleError
	if errors.As(perr, &other) {
		return nil, "", nil, perr
	}
	return nil, "", nil, fmt.Errorf("the registry manifest could not be read (%v), and there is no provenance record for it in %s", err, dir)
}

// recordOnly is the "cannot check" cause for files that match hull's
// provenance record while the registry manifest could not be read. hull writes
// the record into the directory it describes, so anything that can rewrite the
// kernel there can rewrite the record to match, and a match is not a
// verification.
func recordOnly(registryErr error) error {
	return fmt.Errorf("the registry manifest could not be read (%v), and only hull's provenance "+
		"record lists them. That record sits beside the files, so it does not vouch for them", registryErr)
}

// bootAssetsDiffer decides a kernel or initrd that is not the file the
// verified bundle lists.
func (c *Config) bootAssetsDiffer(assets runtime.BootAssets, bundle, detail string) error {
	dir := filepath.Dir(assets.Kernel)
	if !assets.Named {
		// Deleting the files is the remedy on both runtimes: the resolve then
		// fetches the reference brig verified, hull pinned to it as well.
		return fmt.Errorf("refusing to boot: the boot assets in %s are not the bundle that "+
			"verified, %s: %s. Delete both files there and run again to fetch the bundle, or "+
			"set BRIG_BOOT_ASSETS to that directory if they are your own build", dir, bundle, detail)
	}
	if c.Verify == verify.Require {
		return fmt.Errorf("refusing to boot: BRIG_BOOT_ASSETS names %s, and its boot assets "+
			"are not the bundle that verified, %s: %s (BRIG_VERIFY=require).%s Set "+
			"BRIG_VERIFY=warn to boot them", dir, bundle, detail, c.linuxBundleNote(assets))
	}
	rows := notice.Newf("BRIG_BOOT_ASSETS names %s, and its boot assets are not the bundle "+
		"that verified, %s: %s", dir, bundle, detail).
		Note("booting them as your own build, so nothing vouches for the kernel this sandbox boots")
	if c.linuxBundleNote(assets) != "" {
		rows.Note("%s", linuxBundleOld).Do("to install a bundle that keeps one, re-run brig's install.sh", "")
	}
	c.alertf("%s", rows)
	return nil
}

// bootDigestsUnread decides digests brig cannot read, or files it cannot
// hash: "cannot check", said under warn and refused under require.
func (c *Config) bootDigestsUnread(assets runtime.BootAssets, bundle string, cause error) error {
	if c.Verify == verify.Require {
		return fmt.Errorf("refusing to boot: cannot read the digests of the boot bundle %s: %v, "+
			"so the kernel and initrd were not compared with it (BRIG_VERIFY=require).%s Set "+
			"BRIG_VERIFY=warn to boot them without the comparison", bundle, cause, c.linuxBundleNote(assets))
	}
	c.alertf("%s", notice.Newf("cannot read the digests of the boot bundle %s: %v", bundle, cause).
		Note("the kernel and initrd boot without being compared with it"))
	return nil
}

// linuxBundleNote says why a directory from an older Linux runtime bundle
// gets here. Its launcher sets BRIG_BOOT_ASSETS to the kernel and initrd it
// carries, and a bundle that keeps no signed record of them reaches the boot
// bundle's check, which lists neither.
//
// brig cannot tell that launcher's directory from anyone else's once it keeps
// no record, so the note is about the launcher, and only a named directory on
// a runtime that boots the bundle's files gets it: hull on Linux.
// On hull on macOS the bundle plays no part, and a note about it sent a Mac
// user who named a build of their own looking in the wrong place.
func (c *Config) linuxBundleNote(assets runtime.BootAssets) string {
	if !assets.Named || !runtime.BootsLinuxBundle(c.Runtime) {
		return ""
	}
	return " " + notice.Sentence(linuxBundleOld) + ". Re-run brig's install.sh to install one that does."
}

// linuxBundleOld is why an old Linux runtime bundle's kernel cannot be
// checked: said as a note in a warning, and as a sentence in a refusal.
const linuxBundleOld = "the Linux runtime bundle's launcher sets BRIG_BOOT_ASSETS to the kernel " +
	"and initrd it carries, and a bundle this old keeps no signed record of them"

// checkBundleRecord checks the kernel and initrd in a directory that keeps a
// release's record against that record, which the release signed (#234): the
// Linux runtime bundle's, or any directory with a complete signed record, the
// macOS introspection package's guest among them.
//
// The release chose these files, not whoever runs brig, so a file the record
// does not list refuses in every mode but off, as a file in a directory brig
// chose does. So does a record the release's checksums.txt does not list, and
// a checksums.txt whose signature does not verify. The files are compared with
// the record first, since that needs no network: a record brig cannot check
// -- no cosign, no signature files beside it, no answer from Sigstore, a
// cosign that could not open its own cache -- is "cannot check" only for files
// that match it. That is said under warn, and a refusal under require.
//
// The files and the record are read and compared on every start. Only the
// answer about the signature may be a remembered one; see recordSignature.
func (c *Config) checkBundleRecord(assets runtime.BootAssets) error {
	dir := c.bundleRecord
	if assets.Kernel == "" || assets.Initrd == "" {
		return c.bundleRecordUnread(dir,
			fmt.Errorf("this %s finds the kernel and initrd inside its own run", c.Runtime.Kind()))
	}
	for _, path := range []string{assets.Kernel, assets.Initrd} {
		if filepath.Dir(path) != filepath.Clean(dir) {
			return c.bundleRecordUnread(dir, fmt.Errorf("the runtime resolved %s, which is not beside the record", path))
		}
	}

	files, err := verify.RecordDigests(dir)
	if err != nil {
		return c.bundleRecordUnread(dir, err)
	}
	var differ []string
	for _, path := range []string{assets.Kernel, assets.Initrd} {
		name := filepath.Base(path)
		want := files[name]
		if want == "" {
			return c.bundleRecordDiffers(dir, fmt.Sprintf("the record lists no %s", name))
		}
		got, err := verify.FileDigest(path)
		if err != nil {
			return c.bundleRecordUnread(dir, err)
		}
		if got != want {
			differ = append(differ, fmt.Sprintf("%s is %s, not the %s it lists", name, got, want))
		}
	}
	if len(differ) > 0 {
		return c.bundleRecordDiffers(dir, strings.Join(differ, ". "))
	}

	rec, err := verify.ReadBundleRecord(dir)
	var unlisted *verify.UnlistedRecordError
	switch {
	case errors.As(err, &unlisted):
		return c.bundleRecordDiffers(dir, err.Error())
	case err != nil:
		return c.bundleRecordUnread(dir, err)
	}

	// Its own identity, and the same cosign binary, for the reason
	// verifyBootAssets gives.
	policy := c.RuntimePolicy
	if policy.Identity == "" || policy.Issuer == "" {
		policy = verify.RuntimeBundlePolicy()
	}
	policy.Cosign = c.VerifyPolicy.Cosign
	end := c.phase("verifying the signed record of " + rec.Release)
	check, remembered := c.recordSignature(policy, rec)
	end()
	res := check.res
	switch res.Outcome {
	case verify.Verified:
	case verify.NoTooling:
		return c.bundleRecordUnread(dir, errors.New(c.VerifyPolicy.CosignMissing()))
	case verify.Unresolved:
		return c.bundleRecordUnread(dir,
			fmt.Errorf("cosign could not reach Sigstore, or not set itself up, to check the release's signature: %s", res.Detail))
	default:
		fork := "a bundle released from a fork needs BRIG_VERIFY_RUNTIME_IDENTITY set to its release workflow"
		if !runtime.BootsLinuxBundle(c.Runtime) {
			fork = "a release signed by another workflow needs BRIG_VERIFY_RUNTIME_IDENTITY set to it"
		}
		return c.bundleRecordDiffers(dir,
			fmt.Sprintf("the signature on the release's checksums.txt did not verify (%s); %s", res.Detail, fork))
	}
	if remembered {
		c.progressf("boot assets: the signature on %s was verified by this process %s ago", rec.Release,
			bootCheckNow().Sub(check.at).Round(time.Second))
	}
	c.verified = append(c.verified, "boot assets")
	whose := "the runtime bundle's signed record"
	if !runtime.BootsLinuxBundle(c.Runtime) {
		whose = "the signed record of their release"
	}
	c.progressf("boot assets: %s and %s match %s, %s",
		filepath.Base(assets.Kernel), filepath.Base(assets.Initrd), whose, rec.Release)
	return nil
}

// The record's messages name the Linux runtime bundle, and its install.sh as
// the way to put the files back, only on a runtime that boots that bundle.
// Elsewhere the record is another release's, the macOS introspection
// package's among them, and a line about the Linux bundle would send its
// reader to an installer that has nothing to do with the files.

// bundleRecordDiffers refuses a kernel or initrd that the signed record
// beside it does not vouch for.
func (c *Config) bundleRecordDiffers(dir, detail string) error {
	if !runtime.BootsLinuxBundle(c.Runtime) {
		return fmt.Errorf("refusing to boot: the kernel and initrd in %s are not the ones the "+
			"signed record beside them lists: %s. Reinstall the release that put them there, or "+
			"point BRIG_BOOT_ASSETS at a directory of your own build", dir, detail)
	}
	return fmt.Errorf("refusing to boot: the kernel and initrd in %s are not the ones the "+
		"Linux runtime bundle's signed record lists: %s. Re-run brig's install.sh to "+
		"reinstall the bundle, or point BRIG_BOOT_ASSETS at a directory of your own build",
		dir, detail)
}

// bundleRecordUnread decides a signed record that brig cannot check: said
// under warn, refused under require.
func (c *Config) bundleRecordUnread(dir string, cause error) error {
	what := fmt.Sprintf("the Linux runtime bundle's kernel and initrd in %s against its signed record", dir)
	if !runtime.BootsLinuxBundle(c.Runtime) {
		what = fmt.Sprintf("the kernel and initrd in %s against the signed record beside them", dir)
	}
	if c.Verify == verify.Require {
		return fmt.Errorf("refusing to boot: cannot check %s: %v (BRIG_VERIFY=require). Set "+
			"BRIG_VERIFY=warn to boot them without the check", what, cause)
	}
	c.alertf("%s", notice.Newf("cannot check %s: %v", what, cause).
		Note("they boot without the check"))
	return nil
}
