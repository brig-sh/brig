package wrap

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/notice"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/termfilter"
)

// BuildEnv resolves everything the guest is handed for this invocation.
//
// It is called once per command and never by Stop: stopping a sandbox needs
// nothing but the instance name, and opening the secret store for it would
// raise a keychain approval prompt for a command that needs no credential.
func (c *Config) BuildEnv() (creds.Set, error) {
	// What building the binding list dropped, said before anything can fail:
	// that decision was made when the list was built, and holding it back
	// because a later step failed would tell the user half of what happened to
	// their BRIG_FORWARD_ENV. Whatever fails below still prints after it.
	for _, w := range c.envWarnings {
		c.warnf("%s", w)
	}
	// Beside them, and for the same reason: this too was decided in Load, it
	// is nobody's fault and no reason to fail, and the run it applies to is
	// the one about to create the new directory. See slugMigrationNotice.
	for _, w := range c.slugMigration {
		c.warnf("%s", w)
	}

	// Resolved before anything else touches the sandbox, and returned as an
	// error rather than a warning: a run whose secret cannot be resolved must
	// fail, saying which secret is missing and how to create it, instead of
	// creating a sandbox that will fail later and less legibly. Both callers
	// (cmd/brig and cmd/brigd) return this before EnsureRunning.
	res, err := c.resolveSecrets()
	if err != nil {
		return creds.Set{}, err
	}
	c.secrets = res
	for _, w := range res.Warnings {
		// Multi-line by construction: a heading and a row per command that
		// changes it. See Notices for how a block prints.
		c.warnf("%s", w)
	}
	set := creds.Bind(c.Profile, c.Env, res.Values, os.LookupEnv, creds.Options{
		AllowRefs:   c.AllowRefs,
		AllowDenied: c.AllowDenied,
	})
	for _, w := range set.Warnings {
		c.warnf("%s", w)
	}

	// Never let git block on an interactive credential prompt: inside an
	// agent session there is no one to answer it, so git hangs and the agent
	// looks wedged. Fail fast instead. Deliberately unconditional -- a
	// missing token is exactly when git wants to prompt. GIT_TERMINAL_PROMPT=1
	// on the host opts back in.
	prompt := os.Getenv("GIT_TERMINAL_PROMPT")
	if prompt == "" {
		prompt = "0"
	}
	set.AddPlumbing("GIT_TERMINAL_PROMPT", prompt)

	if c.GitIdentity {
		if c.GitName != "" {
			set.AddPlumbing("GIT_AUTHOR_NAME", c.GitName)
			set.AddPlumbing("GIT_COMMITTER_NAME", c.GitName)
		}
		if c.GitEmail != "" {
			set.AddPlumbing("GIT_AUTHOR_EMAIL", c.GitEmail)
			set.AddPlumbing("GIT_COMMITTER_EMAIL", c.GitEmail)
		}
	}

	if err := c.SetupGit(&set); err != nil {
		return set, err
	}
	c.warnExpiredSecrets()
	return set, nil
}

// resolveSecrets reads what this run needs out of the store, opening it only
// when something needs it -- so a run that needs no secret raises no keychain
// prompt.
//
// The decision to open is creds.Needed's rather than a length check here, and
// it is a better one: a profile declaring secrets that this run's environment
// already answers no longer opens the store either.
//
// The list is read off the profile rather than copied onto Config: two fields
// holding one list is two fields that can disagree, and the one that would then
// decide whether the store is opened at all is not the one resolution reads.
//
// The sandbox name goes into the error rather than the profile name: the user
// asked to create this sandbox, and that is the name every other brig command
// takes.
func (c *Config) resolveSecrets() (creds.Resolution, error) {
	open := c.OpenStore
	if open == nil {
		open = openStore
	}
	return creds.ResolveSecrets(c.Profile, c.VMName, open, os.LookupEnv)
}

// sessionRefusal is why this session cannot be run at all, whatever the
// backend, or nil. EnsureRunning returns it before anything else, and Plan
// reports it, so a plan cannot promise a run that `brig run` then refuses.
//
// Read-only, because Plan calls it: every answer was settled in Load, but
// the check of process.execHost on Linux, which is asked here, once, so that
// a verb that never boots or joins the sandbox does not wait on it.
func (c *Config) sessionRefusal() error {
	// First: every check below asks this runtime about a sandbox it cannot
	// see. See runtimeRefusal.
	if err := c.runtimeRefusal(); err != nil {
		return err
	}
	if c.processRefused != nil {
		return c.processRefused
	}
	if err := c.linuxExecHostRefusal(); err != nil {
		return err
	}
	if err := c.routeRefusal(); err != nil {
		return err
	}
	if err := c.mcpRefusal(); err != nil {
		return err
	}
	// After the routes, whose refusal names what the policy asks, and which
	// decide whether a credential is a file at all.
	if c.processFilesRefused != nil {
		return c.processFilesRefused
	}
	// The session has no project this run, and every check after this one
	// that compares the sandbox with this run would read that as a project to
	// drop, and recreate the sandbox without it. See Load.
	if c.projectRefused != nil {
		return c.projectRefused
	}
	// Load also serves info, stop and rm. An unavailable inspector must not
	// prevent those commands from reporting or removing a legacy sandbox.
	if c.netRecovery == networkUnknown && !c.netExplicit {
		message := fmt.Sprintf("cannot determine the network of sandbox %s; check runtime access and saved state "+
			"or name --network explicitly to recreate it", c.VMName)
		if c.netInspectErr != nil {
			return fmt.Errorf("%s: %w", message, c.netInspectErr)
		}
		return errors.New(message)
	}
	return nil
}

// backendRefusal is what this host, this runtime and this backend refuse about
// the run, or nil. EnsureRunning returns it before the workspace is prepared,
// and Plan reports it, for the reason sessionRefusal gives.
//
// Read-only too. CheckHull reads hull's version, preflightHypervisor reads
// the macOS version, and checkBackend asks the runtime's CanRun, which starts
// and writes nothing.
func (c *Config) backendRefusal(hypervisor string) error {
	// First: a hull older than this brig needs boots nothing brig hands it.
	// It failed at the boot bundle, after the verify and the fetch, as a
	// refused verification, and named neither version (#791). The version is
	// the one the run reads for PinsDigest anyway, so asking it here starts no
	// process of its own. nerdctl is not asked.
	if err := runtime.CheckHull(c.Runtime); err != nil {
		return err
	}
	// Refuse a backend the host cannot boot before the workspace is prepared
	// or an image is pulled, so the floor lands as one sentence that names the
	// way past it rather than as the runtime dying at boot with no name. See
	// preflightHypervisor.
	if err := c.preflightHypervisor(hypervisor); err != nil {
		return err
	}
	// What this backend cannot honour about the run, refused here rather than
	// inside Run: the path that finds the sandbox already up never calls Run,
	// and a policy nothing can enforce must not be waved through by the
	// accident of the sandbox happening to be running. See checkBackend.
	return c.checkBackend(hypervisor)
}

// EnsureRunning brings the sandbox up if it is not already, and makes sure
// the one that is up is mounting this workspace.
func (c *Config) EnsureRunning(set creds.Set) (err error) {
	// First, ahead of every other refusal, warning and question: the sandbox
	// of a target boots only what you approved. See Admit.
	if err := c.admission(); err != nil {
		return err
	}
	// Before every refusal below, and before the runtime is asked anything: a
	// nerdctl with no configuration of the bundle's cannot reach its containerd,
	// and that failure stops the run without naming the launcher.
	c.warnBundleEnv()
	// The first refusal. See sessionRefusal.
	if err := c.sessionRefusal(); err != nil {
		return err
	}
	// Before anything is prepared or booted: a name that sanitises onto a
	// sandbox another name already owns is refused here rather than dropped
	// into that sandbox's home directory. See slugclaim.go.
	if err := c.claimSlug(); err != nil {
		return err
	}
	// Read once, so the preflight below and the spec built later cannot
	// disagree about which backend this run wants. See hypervisor.
	hypervisor := c.hypervisor()
	if err := c.backendRefusal(hypervisor); err != nil {
		return err
	}
	// Before anything is prepared, and on the path that finds the sandbox up
	// as well: a route whose secret the broker cannot read answers 502 to
	// every request of the agent. The store is listed, never read.
	routeStore := c.checkRouteStore()
	if err := c.routeStoreRefusal(routeStore); err != nil {
		return err
	}
	c.warnExpiringCertificates(routeStore)
	// After the admission and the refusals, and before anything is
	// prepared: the build may ask the person here, and a run brig refuses,
	// or a target nobody approved, must not ask anything.
	if err := c.prepareMCPCredential(); err != nil {
		return err
	}
	// Said on the run, not in BuildEnv: BuildEnv resolves the set for every
	// verb, brig env included, so a warning from there prints on a preview that
	// spawns nothing and lands twice on env next to reportArgv. Here it is the
	// run, once, before the workspace is prepared or a value reaches a command
	// line. The set is the whole of what the runtime will be handed: the git
	// plumbing and SetupGit have both added to it.
	c.warnArgvExposure(set)
	// Before PrepareWorkspace creates the home, which is how the notice tells
	// a new session from a later run of one.
	c.reapOrphanHome()
	c.ephemeralNotice()
	// A home this run creates belongs to no session until the boot records
	// one, so a failed boot deletes it. See dropUnbootedHome.
	if c.createsEphemeralHome() {
		defer func() {
			if err != nil {
				c.dropUnbootedHome()
			}
		}()
	}
	if err := c.PrepareWorkspace(); err != nil {
		return err
	}
	// Before the sandbox exists, not only before delivery: a container runtime
	// takes its mounts at create time, so a hostmount whose host path is not
	// there yet is a boot that fails or a directory the runtime invents
	// somewhere brig never looked. Symlink-safe, through the workspace root.
	if err := c.prepareVolumeTargets(); err != nil {
		return err
	}

	// Three answers, and the third one refuses. A runtime that could not be
	// asked has said nothing about this workspace, and booting on that is the
	// dangerous direction: it starts a second sandbox on a workspace the first
	// is still holding, two guests writing the same home. Stopping here costs a
	// run that might have been fine; proceeding costs the state of one that was.
	//
	// Asked under the shared boot lock, so a process boot of the name that is
	// still between its boot and its end is waited for, and never joined: it
	// may yet be taken down. A lock that cannot be taken waits for nothing.
	// See lockBoot.
	unlockLook, lockErr := lockBoot(c.VMName, false)
	running, err := c.Runtime.Running(c.VMName)
	if lockErr == nil {
		unlockLook()
	}
	if err != nil {
		return fmt.Errorf("cannot tell whether the sandbox %s is already running, so "+
			"refusing to start a second one over it: %w", c.VMName, err)
	}
	// The record of a process sandbox chose this run's isolation because the
	// sandbox was up when Load looked, and only a join takes it from there.
	// One that has gone since would be booted as a process by nothing on
	// this line.
	if !running && c.isolationFromRecord {
		return fmt.Errorf("the process sandbox %s stopped after brig looked at it, and its boot record "+
			"chooses nothing for a new boot; run the command again, and name --isolation process "+
			"to boot it as one", c.VMName)
	}
	if running {
		if c.netRecovery == networkAbsent {
			return fmt.Errorf("sandbox %s appeared after its network was inspected; run the command again "+
				"to recover its posture before reusing it", c.VMName)
		}
		// Two things can be wrong with the mounts of a sandbox that is up, and
		// both are answered the same way, so they share the one recreate below
		// rather than growing a second path: a share is bound at boot and
		// cannot be changed on a live guest, whichever of the two moved.
		//
		// Recreate rather than fail: all persistent state lives in the
		// workspace on the host, so restarting costs nothing but the boot.
		//
		// The guest is asked about its mount only once it answers, so ask
		// keeps the answer for the case after it.
		var mount workspaceMount
		ask := func() workspaceMount { mount = c.guestMountsWorkspace(); return mount }
		// What a sandbox stands on is fixed at its boot, and brig does not
		// restart one under the sessions using it to change it: a sandbox
		// recorded with another isolation than this run's is refused, as
		// backendRefusal refused it already unless it came up since.
		if c.recordedIsolation != "" && !sameIsolation(c.recordedIsolation, orIsolation(c.isolationMode)) {
			return c.mismatchError(c.recordedIsolation)
		}
		// An agent binary that changed since the boot is refused before the
		// readiness probe. A hull that pins the binary refuses every exec
		// into the sandbox, the probe's too, and a probe that fails restarts
		// the sandbox, which would pin the changed binary anew.
		if err := c.checkAgentBinary(); err != nil {
			return err
		}
		// A process sandbox on macOS keeps what brig delivers in hull's
		// instance tmp, and its environment names paths there. Read off hull
		// before either.
		var dirsErr error
		if c.macProcess() {
			dirsErr = c.fillInstanceDirs()
		}
		stale := c.projectShareStale()
		switch {
		case c.postureChanged() || c.networkStale():
			if c.netRecovery == networkRecovered && !c.netExplicit {
				return fmt.Errorf("cannot reuse the recovered network of sandbox %s with the current gateway configuration; "+
					"restore its gateway settings or name --network explicitly to recreate it", c.VMName)
			}
			// A third thing that cannot change on a live guest, answered the
			// same way for the same reason. Its network and its egress rules
			// were fixed when it booted, so a policy attached since is not in
			// force on this sandbox -- and returning here would print a POLICY
			// row for rules nothing is applying.
			c.warnf("%s", c.networkRestart())
		case !c.waitReady():
			// A guest that cannot be reached has said nothing about its mount.
			// Its log goes with the restart, so it is read here.
			c.warnGuestLog()
			c.warnf("%s", notice.New("the running sandbox is not answering").
				Note("its guest may have failed while booting").
				Note("brig restarts it, and %s", disconnects))
		case dirsErr != nil:
			return fmt.Errorf("the running sandbox %s is a process sandbox and brig cannot find its "+
				"tmp: %w", c.VMName, dirsErr)
		case stale != "":
			// Ahead of the marker read: this restart is owed whatever the
			// guest says about its home, so a read that fails cannot refuse it.
			c.warnf("%s", notice.New(stale).
				Note("a share cannot be attached to a live sandbox, so brig restarts it").
				Note("%s", disconnects))
		case ask() == mountUnknown:
			// Other sessions may be using this sandbox, and a restart
			// disconnects them. A guest that did not answer has said nothing
			// about its share, so it is left running.
			return fmt.Errorf("the running sandbox %s did not say whether it mounts %s, so brig "+
				"does not restart it under the sessions using it; run the command again, or "+
				"`brig stop` the sandbox so the next run boots it", c.VMName, c.Workspace)
		case mount == mountStale:
			c.warnf("%s", notice.New("the running sandbox is not mounting "+c.Workspace+": its share went stale").
				Note("the directory was renamed or replaced, or the workspace changed").
				Note("brig restarts it, and %s", disconnects))
		default:
			// The broker has to know the sandbox before its agent sends a
			// request, and the tokens of this exec are minted here. With no
			// route left, a policy was detached from the running sandbox,
			// and its registration goes, so the tokens its agent holds are
			// refused. With no MCP server left, the MCP registration goes
			// the same way. What is left of the sandbox stays registered:
			// removing it would refuse the tokens of an agent another exec
			// started. Every guest service kind needs its case here: the first
			// case revokes all of them, so a kind left out would lose a live
			// registration on an exec that still uses it, or keep one after
			// its policy is detached.
			switch {
			case len(c.routes) == 0 && len(c.mcp) == 0:
				c.forgetRoutes()
			case len(c.routes) == 0:
				c.forgetRoutesOnly()
			case len(c.mcp) == 0:
				c.forgetMCPOnly()
			}
			if err := c.serveRoutes(set); err != nil {
				return err
			}
			if err := c.serveMCP(); err != nil {
				return err
			}
			// A third thing a live process sandbox cannot change: the
			// loopback ports its Seatbelt profile allows. serveRoutes has
			// just settled the port this run's routes use, and a sandbox
			// booted without it would refuse every request of the agent.
			// Restarted by falling out of the switch to the boot below.
			if why := c.loopbackStale(); why != "" {
				c.warnf("%s", notice.New(why).
					Note("a process sandbox's loopback ports are fixed when it boots, so brig restarts it").
					Note("%s", disconnects))
				break
			}
			// The guest has confirmed this workspace, so record it. Nothing has
			// changed for a session brig already knows about; for one created
			// before the index existed, this is where its entry appears.
			c.rememberSession()
			if c.netRecovery == networkRecovered {
				// Inspection found the posture and the guest confirmed its
				// workspace. Keep it so later commands need no legacy probe.
				c.recordPosture()
			}
			// Running a graphical agent again is how you get back to its
			// window, so the focus is not part of the boot -- it belongs on
			// every path that leaves a sandbox running.
			if c.Profile.IsGUI() {
				focusWindow()
			}
			// A port published on a sandbox that is already up, which the
			// gateway can do without a restart. `brig network publish` goes
			// through the same Publisher; see runtime.Publisher.
			if err := c.publishLive(); err != nil {
				return err
			}
			// Delivered on this path too: the tmpfs dies with the sandbox but
			// a running one may have been booted before the secret existed,
			// and rewriting a file the agent already read is how a rotated
			// credential reaches a live session.
			return c.deliverSecretFiles()
		}
		// Before the guest is touched: a restart brig makes on its own does
		// not end the boot a revocation scoped to a boot was for. See
		// holdBootRevocation.
		if err := c.holdBootRevocation(); err != nil {
			return err
		}
	}
	// The boot this run replaces, read before its guest is removed. Another
	// run of the name can boot and record its own boot before endOldBoot
	// drops this one, and that record must stay. See endOldBoot.
	oldBoot := recordedBoot(c.VMName)
	if running {
		_ = c.Runtime.Stop(c.VMName)
		_ = c.Runtime.Remove(c.VMName)
	}
	// What brig delivered into a stopped process instance on macOS, which
	// hull removes with the instance below; brig's removal comes first in
	// case that removal fails. See removeDelivered.
	c.removeDelivered()
	// Taken before the removal that tells whether the old guest is gone, for
	// the boot lift below: a revocation recorded after this is for a boot
	// another run made since.
	goneAt := time.Now()
	// Clear a stale stopped instance holding the name.
	removeErr := c.Runtime.Remove(c.VMName)
	// The guest booted below is a new one. The guest before it was stopped
	// through the runtime, not through Stop, so the broker may still hold its
	// registration, and the same registration again would keep its tokens
	// valid. It is removed first, so serveRoutes registers the sandbox with a
	// new key, or leaves it out when no route is left.
	c.forgetRoutes()
	// After the registration goes, so a guest the runtime keeps holds no
	// valid token either.
	gone, err := c.oldGuestGone(removeErr)
	if err != nil {
		return err
	}
	// No sandbox holds the name until the boot below. A run that stops
	// before it boots one removes the sandbox from the broker, which stops
	// when it serves no other, rather than leave it registered for nothing.
	booted := false
	defer func() {
		if err != nil && !booted && (len(c.routes) > 0 || len(c.mcp) > 0) {
			c.forgetRoutes()
		}
	}()

	// Verify before boot, not after: the point is to decide whether to run
	// this image at all.
	if err := c.verifyImage(); err != nil {
		// Tagged so a caller can map a verification refusal to its own exit code:
		// every non-nil return from verifyImage is a refusal to boot, never an
		// incidental error, so the whole thing is the class.
		return &VerifyRefusedError{Err: err}
	}
	// And the kernel the sandbox boots, for a profile that boots a downloaded
	// bundle rather than its own image. Checked here, beside the image, so the
	// two refusals happen at the same point in the boot and under the same
	// setting.
	if err := c.verifyBootAssets(); err != nil {
		return &VerifyRefusedError{Err: err}
	}
	// The kernel and initrd are found, and fetched when missing, before the
	// summary. Inside Run the fetch came after it, and the summary spoke for
	// files not yet on disk (#234).
	bootAssets, err := c.resolveBootAssets()
	if err != nil {
		return fmt.Errorf("could not start the sandbox: %w", err)
	}
	// The files just resolved are the ones the runtime boots, so they are
	// the ones compared with the bundle whose signature verified above.
	if err := c.checkBootDigests(bootAssets); err != nil {
		return &VerifyRefusedError{Err: err}
	}
	// Both checks are in, so the run can state the outcome in one line. Here
	// rather than inside either check, because there is one answer for the step
	// and two checks that reach it. See sayVerified.
	c.sayVerified()
	// After the checks above, so a refused run lifts nothing and starts no
	// broker for the lift, and before the registration, which the lift lets
	// through. A guest that was up when this run began was restarted by brig
	// on its own, which does not end its boot, so only a run that found it
	// stopped or gone can lift anything, and only after brig stopped or
	// removed it because a person asked.
	if gone {
		c.endOldBoot(!running, oldBoot, goneAt)
	}
	// Once the checks above have passed, so a refused run starts no broker.
	// The broker has to know the sandbox before its agent sends a request,
	// and the tokens of this exec are minted here.
	if err := c.serveRoutes(set); err != nil {
		return err
	}
	if err := c.serveMCP(); err != nil {
		return err
	}
	// Said once, at boot, as the image verification is: under brigd a line
	// on every ensure would warn on every answer.
	if len(c.mcp) > 0 {
		c.warnf("mcp: %s", c.mcpNames())
	}

	// The share below is a path, and the runtime resolves it again on its own
	// time -- after the image pull, after the VM starts. PrepareWorkspace
	// checked the path much earlier and nothing rechecked it since, so a guest
	// owning a parent component did not even need to win a race: it had a whole
	// boot to swap the component and get the target mounted read-write as its
	// home. Re-checking here, holding a directory handle, is what makes the
	// path we hand over mean what it meant when we looked.
	//
	// This does not narrow the window and does not make the handover atomic:
	// the resolution that matters happens in the runtime, another process,
	// later. What it buys is that brig refuses to hand over a path that has
	// already stopped meaning what it checked. Closing the rest needs the
	// runtime to accept a descriptor rather than a path. See verifyStillOurs.
	ws, err := c.openWorkspace()
	if err != nil {
		return err
	}
	defer func() { _ = ws.Close() }()
	if err := ws.verifyStillOurs(); err != nil {
		return err
	}

	// The project is mounted read-write like the home, so the components at and
	// below it are the sandbox's to replace. mountProject refused a planted
	// link when the path was read, and one may have been swapped in since.
	// This descends again, and verifyStillOurs refuses a path that no longer
	// names the directory held. The handover to the runtime stays open, as it
	// does for the workspace. See verifyStillOurs and docs/security.md.
	project := ""
	if c.Project != "" {
		held, err := openHeldDir(c.Project, projectSubject)
		if err != nil {
			return err
		}
		defer func() { _ = held.Close() }()
		if err := held.verifyStillOurs(); err != nil {
			return err
		}
		project = held.dir
	}

	// A hostmount source is a path inside the workspace, so the guest owns its
	// components the way it owns the home and the project above. prepareVolumeTargets
	// checked each one symlink-safe when the run began; a restart reopens the boot
	// after the guest has held the workspace, so they are re-checked here through
	// the handle already open above -- the second look the workspace and project
	// get, and the one a hostmount source lacked. A source swapped for a symlink
	// is refused rather than handed to the runtime, which would follow it
	// host-side and bind its target read-write into the next boot. The handover
	// stays a path, so the runtime-side window is the same as theirs.
	if err := c.ensureVolumeTargets(ws); err != nil {
		return err
	}

	c.progressf("starting sandbox %s...", c.VMName)
	// What a runtime that cannot mount after boot needs handed to it now
	// instead. Empty for hull, which execs as root and does the three-phase
	// mount itself; see createTimeVolumes.
	tmpfs, volumeShares := c.createTimeVolumes(ws.dir)
	// The fields a backend can refuse the run over, taken from the one place
	// that derives them, so the spec that boots and the spec that was checked
	// before the boot cannot disagree about any of them.
	check := c.backendSpec(hypervisor)
	// The agent binary a process sandbox execs from the host, read before
	// the boot so a file brig cannot hash boots nothing. Every exec checks
	// the file against this. See checkAgentBinary.
	pin, err := c.agentBinaryPin()
	if err != nil {
		return err
	}
	c.agentPin = pin
	hostname := guestHostname(check.Name, ws.dir)
	// A process sandbox on macOS is a host process: the name it sees is the
	// host's, and hull takes no hostname for one.
	if c.macProcess() {
		hostname = ""
	}
	spec := runtime.RunSpec{
		Name:     check.Name,
		Hostname: hostname,
		// The tag stays as the image; the resolved digest rides alongside it and
		// the runtime boots Image@Digest when it can pin one. Empty Digest boots
		// the tag, which is the hull path and any run that resolved no digest.
		Image:  c.Image,
		Digest: c.BootDigest,
		Pull:   c.Pull,
		Net:    check.Net,
		// What this sandbox may reach. Read once here and fixed for the life
		// of the boot: the rules go on the gateway's command line, and a
		// running gateway cannot be told a new one. Editing a policy changes
		// what the next boot enforces, which is the property worth having --
		// a policy an agent could ask to have relaxed mid-run is not a policy.
		Egress: check.Egress,
		// What the route modes besides endpoint asked serveRoutes for.
		Setup: c.routeSetup,
		// The ports this sandbox offers on the host. The whole set, not only
		// what this line asked for: the record is the sandbox's, and the boot
		// is where it is made true again after a gateway that forgot it.
		Publish: check.Publish,
		Mem:     c.Mem,
		CPUs:    c.CPUs,
		// The workspace first, which is the guest's home, then this run's
		// project if it named one. The host's agent configuration is copied
		// into the workspace rather than mounted, so it needs no share of its
		// own -- see seedHostConfig. volumeShares is empty on hull and carries
		// the profile's hostmounts on a container runtime.
		Shares:   c.shares(ws.dir, project, volumeShares),
		Tmpfs:    tmpfs,
		Env:      c.guestEnv(set),
		GUI:      check.GUI,
		GUITitle: c.env.String("TITLE", c.Profile.GUITitle),
		// How the root is shared and whether the image needs a kernel are
		// facts about the profile, so they travel with it rather than being
		// decided in the runtime adapter. Taken from check, which the
		// ISOLATION row read, so the row names what boots.
		RootfsType:  check.RootfsType,
		RootfsMode:  check.RootfsMode,
		GenericBoot: check.GenericBoot,
		BootAssets:  bootAssets,
		// Resolved once at the top of EnsureRunning, where the preflight also
		// read it, so the backend this spec boots is the one that was checked.
		Hypervisor: check.Hypervisor,
		// The isolation this run resolved, and what a process sandbox
		// takes besides: the loopback ports it may reach, the host binary
		// it runs, and on Linux the directory named for that binary. From
		// check, which the ISOLATION row read.
		Isolation:        check.Isolation,
		IsolationSetting: check.IsolationSetting,
		LoopbackPorts:    c.routePorts,
		ExecHost:         check.ExecHost,
		ExecHostDir:      check.ExecHostDir,
		Counted:          true,
		// Where the runtime's own words go. Empty unless --verbose asked for
		// them, which is what tells the adapter to hold them for the failure
		// instead; the one line each end of a long download is separate and
		// stays in the default output. See runtimeOutput and runtimeNotice.
		Progress: c.runtimeOutput(),
		Notice:   c.runtimeNotice(),
	}
	// A process boot holds the boot lock from here until this returns, the
	// teardown below included, so no other run joins the sandbox before it
	// is either ready or gone. Released after the teardown: defers run last
	// first. See lockBoot.
	if c.processIsolation() {
		unlock, err := lockBoot(c.VMName, true)
		if err != nil {
			return fmt.Errorf("cannot hold the boot of the process sandbox %s against other runs: %w", c.VMName, err)
		}
		defer unlock()
	}
	// hull reports a pull, which nests in this phase. nerdctl does not, so its
	// pull shows as the boot.
	end := c.phase("starting sandbox " + c.VMName)
	err = c.Runtime.Run(spec)
	end()
	if err != nil {
		return fmt.Errorf("could not start the sandbox: %w", err)
	}
	booted = true
	// A process sandbox that booted and then failed any step below is taken
	// down again, so a failed run leaves nothing running: it boots in a
	// moment, so nothing is lost but the boot, and there is no guest log to
	// read in it afterwards. Installed before anything else can fail.
	if c.processIsolation() {
		defer func() {
			if err != nil {
				c.teardownFailedBoot()
			}
		}()
	}
	// A process sandbox on Linux that hull could have put in a user
	// namespace and did not is said here, once, at its boot. See
	// noticeUsernsFallback.
	if c.linuxProcess() {
		c.noticeUsernsFallback()
	}
	// What booted, and under which check and policies, for `brig ls`. Only
	// here, once the runtime has started the sandbox, for the reason the
	// posture below is recorded only here. First, because the sandbox runs
	// whatever fails after this, and a sandbox with no record is one a build
	// cannot bind a containment to.
	rec := c.recordBoot()
	// The record pins the host binary a process sandbox on macOS execs as
	// its agent, and every exec checks the file against it: a sandbox booted
	// without one would refuse every exec. See checkAgentBinary.
	if rec.AgentBinary != nil && c.bootRecordedAt.IsZero() {
		return fmt.Errorf("the process sandbox %s booted and brig could not record the agent binary it pins, "+
			"so no exec into it could be checked; it is taken down again", c.VMName)
	}
	// The build hears of the boot here, before anything below can fail and
	// before the readiness wait: a guest that never answers is still a
	// sandbox, and one the build cannot tell apart from any other is one it
	// cannot account for or stop. Only here, so a sandbox found up, or a boot
	// refused or failed, is never reported.
	if c.bootedHook != nil {
		c.bootedHook(BootedRun{Sandbox: c.VMName, Ref: c.bootedRef(), Boot: rec})
	}
	// Recorded once the boot has installed the ports. The spec already
	// carried them: Load merges this line's --publish into the record it
	// read. A run refused before this point, by verification or by the boot
	// itself, leaves the record as it was.
	if err := c.recordPublications(); err != nil {
		return err
	}
	// The posture, on the same terms and only here. This is the one point at
	// which the runtime has been told a network, so it is the one point at
	// which the record can say which one the sandbox has.
	c.recordPosture()
	// The share is bound now and cannot be changed on a live sandbox, so this
	// is the moment the path becomes a fact about the instance. Recorded before
	// the readiness wait for that reason: a sandbox that boots and never answers
	// still has this workspace, and the next command has to resolve the same one
	// to find out.
	c.rememberSession()
	// hull made the instance's tmp with the sandbox, and it is where brig
	// delivers its files.
	if c.macProcess() {
		if err := c.fillInstanceDirs(); err != nil {
			return fmt.Errorf("the process sandbox %s booted and brig cannot find its tmp: %w", c.VMName, err)
		}
	}
	if !c.waitReady() {
		c.warnGuestLog()
		return fmt.Errorf("sandbox did not become ready; check '%s'", c.logHint())
	}
	if c.Profile.IsGUI() {
		focusWindow()
	}
	return c.deliverSecretFiles()
}

// noticeUsernsFallback warns, once a process sandbox on Linux has booted,
// when its hull reports user namespaces on this host (run.processUserns) and
// inspect says this run went without one, with hull's reason: a share on a
// file system that takes no id-mapped mount, or a runc too old, sends a run
// to the uids of the host. The sandbox runs; the notice is what tells the
// person it is not the boundary the doctor row led them to expect. A hull
// that does not report the namespace, or a record brig cannot read or that
// gives no reason, says nothing: there was no namespace to expect. It runs
// at the boot only, so a run that joins the sandbox does not say it again;
// `brig info` says it for as long as the sandbox runs.
func (c *Config) noticeUsernsFallback() {
	if !c.processCaps().Userns {
		return
	}
	inspector, ok := c.Runtime.(runtime.ProcessInspector)
	if !ok {
		return
	}
	rec, err := inspector.ProcessRecord(c.VMName)
	if err != nil || rec.Userns != "off" {
		return
	}
	why := hullReason(rec.UsernsFallback)
	if why == "" {
		return
	}
	c.warnf("%s", notice.Newf("the sandbox runs without a user namespace: %s", why).
		Note("its processes run as uids of the host, as on a host that maps no user namespace"))
}

// hypervisor is the macOS backend this run wants: BRIG_HYPERVISOR (or
// BRIG_<PROFILE>_HYPERVISOR) beats what the profile asked for, which is the
// order every other setting follows. When neither names one, it is the
// runtime's default, hvi or vz for a graphical profile, named here so that the
// plan and the approval name the backend that boots. It is empty where the
// runtime picks its own monitor.
//
// One function rather than a copy per caller, because three of them read it
// now -- the preflight below, the spec handed to the runtime, and the envelope
// row naming the isolation boundary. A row reporting a backend other than the
// one that boots is worse than no row at all.
//
// A process sandbox has none: hull runs it on the host's kernel, and a
// BRIG_HYPERVISOR or a profile's hypervisor: names a backend it does not use.
func (c *Config) hypervisor() string {
	if c.processIsolation() {
		return ""
	}
	return resolveHypervisor(c.Runtime, c.env.String("HYPERVISOR", c.Profile.Hypervisor), c.Profile.IsGUI())
}

// resolveHypervisor is the hypervisor asked for, else the default of rt.
func resolveHypervisor(rt runtime.Runtime, asked string, gui bool) string {
	if asked != "" {
		return asked
	}
	return runtime.DefaultHypervisor(rt, gui)
}

// preflightHypervisor refuses a run whose hypervisor the host cannot boot,
// before the runtime is asked to start anything. It is the host-version
// sibling of runtime.supports, which refuses a graphical profile on a
// console-less backend: same idea, a floor turned into a sentence that names
// the way past it, moved ahead of the runtime so the refusal lands before a
// workspace is prepared or an image is pulled.
//
// It is not the first thing the command does. BuildEnv has already resolved
// credentials by the time EnsureRunning runs, so a keychain prompt, or a
// managed-gitconfig write under BRIG_GIT_CONFIG, can happen before this. What
// it stays ahead of is the runtime's own work, where the unnamed crash lived.
//
// The one floor that exists today is hvi on macOS. The hvi backend drives
// Apple's in-kernel interrupt controller, the hv_gic_* family, which Apple
// shipped first in macOS 15. On macOS 14 those symbols are absent and the VMM
// dies at start with `dyld: missing symbol called` -- a failure with no name
// on it, which reads like a brig bug rather than an OS floor. That is the
// report in #4, seen on 14.5. Every shipped profile that sets genericBoot also
// asks for hvi, so the default first run on macOS 14 hits this, and it is worth catching
// here rather than leaving to an unnamed crash.
//
// It refuses rather than quietly falling back to vz. The profile named hvi for
// a reason, and a downgrade nobody chose is its own surprise; naming
// BRIG_HYPERVISOR=vz leaves that choice with the person who can weigh it.
//
// The version is read through c.MacOSVersion, a seam a test can pin. Off macOS
// it reports "", and there is nothing to refuse: the macOS version is the only
// floor here, and the Linux runtime refuses a monitor urunc does not run
// itself. A version brig cannot parse
// also proceeds -- blocking a run over a version string we could not read
// would trade the boot crash for a refusal that is just as opaque.
func (c *Config) preflightHypervisor(hv string) error {
	if hv != "hvi" {
		return nil
	}
	version := ""
	if c.MacOSVersion != nil {
		version = c.MacOSVersion()
	}
	if version == "" {
		return nil
	}
	if major, ok := majorVersion(version); !ok || major >= 15 {
		return nil
	}
	return fmt.Errorf("the hvi hypervisor needs macOS 15 or newer (this is %s): "+
		"its in-kernel interrupt controller does not exist here. "+
		"Set BRIG_HYPERVISOR=vz BRIG_NETWORK=shared for this run, or upgrade macOS", version)
}

// majorVersion pulls the major number out of a "15.4.1"-style version string,
// reporting false when there is no number to read.
func majorVersion(v string) (int, bool) {
	major, _, _ := strings.Cut(v, ".")
	n, err := strconv.Atoi(strings.TrimSpace(major))
	if err != nil {
		return 0, false
	}
	return n, true
}

// logHint is the advice a boot that will not come up, or a stop that will not
// take, points the reader at: `brig logs` first, then the runtime's own
// command. brig knows the two facts the runtime command asks of the user and
// they do not -- the sandbox name, which is not the ref, and which runtime is
// underneath -- so its own command leads, and the runtime's stays as the
// fallback for a boot that never became a sandbox brig can name.
//
// The ref is recovered from the sandbox name through the session index, which
// EnsureRunning has already written by the time a readiness wait can fail; a
// session not in the index falls back to the bare agent, which is still a ref
// every verb takes.
func (c *Config) logHint() string {
	// No ref names a session of a Brigfile target, and `brig logs` takes
	// only a ref, so the runtime's own command is the one to give.
	if IsProjectSandbox(c.VMName) {
		return "the runtime's own log, " + c.Runtime.LogsHint(c.VMName)
	}
	ref := RefOfSandbox(c.VMName)
	if ref == "" {
		ref = c.Profile.Name
	}
	return fmt.Sprintf("brig logs %s (or the runtime's own, %s)", ref, c.Runtime.LogsHint(c.VMName))
}

// selfExecutable says where this brig runs from, and a test puts it in a runtime
// bundle's tree.
var selfExecutable = os.Executable

// warnBundleEnv says so when this brig is the runtime bundle's own, started
// without its launcher. A warning and not a refusal: someone may have set up the
// rest by hand. The failures it precedes name CNI plugins or a missing sleep in
// the guest, and neither names the launcher.
func (c *Config) warnBundleEnv() {
	exe, err := selfExecutable()
	if err != nil {
		return
	}
	env, missing := runtime.MissingBundleEnv(exe)
	if !missing {
		return
	}
	c.warnf("%s", notice.New(env.Missing()).
		Note("without it, %s does not find the bundle's CNI plugins or boot assets, and this run may fail", env.Program).
		Do("run "+env.Program+" from "+env.Launchers, env.Fix()).
		Do("or load the environment", ". "+env.File))
}

// waitReady waits for the in-guest agent.
//
// A running instance is not yet a reachable one: the runtime marks an
// instance running as soon as the VMM process starts, while the guest agent
// binds its listener a few seconds later. Everything that asks the guest a
// question waits here first.
func (c *Config) waitReady() bool {
	// The last phase of a boot. It ends before the guest's log is printed and
	// before the agent takes the terminal.
	end := c.phase("waiting for sandbox " + c.VMName + " to answer")
	defer end()
	deadline := time.Now().Add(c.ReadyTimeout)
	// A process sandbox runs on the host's own userland, and true is not at
	// /bin/true on every host (macOS keeps it in /usr/bin), so it is found
	// on PATH there. A guest image has it at /bin/true.
	probe := []string{"/bin/true"}
	if c.processIsolation() {
		probe = []string{"true"}
	}
	for {
		if c.Runtime.Probe(runtime.ExecSpec{Name: c.VMName, Cmd: probe}) {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// guestLogLines is how much of the log warnGuestLog shows, guestLogBytes how
// much of it brig holds to find them, and guestLogLineRunes how much of one line
// it prints.
const (
	guestLogLines     = 5
	guestLogBytes     = 64 << 10
	guestLogLineRunes = 200
)

// guestLogTimeout bounds the read of a log. The runtime may be why the guest is
// not answering, and a run on its way to a failure must not hang on it. A var for
// tests.
var guestLogTimeout = 10 * time.Second

// virtiofsdRecord is one log record of virtiofsd, which runs to the end of its
// line.
var virtiofsdRecord = regexp.MustCompile(`\[[0-9TZ:.-]+ +[A-Z]+ +virtiofsd[^\]]*\].*`)

// tailBuffer keeps the last limit bytes written to it.
type tailBuffer struct {
	data  []byte
	limit int
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.data = append(b.data, p...)
	if extra := len(b.data) - b.limit; extra > 0 {
		b.data = b.data[extra:]
	}
	return len(p), nil
}

// warnGuestLog prints the end of the log of a sandbox that did not answer.
//
// The reason is usually there, and the line that gives it may carry no level
// while virtiofsd's harmless warnings do: readers have blamed its open file
// limit for a guest that failed to exec. So virtiofsd's own lines are left out.
// This goes out as a warning, and not in the error, because errors reach
// telemetry and a guest's output must not.
func (c *Config) warnGuestLog() {
	if c.Verbosity < Normal {
		return
	}
	raw, rawErr := &tailBuffer{limit: guestLogBytes}, &tailBuffer{limit: guestLogBytes}
	ctx, cancel := context.WithTimeout(context.Background(), guestLogTimeout)
	defer cancel()
	// The whole log, cut here: nerdctl 2.3.5's --tail 40 returned a fragment of
	// the last line and lost the line that said why the guest died. That costs a
	// long read on a sandbox that ran for days, and only on the way to a failure.
	// Best effort, since a runtime with no log leaves the message that follows as
	// it was.
	_ = c.Runtime.Logs(runtime.LogsSpec{Name: c.VMName, Tail: -1, Out: raw, Err: rawErr, Ctx: ctx})
	// A read that ran out of time stopped partway, and "ends with" would be false
	// of what it holds.
	if ctx.Err() != nil {
		return
	}
	// The guest's console is the log's stdout on nerdctl, and virtiofsd and the
	// monitor are its stderr. On hull, stderr is hull's own. Read together they
	// interleave mid-line, and the runtime's words would read as the guest's, so
	// each has its own heading. The deciding line can be in either.
	c.warnLogLines("the log of the sandbox ends with", raw)
	c.warnLogLines("the runtime's error output ends with", rawErr)
}

func (c *Config) warnLogLines(heading string, log *tailBuffer) {
	lines := guestLogTail(string(log.data), guestLogLines)
	if len(lines) == 0 {
		return
	}
	block := notice.New(heading)
	for _, line := range lines {
		block.Note("%s", line)
	}
	c.warnf("%s", block)
}

// guestLogTail takes the last n lines worth reading. The text comes from the
// guest, so anything a terminal would act on goes.
func guestLogTail(log string, n int) []string {
	var lines []string
	for _, line := range strings.Split(string(termfilter.Strip([]byte(log))), "\n") {
		if line = guestLogLine(line); line != "" {
			lines = append(lines, line)
		}
	}
	// A panic ends in a stack and a register dump. The guest's last words come
	// before it, so the log is read up to the panic line.
	// The last one, since the guest's own output can quote the words.
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.Contains(lines[i], "Kernel panic") {
			lines = lines[:i+1]
			break
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// guestLogLine is one line of a log as a notice prints it, control sequences
// already gone.
func guestLogLine(line string) string {
	line = virtiofsdRecord.ReplaceAllString(line, "")
	// A progress bar rewrites its line with carriage returns, thousands of times
	// in one line of the log. A terminal shows the text after the last.
	line = strings.TrimRight(line, "\r")
	line = line[strings.LastIndexByte(line, '\r')+1:]
	line = strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case unicode.IsPrint(r):
			return r
		}
		return -1
	}, line))
	if runes := []rune(line); len(runes) > guestLogLineRunes {
		return string(runes[:guestLogLineRunes]) + "..."
	}
	return line
}

// workspaceMount is what a running guest said about its home share.
type workspaceMount int

const (
	// mountUnknown is a guest that did not answer the marker read.
	mountUnknown workspaceMount = iota
	// mountMatches is a guest that read back this workspace's marker.
	mountMatches
	// mountStale is a guest that read back another marker or none, or a
	// workspace whose own marker cannot be read on the host.
	mountStale
)

// markerReadScript prints the file at $1, and nothing when the guest cannot
// read it. hull hands back only stdout and exits 1 both for a dropped agent
// connection and for a command that failed, so a missing marker has to come
// back as an answer: an empty one, with the exec succeeding.
const markerReadScript = `cat -- "$1" 2>/dev/null || :`

// mountReadAttempts is how many times guestMountsWorkspace reads the marker
// before it gives up. mountReadBackoff times the attempt is the pause after a
// failed read. Vars for tests.
var (
	mountReadAttempts = 3
	mountReadBackoff  = 500 * time.Millisecond
)

// guestMountsWorkspace asks the guest which workspace it actually has.
//
// Only a reachable guest can answer for its own share, so the caller waits for
// one first. An exec that cannot land says nothing about the mount, and treating
// that silence as "stale" is how a second invocation would destroy a VM the first
// one is still booting, or one that other sessions are using.
//
// A guest that answers is stale unless it reads back this workspace's marker,
// and that includes reading back nothing: a directory deleted and created again
// at the same path leaves the guest bound to the old one, and its home empty.
// An exec that failed is not an answer. The read is idempotent, and under
// parallel execs the agent connection can drop while the guest is fine, so it
// is tried again. A read that ran into the agent call's deadline is not: that
// guest is not answering, and waiting on it again only holds the run longer.
func (c *Config) guestMountsWorkspace() workspaceMount {
	// Through the root like every other workspace access: the marker is read
	// back out of the guest's own home, and following a symlink there would
	// compare the guest's answer against some unrelated host file.
	r, err := c.openWorkspace()
	if err != nil {
		return mountStale
	}
	defer func() { _ = r.Close() }()
	want, err := r.readFile(markerFile)
	if err != nil {
		return mountStale
	}
	for attempt := 1; ; attempt++ {
		seen, err := c.Runtime.Output(runtime.ExecSpec{
			Name: c.VMName,
			Cmd:  []string{"sh", "-c", markerReadScript, "sh", c.guestHome() + "/" + markerFile},
		})
		if err == nil {
			if strings.TrimSpace(seen) == strings.TrimSpace(string(want)) {
				return mountMatches
			}
			return mountStale
		}
		if errors.Is(err, context.DeadlineExceeded) || attempt >= mountReadAttempts {
			return mountUnknown
		}
		time.Sleep(time.Duration(attempt) * mountReadBackoff)
	}
}

// shares is the mount set this run hands the runtime: the guest home, the
// project when there is one, then whatever the profile's volumes need on a
// runtime that cannot mount after boot.
//
// The home is first and unconditional. It is what makes the session the
// session -- the stale-share check reads its marker back out of it, and the
// smoke test reads the first share as the home -- so a project arrives after
// it rather than in front of it or instead of it.
//
// Both host paths come from the caller rather than from c.Workspace and
// c.Project. Each is the path a held directory handle was just checked
// against, which is why one is held.
//
// The project is held for the same reason the home is. The guest has it
// read-write for as long as the sandbox is up, so it can swap a component and
// redirect the next run that names a path through it.
//
// A process sandbox differs. On macOS hull mounts a volume at its own path
// only, so the workspace and the project are each at the path they have on
// the host, and HOME names the workspace there. On Linux hull mounts them
// where a microVM has them. Neither mounts the profile's volumes: a process
// sandbox has its hostmounts at their paths in the workspace already.
func (c *Config) shares(home, project string, volumes []runtime.Share) []runtime.Share {
	if c.processIsolation() {
		volumes = nil
	}
	if c.macProcess() {
		shares := []runtime.Share{{Host: home, Guest: home}}
		if project != "" {
			shares = append(shares, runtime.Share{Host: project, Guest: project})
		}
		return shares
	}
	shares := []runtime.Share{{Host: home, Guest: c.Profile.GuestHome}}
	if project != "" {
		shares = append(shares, runtime.Share{Host: project, Guest: c.GuestProject})
	}
	return append(shares, volumes...)
}

// projectShareStale says why the running sandbox cannot carry this run's
// project, or "" when it can.
//
// The comparison is against the index rather than against the guest, and the
// guest could not answer it anyway: a different project is mounted at a
// different guest path, so there is nothing to ask about by name. The index
// records the project a session last ran with for exactly this read -- see
// sessionEntry -- and an absent or unusable entry reads as "no project", which
// is the safe direction: it recreates a sandbox that might have been fine
// rather than running an agent in a directory nothing mounted.
//
// So what reaches here as a change is a user asking for a different directory,
// which is a request rather than an accident, and restart and all is what they
// asked for.
//
// The c.Project == "" branch is not how a flagless verb arrives. Load reads the
// remembered project back when the invocation names none, exactly as it does
// for the home, so `brig sh claude@x` carries the project the session was
// started with and compares equal here. The branch is still reached, and still
// right, in the two cases where nothing establishes that the sandbox has the
// mount: an index entry that is missing or unusable, and a remembered project
// that has since gone off disk. Asking for no project is not expressible on a
// line today -- there is no flag for it -- which is a gap and not this branch's
// job to fill.
func (c *Config) projectShareStale() string {
	was := rememberedProject(c.sessionRef(), c.VMName)
	switch {
	case was == c.Project:
		return ""
	case c.Project == "":
		return fmt.Sprintf("the running sandbox has %s mounted as its project and this "+
			"run names none", was)
	case was == "":
		return fmt.Sprintf("the running sandbox has no project mounted and this run "+
			"names %s", c.Project)
	}
	return fmt.Sprintf("the running sandbox has %s mounted as its project and this run "+
		"names %s", was, c.Project)
}

// Stop shuts the sandbox down and leaves it there.
//
// The wrapper this was ported from removed the instance as well, because it
// had no other verb. Now that `brig rm` exists, stop is the reversible half:
// the sandbox keeps its name and its identity, and starting it again is a
// boot rather than a fresh creation. A sandbox that was not running is not a
// failure worth reporting -- the end state is the one that was asked for.
//
// A sandbox that would not stop IS worth reporting, and used to be swallowed:
// `brig stop` discarded the runtime's error and exited 0, so a VM still
// running with a forwarded credential in it read as one that was gone. The end
// state is still what decides -- an instance that is no longer running when
// the runtime complains was already in the state that was asked for -- so the
// runtime is asked again before its error is believed, which is also what
// keeps "it was not running to begin with" from becoming a failure.
//
// Only an answer clears a failed stop. A runtime that could not say whether the
// sandbox is still up has not established the end state, and treating that as
// "gone anyway" puts the swallow back: the user is told a VM holding a
// forwarded credential is down when nothing checked.
func (c *Config) Stop() error {
	// Before the tokens go: this runtime cannot stop a sandbox of another, and
	// would revoke the tokens of one still running there. See runtimeRefusal.
	if err := c.runtimeRefusal(); err != nil {
		return err
	}
	// First, so a sandbox that will not stop holds no token that still works.
	c.forgetRoutes()
	err := c.Runtime.Stop(c.VMName)
	// A stopped process instance on macOS keeps its tmp, with what brig
	// delivered there, until it is removed. Taken away once the agent is
	// down, so nothing it rewrites in between is left. See removeDelivered.
	c.removeDelivered()
	if err == nil {
		// Only once the sandbox is down: a person asked for this stop, so it
		// ends the boot a revocation scoped to a boot was for. See
		// EndedBoot.
		c.markBootEnded()
		return nil
	}
	running, askErr := c.Runtime.Running(c.VMName)
	if askErr == nil && !running {
		c.markBootEnded()
		return nil
	}
	if askErr != nil {
		// Both, joined: what the stop said and why the end state could not be
		// checked are two separate things to fix, and errors.Is finds either.
		return fmt.Errorf("the sandbox %s would not stop, and whether it is still running "+
			"could not be established (%s): %w", c.VMName, c.logHint(),
			errors.Join(err, askErr))
	}
	return fmt.Errorf("the sandbox %s is still running and would not stop (%s): %w",
		c.VMName, c.logHint(), err)
}

// teardownFailedBoot stops and removes a process sandbox this run booted and
// then could not finish, and drops its registration with the broker, so a
// run that fails leaves nothing running. The boot record and the network
// posture this run wrote go with it, so the next run of the name boots from
// what its own line says rather than from a boot that never finished. The
// workspace, the session and the publications stay, as for any failed run.
//
// It runs under the exclusive boot lock EnsureRunning took before the boot,
// so no other run has joined the sandbox: a run that looks while the lock is
// held waits, and finds the sandbox gone. See lockBoot.
func (c *Config) teardownFailedBoot() {
	c.forgetRoutes()
	_ = c.Runtime.Stop(c.VMName)
	c.removeDelivered()
	if err := c.Runtime.Remove(c.VMName); err != nil {
		c.warnf("the process sandbox %s failed after it booted and brig could not remove it: %v; "+
			"remove it with `%s`", c.VMName, err, strings.Replace(c.stopCommand(), "brig stop", "brig rm", 1))
	}
	forgetBootOf(c.VMName, c.bootRecordedAt)
	if c.postureRecorded {
		runtime.ForgetBootedNet(c.VMName)
	}
}

// Remove stops the sandbox and clears the instance holding its name. A guest
// home brig created goes with it, and RemovedHome names it. A home named with
// --home or BRIG_WORKSPACE stays on the host. The index entry goes too, so the
// next sandbox to take this name resolves its workspace the ordinary way
// instead of inheriting one chosen for a sandbox that no longer exists.
//
// The home is deleted only when the runtime removed the sandbox, because a
// sandbox that is still there may still be using it. The index is pruned
// either way, which is how hull releases the gateway address it hands out: the
// entry describes a sandbox the user has asked to be rid of, and a removal
// that failed is reported on its own.
//
// A home that could not be deleted is reported in HomeErr, not as the error:
// the sandbox is gone, and the next run of the session deletes what is left
// before it boots. See reapOrphanHome.
func (c *Config) Remove() error {
	// As Stop, and because the home and the session belong to the sandbox on
	// the other runtime. See runtimeRefusal.
	if err := c.runtimeRefusal(); err != nil {
		return err
	}
	c.forgetRoutes()
	_ = c.Runtime.Stop(c.VMName)
	// As Stop. hull removes the instance's tmp with it; this comes first in
	// case that removal fails.
	c.removeDelivered()
	err := c.Runtime.Remove(c.VMName)
	if err == nil {
		c.RemovedHome, c.HomeErr = DropEphemeralHome(c.VMName)
	}
	// The index entries that name this sandbox: the workspace record and the
	// slug claim. Both are idempotent. Removal clears them, and so does rm of
	// a sandbox the runtime reports missing, which removes nothing but
	// forgets the session it left behind.
	ForgetSandbox(c.VMName)
	ForgetSlugClaim(c.VMName)
	// And what it published. A publication survives a stop and a recreate,
	// because it belongs to the sandbox rather than to one run of it; this is
	// the one place the sandbox itself goes away.
	runtime.ForgetPublications(c.VMName)
	runtime.ForgetBootedNet(c.VMName)
	ForgetBoot(c.VMName)
	// After the record goes, and only when the sandbox went: a person asked
	// for this removal, so it ends the boot. See EndedBoot.
	if err == nil {
		c.markBootEnded()
	}
	// And the approval of a target's session. A session removed and run again
	// is a new session, and you approve it again. Dropped whether or not the
	// runtime removed the sandbox: an approval is never worth keeping by
	// accident, and the next run asks for one.
	if IsProjectSandbox(c.VMName) {
		_, _ = Revoke(c.VMName)
	}
	return err
}

// oldGuestGone answers the removal that clears the name before a boot, and
// reports whether the runtime said that no guest of the name is left. The
// removal fails on every first boot, since nothing holds the name, so a
// failure alone says nothing. A failure that leaves the sandbox there stops
// the run with the runtime's reason. Ignored, it reached the boot as "instance
// exists", which names neither: hull on Linux keeps an instance it could not
// detach from its network, and says that `hull rm` tries again.
//
// brig does not force the removal. `hull rm --force` skips the detach, which
// can leave the network's rule for the sandbox behind on the host.
//
// When the runtime cannot say whether the sandbox is there, or has no way to
// say, the boot goes ahead as it did before: the runtime refuses a name that
// is taken, so the boot cannot take a second sandbox's name. gone is false
// then, since the guest before may still be running.
func (c *Config) oldGuestGone(removeErr error) (gone bool, err error) {
	if removeErr == nil {
		return true, nil
	}
	held, err := sandboxExists(c.Runtime, c.VMName)
	if err != nil {
		return false, nil
	}
	if !held {
		return true, nil
	}
	return false, fmt.Errorf("could not start the sandbox: %s is left from an earlier run and could not be "+
		"removed, so its name is taken: %w", c.VMName, removeErr)
}

// endOldBoot forgets the boot before this one, once the runtime has said its
// guest is gone and the checks before the boot have passed. Its record goes
// first: boots.json keeps it until this boot is recorded, and anything that
// reads it in between would take the old boot for the current one. It goes
// only while it is still oldBoot, the boot the run saw before it removed the
// guest. The removal and the checks can take minutes, and in that time
// another run of the name can boot and record its boot, which a host agent
// needs to contain that sandbox.
//
// When the run found the guest stopped or gone, foundDown, a broker
// revocation scoped to the old boot is lifted, since that boot has ended and
// a sandbox name repeats: a later sandbox of the name, perhaps for another
// deployment, is not the one that was contained. foundDown is false for a
// restart brig made on its own, which does not end the boot.
//
// A guest stops by itself too. A contained guest can write into its home,
// which the next boot mounts again, and power itself off, and a lift then
// would give that home a guest with tokens. So the boot ended only when
// brig stopped or removed it because a person asked, and an EndedBoot says
// so for this same boot. Without one the revocation stays, and the run says
// how to end the boot.
//
// The lift is bounded by when brig ended the boot, and by goneAt, when the
// run saw the old guest gone: a revocation recorded after either is for a
// later boot, and stays. A lasting revocation stays. The lift is sent whether
// or not this run has a route, so a revocation does not wait for the first
// run that has one. A lift that fails is said and does not stop the boot: the
// revocation then still refuses the registration below.
func (c *Config) endOldBoot(foundDown bool, oldBoot, goneAt time.Time) {
	forgetBootOf(c.VMName, oldBoot)
	if !foundDown {
		return
	}
	end, ok := endedBoot(c.VMName)
	if !ok || !end.Boot.Equal(oldBoot) {
		c.sayBootNotEnded()
		return
	}
	before := goneAt
	if end.At.Before(before) {
		before = end.At
	}
	lifted, err := c.routeBroker().ReinstateBoot(c.VMName, before)
	switch {
	case err != nil:
		c.warnf("the credential broker could not lift the revocation of %s for its earlier boot: %v",
			c.VMName, err)
	case lifted:
		c.warnf("the revocation of %s for its earlier boot is lifted, since brig stopped that boot and this "+
			"run boots it again", c.VMName)
	}
}

// sayBootNotEnded tells the person that a sandbox found stopped or gone
// stays revoked for its earlier boot, since brig did not end that boot, and
// how to end it. A broker that cannot say is not worth a line: the
// registration below reports a revocation that refuses it.
func (c *Config) sayBootNotEnded() {
	if _, held, err := c.routeBroker().BootRevocation(c.VMName); err != nil || !held {
		return
	}
	c.warnf("%s", notice.New("sandbox "+c.VMName+" stays revoked for its earlier boot").
		Note("brig found it stopped or gone, and did not stop it, so that boot may not have ended").
		Do("to end that boot, stop it and run it again", c.stopCommand()).
		Do("or lift the revocation", "brig broker reinstate "+c.VMName))
}

// stopCommand is the brig stop of this sandbox: by the ref brig ls shows for
// it, or by the target and session of a Brigfile target's sandbox, which has
// no ref. brig stop does not take a sandbox name.
func (c *Config) stopCommand() string {
	if ref := RefOfSandbox(c.VMName); ref != "" {
		return "brig stop " + ref
	}
	if ps, ok := LookupProject(c.VMName); ok {
		line := "brig stop --target " + ps.Target
		if ps.Session != "" {
			line += " --session " + ps.Session
		}
		return line
	}
	return "brig stop <ref>"
}

// holdBootRevocation is asked before brig restarts a guest that was up when
// the run began: one that does not answer, no longer mounts its workspace,
// or whose shares, network or posture moved. Such a restart does not end the
// boot a revocation scoped to a boot was for. The guest can make itself
// unhealthy, and a restart that lifted the revocation would hand it fresh
// tokens on the next exec without the person asking for a new boot.
//
// A run with a route or an MCP server is refused before the guest is
// touched. Restarted, the broker would refuse its registration all the same,
// and the guest the revocation was for would be gone with its boot record. A
// run with neither restarts the guest, says that it stays revoked, and lifts
// nothing. A broker that cannot say whether the sandbox is revoked refuses a
// run that would register, for the same reason.
func (c *Config) holdBootRevocation() error {
	rev, held, err := c.routeBroker().BootRevocation(c.VMName)
	registers := len(c.routes) > 0 || len(c.mcp) > 0
	switch {
	case err != nil && registers:
		return fmt.Errorf("sandbox %s: the credential broker could not say whether it is revoked for its boot, "+
			"which a restart brig makes on its own would not end, so brig does not restart it: %w", c.VMName, err)
	case held && registers:
		return fmt.Errorf("sandbox %s: %s, and a restart brig makes on its own does not end that boot, so brig "+
			"does not restart it. Run `brig stop` on it and run it again, or `brig broker reinstate %s`",
			c.VMName, bootRevocationText(rev), c.VMName)
	case held:
		c.warnf("sandbox %s stays revoked for its earlier boot: brig restarts it on its own, which does not "+
			"end that boot", c.VMName)
	}
	return nil
}

// bootRevocationText names a revocation scoped to a boot, as the broker's
// refusal does.
func bootRevocationText(r injector.Revocation) string {
	msg := "its broker access was revoked at " + r.At.UTC().Format(time.RFC3339)
	if r.By != "" {
		msg += " by " + r.By
	}
	if r.Reason != "" {
		msg += " (" + r.Reason + ")"
	}
	return msg + " for this boot of it"
}

// hostPathArgv is argv as a process sandbox on macOS runs it. hull reads an
// absolute command of an image instance under the image's root, while every
// path the command itself names is the host's, since there is no chroot.
// brig sh runs its words through a shell hull finds by name, so an absolute
// path there is the host's; an exec takes the same way, through sh, so
// `brig exec <ref> /bin/echo` runs what `brig sh <ref> /bin/echo` runs. An
// instance of process.execHost has no image, and nothing to map. On Linux
// the image is the root, under runc, and an absolute path there is the
// image's, or the host binary of process.execHost at the path the shared
// directory gives it, which agentCommand names; both are taken as they are.
func (c *Config) hostPathArgv(argv []string) []string {
	if !c.macProcess() || c.execHost() != "" || len(argv) == 0 || !strings.HasPrefix(argv[0], "/") {
		return argv
	}
	return append([]string{"sh", "-c", `exec "$@"`, "sh"}, argv...)
}

// agentCommand is command with the profile's binary as its first word
// replaced by the binary the run execs as the agent, process.execHost on a
// process sandbox that names one, on either host (see AgentBinary), so `brig
// sh <ref> claude` runs the agent that `brig run` runs: the host path on
// macOS, and on Linux the binary's real path, which the shared directory
// holds. Any other command is left as it is.
func (c *Config) agentCommand(command []string) []string {
	if len(command) == 0 || command[0] != c.Profile.Binary || c.AgentBinary() == c.Profile.Binary {
		return command
	}
	return append([]string{c.AgentBinary()}, command[1:]...)
}

// execSpec is the one request Exec and ExecAttached both hand the runtime, so
// the terminal handover and the --json child are the same exec asked for two
// ways rather than two specs that can disagree.
func (c *Config) execSpec(set creds.Set, argv []string, tty bool) runtime.ExecSpec {
	return runtime.ExecSpec{
		Name:    c.VMName,
		Cmd:     c.hostPathArgv(c.agentCommand(argv)),
		Cwd:     c.GuestCwd,
		TTY:     tty,
		Env:     c.withClaudeTmpdir(c.guestEnv(set)),
		Counted: true,
		Relay:   c.Relay,
	}
}

// claudeTmpdirVar names the directory Claude Code keeps its temporary files
// and its messaging sockets in: claude-<uid> and cc-socks/<pid>.sock under
// it. Unset, both go under /tmp.
const claudeTmpdirVar = "CLAUDE_CODE_TMPDIR"

// withClaudeTmpdir adds CLAUDE_CODE_TMPDIR, set to hull's instance tmp, to
// vars on a process sandbox on macOS, unless vars name it already.
//
// The sandbox cannot write /tmp, and it must not: Claude Code sessions
// outside any sandbox keep their sockets there. hull allows the instance its
// own unix sockets under its tmp. Only an exec takes it, since the instance
// tmp is known once the sandbox exists. A Linux process sandbox has a /tmp
// of its own and needs none.
func (c *Config) withClaudeTmpdir(vars []runtime.Var) []runtime.Var {
	if !c.macProcess() || c.instanceTmp == "" {
		return vars
	}
	for _, v := range vars {
		if v.Name == claudeTmpdirVar {
			return vars
		}
	}
	return append(vars, runtime.Var{Name: claudeTmpdirVar, Value: c.instanceTmp})
}

// projectVar names the guest variable that carries GuestProject.
const projectVar = "BRIG_PROJECT"

// guestEnv is the environment brig hands every process in the sandbox: the
// resolved variables, BRIG_PROJECT, and HOME set to the profile's guest home.
//
// HOME is set here because the runtime cannot be relied on for it. runc fills
// it in from the guest's /etc/passwd when the spec has none, but an exec
// through urunc leaves it unset. A HOME the set already carries is kept.
//
// The route variables come last, so a route value replaces a profile value of
// the same name, as the spec of guest.env says. The MCP variables follow
// them, so the MCP token is the one brig minted whatever else names it.
//
// BRIG_PROJECT is where the project is mounted, set only when one is. A
// process the sandbox did not start through brig -- an SSH session, whose
// sshd starts in HOME with an empty environment -- has no other way to find
// it. brig owns the name: a value the set carries is dropped, so the variable
// never names a directory brig did not mount, and its absence means no
// project. Load already drops a binding or route of that name with a warning
// (withoutProjectVar); the filter here is what holds the promise for a set
// built any other way.
func (c *Config) guestEnv(set creds.Set) []runtime.Var {
	vars := make([]runtime.Var, 0, len(set.Vars)+len(c.routeVars)+len(c.mcpVars)+1)
	for _, v := range set.Vars {
		if v.Name != projectVar {
			vars = append(vars, v)
		}
	}
	for _, v := range c.routeVars {
		if v.Name != projectVar {
			vars = append(vars, v)
		}
	}
	vars = append(vars, c.mcpVars...)
	if c.GuestProject != "" {
		vars = append(vars, runtime.Var{Name: projectVar, Value: c.GuestProject})
	}
	// A path a process sandbox keeps somewhere else, under its private
	// directory or in the workspace. See rewritePrivateEnv.
	vars = c.rewritePrivateEnv(vars)
	// On a process sandbox on macOS too, where hull would set HOME to its
	// instance home: the workspace is the agent's home there as everywhere,
	// and hull applies a HOME it is handed over its own.
	home := c.guestHome()
	if home == "" {
		return vars
	}
	for _, v := range set.Vars {
		if v.Name == "HOME" {
			return vars
		}
	}
	return append([]runtime.Var{{Name: "HOME", Value: home}}, vars...)
}

// Exec hands the terminal to a command inside the sandbox. It does not return
// on success.
func (c *Config) Exec(set creds.Set, argv []string, tty bool) error {
	if err := c.checkAgentBinary(); err != nil {
		return err
	}
	return c.Runtime.Replace(c.execSpec(set, argv, tty))
}

// ExecAttached runs the command as a child of brig rather than replacing brig
// with it, and returns the command's exit status. It is the --json counterpart
// of Exec: brig stays alive across the exec so it can report the outcome, which
// Replace cannot. The spec is Exec's own, so the child inherits everything the
// handover would have carried.
func (c *Config) ExecAttached(set creds.Set, argv []string, tty bool) (int, error) {
	if err := c.checkAgentBinary(); err != nil {
		return 0, err
	}
	return c.Runtime.Attach(c.execSpec(set, argv, tty))
}

// shellArgv is the login-shell command line, built once so Shell and
// ShellAttached spell it the same way.
//
// The trailing words run as the argument vector the caller gave, under a login
// shell for its environment. They reach bash as positional parameters, after
// a fixed script and a $0, and the script is "$@", so bash never parses them:
// spaces, quotes, a `;`, a `$` or a glob in a word arrive unchanged.
//
// "$@" runs a builtin or a function the login profile defines (ulimit, nvm)
// as the command, and a first word starting with a dash is a command name.
// bash execs a lone simple command without forking, so the command is the
// top process in the guest, unless the first word is a profile function or
// the profile sets a trap. bash then stays as the parent, and a SIGTERM to
// the session ends bash but not the command; see docs/migration.md.
//
// A leading -c is sh's own: the word after it is a script for the login shell
// and the rest are its $0, $1 and on. That is the one form bash parses, and
// the caller asks for it by name. The flags people put in front of it with
// sh -c (-ec, -xc, -uc) are set at the start of the script, so they cover the
// script and not the login shell's profile: -ec runs `bash -lc 'set -e; ...'`.
// ShellCommandError has already refused one with no script.
//
// Without -c the words are data in the shell, so the login profile can reach
// them: -l sources it before the "$@" script runs, and a top-level `shift` or
// `set --` there rewrites the positional parameters and so the command brig
// was asked to run. The "$@" script cannot prevent that. Quoting every word
// into one -c script would, but would cap the whole command at the length of
// one argument (128 KiB on Linux). So it is a constraint on the profile the
// guest sources, from the image or from the mounted home. docs/guest-image.md
// states it next to the rest of what an image has to provide.
func shellArgv(command []string) []string {
	if len(command) > 0 && isScriptFlag(command[0]) {
		script, rest := "", []string(nil)
		if len(command) > 1 {
			script, rest = command[1], command[2:]
		}
		if flags := strings.ReplaceAll(command[0][1:len(command[0])-1], "l", ""); flags != "" {
			script = "set -" + flags + "; " + script
		}
		return append([]string{"bash", "-lc", script}, rest...)
	}
	if len(command) > 0 {
		return append([]string{"bash", "-lc", `"$@"`, "bash"}, command...)
	}
	return []string{"bash", "-l"}
}

// isScriptFlag reports whether a first word is sh's -c, alone or with the
// flags that go in front of it: e to stop at the first failure, u for unset
// variables, x to trace, l for a login shell, which it already is. Each flag
// counts once, so a command that happens to be spelled from those letters,
// -exec or -xxc, stays a command name rather than running its words as a
// traced script.
func isScriptFlag(word string) bool {
	if len(word) < 2 || word[0] != '-' || word[len(word)-1] != 'c' {
		return false
	}
	seen := ""
	for _, r := range word[1 : len(word)-1] {
		if !strings.ContainsRune("eulx", r) || strings.ContainsRune(seen, r) {
			return false
		}
		seen += string(r)
	}
	return true
}

// ShellCommandError refuses a script flag with no script after it, or with one
// that is empty or only whitespace. bash -lc exits 0 on an empty script, so a
// caller whose script variable was unset would read the run as a success.
// Shell and ShellAttached check it themselves; the CLI asks first so it can
// refuse before anything boots.
func ShellCommandError(command []string) error {
	if len(command) == 0 || !isScriptFlag(command[0]) {
		return nil
	}
	if len(command) == 1 || strings.TrimSpace(command[1]) == "" {
		return fmt.Errorf("%s needs a script after it, for example %s 'ls /work | wc -l'", command[0], command[0])
	}
	return nil
}

// Shell opens a login shell in the sandbox, or runs one command in it.
func (c *Config) Shell(set creds.Set, command []string) error {
	if err := ShellCommandError(command); err != nil {
		return err
	}
	return c.Exec(set, shellArgv(c.agentCommand(command)), true)
}

// ShellAttached is Shell down the child path, so a shell profile under --json
// behaves like an agent one: brig runs it as a child and reports its exit
// status rather than replacing itself with it.
func (c *Config) ShellAttached(set creds.Set, command []string) (int, error) {
	if err := ShellCommandError(command); err != nil {
		return 0, err
	}
	return c.ExecAttached(set, shellArgv(c.agentCommand(command)), true)
}

// recordPublications writes what this command line asked to publish, so the
// next run of this sandbox offers the same ports.
//
// Nothing is written when the line asked for nothing, which is almost every
// run. The record is the sandbox's, and a run that says nothing about ports
// should not touch it.
func (c *Config) recordPublications() error {
	if len(c.PublishAsked) == 0 {
		return nil
	}
	published, err := runtime.RecordPublications(c.VMName, c.PublishAsked)
	if err != nil {
		return err
	}
	c.Publish = published
	return nil
}

// publishLive offers this run's --publish ports on a sandbox that is already
// up.
//
// The alternative was to restart the sandbox, the way a changed network or a
// stale share is answered. A port does not need it: the gateway installs a
// forward while its guests stay attached, so `brig run --publish 3000 claude`
// on a running session publishes the port and leaves the agent where it is.
//
// A runtime that cannot do it says so rather than leaving the envelope
// claiming a port nothing forwards. On a container runtime the bindings are
// part of the container, so the way through is to remove the sandbox and run
// it again.
func (c *Config) publishLive() error {
	if len(c.PublishAsked) == 0 {
		return nil
	}
	publisher, ok := c.Runtime.(runtime.Publisher)
	if !ok {
		return fmt.Errorf("%s is already running, and %s fixes a sandbox's published ports "+
			"when it is created. Remove it with `brig rm %s` and run it again to publish %s",
			c.VMName, c.Runtime.Kind(), c.RawName, c.PublishAsked[0])
	}
	for _, p := range c.PublishAsked {
		if err := publisher.Publish(c.VMName, p); err != nil {
			return err
		}
	}
	return nil
}

// resolveBootAssets finds the kernel and initrd a genericBoot profile boots,
// and fetches them when they are missing, before the verify summary.
//
// Keyed on the profile only. BRIG_VERIFY=off still boots a kernel. A runtime
// that is not a BootResolver returns nothing here and resolves inside Run, as
// every runtime did before.
//
// The download notices go to the writers the spec carries, so a first run
// says it is downloading at the default level and -q silences it.
//
// A download is the bundle whose signature verified, by its digest, so the
// files that arrive are the ones checked rather than whatever the tag names
// by then.
//
// A process sandbox boots no kernel, so it asks for none, whatever the
// profile says about the microVM it would otherwise be.
func (c *Config) resolveBootAssets() (runtime.BootAssets, error) {
	if !c.Profile.GenericBoot || c.processIsolation() {
		return runtime.BootAssets{}, nil
	}
	r, ok := c.Runtime.(runtime.BootResolver)
	if !ok {
		return runtime.BootAssets{}, nil
	}
	// A download inside nests in this phase and shows as the download.
	defer c.phase("finding the boot assets")()
	return r.ResolveBootAssets(runtime.BootFetch{Ref: c.verifiedBootRef()}, c.runtimeNotice(), c.runtimeOutput())
}
