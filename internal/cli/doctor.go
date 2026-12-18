package cli

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"syscall"
	"time"

	"github.com/brig-sh/brig/internal/brigsock"
	"github.com/brig-sh/brig/internal/buildinfo"
	"github.com/brig-sh/brig/internal/creds"
	"github.com/brig-sh/brig/internal/injector"
	"github.com/brig-sh/brig/internal/profile"
	"github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/secret"
	"github.com/brig-sh/brig/internal/verify"
	"github.com/brig-sh/brig/internal/wrap"
)

// brig doctor reports, one line each and in the order a boot hits them, the
// prerequisites a first run can fail on: the host OS, hardware virtualization,
// the runtime binary, its boot assets, the signature tooling, the profiles, the
// secret store, the daemon, and -- when an agent is named -- its image. A first
// run that dies at any of these surfaces the failure in the words of the layer
// underneath (a macOS host too old shows up as `dyld: missing symbol` from the
// VMM); this is the command that says which prerequisite it was, in brig's own
// words, before anything boots.
//
// The report is data first, rendered second: runDoctor returns a slice of
// checks and prints nothing, so the text form and the --json form say the same
// facts and a check is testable without capturing stdout. This is the shape
// (*Config).envelope already uses for the execution envelope; a new check
// appends to the slice and nothing downstream moves.

// checkState is the two-letter state of one check. Three, and no more: a reader
// scanning a column wants to find the failures at a glance, and two letters is
// enough to carry pass, fail and "did not run" without a legend.
type checkState string

const (
	// statePass: the prerequisite is there.
	statePass checkState = "ok"
	// stateFail: it is not, and the fix is on the next line.
	stateFail checkState = "!!"
	// stateInfo is skipped, informational, or not reached because a check it
	// depended on failed. All three are "nothing to act on here", which is why
	// they share a mark: a not-reached check must not read as a second failure
	// in the words of the missing layer, which is the whole thing doctor exists
	// to stop.
	stateInfo checkState = "--"
)

// check is one line of the report as data. It is rendered and serialised, never
// printed from inside the probe that produced it.
type check struct {
	Name    string     `json:"name"`
	State   checkState `json:"state"`
	Finding string     `json:"finding"`
	// Fix is what to type when the check failed, printed indented under the
	// finding. Empty on a check that did not fail.
	Fix string `json:"fix,omitempty"`
	// err is the typed error a failed check contributes to the exit status, or
	// nil. It is not serialised -- an exit code is not a fact about the host --
	// and only two checks set it: see the note on doctorExit.
	err error
}

// virtualization is the seam a test replaces to force a hostile host: the probe
// has no environment escape hatch of its own. The other two seams doctor reads
// already exist for the same reason -- detectRuntime in telemetry.go and
// openStore in secret.go -- and the BRIG_* variables cover the rest.
var virtualization = probeVirtualization

// doctorExecutable says where this brig runs from, and a test puts it in a
// runtime bundle's tree.
var doctorExecutable = os.Executable

// doctorCmd is `brig doctor [<agent>]`, with an optional --json flag of its own.
func doctorCmd(out io.Writer, args []string) error {
	jsonOut, agentName, err := parseDoctorArgs(args)
	if err != nil {
		return err
	}
	// The global position sets the same bool, so `brig --json doctor` and
	// `brig doctor --json` are one request and the report is unchanged either
	// way. #7 made --json a global flag; doctor keeps its own for the release the
	// two spellings overlap. See globalJSON.
	jsonOut = jsonOut || globalJSON

	// Reloaded here rather than reusing the load main already did, so this
	// command holds the problems that load reported -- one line per bad file --
	// for the profiles check below. The registry it rebuilds is the same one,
	// so the lookup that follows is unaffected.
	loadErr := profile.Load(profile.Dir())

	// The operand is resolved before any check runs, so an unknown name is the
	// same notFoundError every other verb returns -- exit 3 -- rather than a
	// check that fails halfway down the report. With no operand the image check
	// is skipped and says how to run it.
	var agent *profile.Profile
	if agentName != "" {
		p, ok := profile.Lookup(agentName)
		if !ok {
			return notFoundf("unknown profile %q. `brig agent ls` lists them", agentName)
		}
		agent = &p
	}

	checks := runDoctor(agent, loadErr)

	if jsonOut {
		if err := writeJSONDocument(out, "Doctor", checks); err != nil {
			return err
		}
	} else {
		renderDoctor(out, checks)
	}
	return doctorExit(checks)
}

// parseDoctorArgs reads doctor's own flag and its one optional operand. --json
// is a flag of the verb here, and #7 also made it a global left of the verb;
// doctorCmd ORs the two so both spellings reach the same report. This parser
// keeps reading the local one for the release the two overlap.
func parseDoctorArgs(args []string) (jsonOut bool, agent string, err error) {
	for _, a := range args {
		switch {
		case a == "--json":
			jsonOut = true
		case strings.HasPrefix(a, "-"):
			return false, "", usagef("unknown flag %q for `brig doctor` "+
				"(it takes an optional agent and --json)", a)
		default:
			if agent != "" {
				return false, "", usagef("`brig doctor` checks one agent's image, "+
					"not both %q and %q", agent, a)
			}
			agent = a
		}
	}
	return jsonOut, agent, nil
}

// doctorExit is the exit status for the whole report: 0 when nothing that gates
// it failed, otherwise the error of the first gating failure in chain order, of
// a type exitCode already classes.
//
// Only two checks gate the status, and both are ones a script must branch on: a
// missing runtime (exit 4) and a secret store that could not be opened (exit 6).
// Returning their own error rather than a flat "doctor found problems" is what
// gives a caller the same code the equivalent run would have -- so a wrapper
// script reads "fix the runtime" from doctor exactly as it reads it from a
// failed `brig run`, without a second table to parse. #9 asked for a flat exit
// 5; the exit-code table that landed in #104 (docs/cli.md, "Exit codes") is the
// contract now, and 5 there is "verification refused", which a diagnostic that
// boots nothing never does. Every other check is diagnostic: it prints its
// finding and its fix and leaves the status alone, so `brig doctor` on a host
// that merely has no cosign yet still exits 0.
func doctorExit(checks []check) error {
	for _, c := range checks {
		if c.err != nil {
			return c.err
		}
	}
	return nil
}

// runDoctor builds the report, in boot order, and writes down the one
// dependency that matters here: the boot assets and the image are only worth
// checking once there is a runtime to boot them, so a runtime that is not there
// marks both not reached rather than failing them a second time in the words of
// whatever they would have called. The runtime's own version needs its binary,
// which is a dependency inside the runtime check rather than between two of
// them. Everything else -- the host, virtualization, the signature tooling, the
// profiles, the secret store, the daemon -- stands on its own.
//
// The trust policy is built once, the way a run of the agent builds it, so the
// verify row, the image check and the trust row all describe the one policy.
// The verify row reads the mode the run reads for the same reason.
func runDoctor(agent *profile.Profile, loadErr error) []check {
	return doctorChecks(agent, loadErr, secretsCheck)
}

// doctorChecks is runDoctor with the secrets check passed in. brig report
// passes one that opens nothing: the report reads no secrets, and opening
// the keychain can prompt and block a command run while something is
// already stuck.
func doctorChecks(agent *profile.Profile, loadErr error, secrets func() check) []check {
	rtCheck, rt := runtimeCheck(agent)
	// The runtime came back, so the rows that need one ask it. That is not
	// the same as a row that passed: a hull whose version did not read fails
	// its row and is still the hull a run drives. See runtimeCheck.
	runtimeOK := rt != nil
	name := ""
	if agent != nil {
		name = agent.Name
	}
	policy := wrap.HostVerifyPolicy(name)
	checks := []check{
		brigCheck(),
		hostCheck(),
		rootlessKVM(virtualCheck(), rt),
		rtCheck,
	}
	bundle, bypassed := bundleCheck()
	if bypassed {
		checks = append(checks, bundle)
	}
	hypervisor := ""
	if agent != nil {
		hypervisor = agent.Hypervisor
	}
	// A run reads the same setting the same way; see wrap.Config.hypervisor.
	host := linuxHostChecks(rt, wrap.NewEnv(name, nil).String("HYPERVISOR", hypervisor))
	if bypassed {
		// install.sh ran already. This brig does not see what it installed.
		for i := range host {
			if host[i].State == stateFail && (host[i].Name == "cni" || host[i].Name == "tools") {
				host[i].Fix = bundleCarriesThem
			}
		}
	}
	checks = append(checks, host...)
	checks = append(checks, brokerCheck())
	for _, mc := range modeChecks {
		checks = append(checks, mc(agent, rt))
	}
	boot := bootCheck(rt)
	if bypassed {
		// Fetched assets are not the ones this tree boots, whether they are here
		// already or the usual advice would fetch them: see
		// runtime.MissingBundleEnv.
		switch boot.State {
		case stateFail:
			boot.Fix = bundleCarriesThem
		case statePass:
			boot.Finding += ", which are not the runtime bundle's; see the bundle line above"
		}
	}
	checks = append(checks,
		boot,
		rootfsCheck(agent, rt),
		verifyCheck(name, policy),
	)
	if policy.Replaced() {
		checks = append(checks, trustCheck(policy))
	}
	return append(checks,
		profilesCheck(loadErr),
		secrets(),
		brigdCheck(),
		imageCheck(agent, runtimeOK, policy),
	)
}

// brokerCheck reports on brig-broker, which serves the routes of a run:
// whether it is installed, whether its directory is brig's alone, and
// whether it is running and on which port. It does not gate the exit status:
// a run with no route never starts it.
func brokerCheck() check {
	bin, binErr := injector.Bin()
	dir, err := injector.Dir()
	if err != nil {
		return check{Name: "broker", State: stateInfo, Finding: err.Error()}
	}
	if _, err := os.Lstat(dir); err != nil {
		if binErr != nil {
			return check{Name: "broker", State: stateInfo,
				Finding: "brig-broker is not installed, so a run with a route cannot start; " + binErr.Error()}
		}
		return check{Name: "broker", State: stateInfo,
			Finding: "not started; brig starts " + bin + " on the first run with a route"}
	}
	if err := injector.CheckDir(dir); err != nil {
		return check{Name: "broker", State: stateFail, Finding: err.Error(),
			Fix: "chmod 700 " + dir + ", or remove it and let the next run create it -- it holds the broker's keys"}
	}
	running, ok := injector.Running(dir)
	if !ok {
		finding := "not running (directory " + dir + ")"
		blob, err := os.ReadFile(filepath.Join(dir, injector.PortName))
		if err != nil {
			return check{Name: "broker", State: stateInfo, Finding: finding}
		}
		port := strings.TrimSpace(string(blob))
		// A client of this port sends its tokens to it, so anything else
		// listening there receives them.
		if holder, held := portHolder(port); held {
			return check{Name: "broker", State: stateFail,
				Finding: fmt.Sprintf("%s, and %s listens on its port %s", finding, holder, port),
				Fix: "stop that process: a client of this port sends its session tokens to it, " +
					"and brig refuses to start the broker while it is taken"}
		}
		return check{Name: "broker", State: stateInfo, Finding: finding + ", port " + port + " kept for the next start"}
	}
	return brokerStatusCheck(running.Status)
}

// modeChecks are the rows that the route modes besides endpoint registered
// in this build add to the report, in the order they were added. Each says
// whether the mode is served on this host's run path. agent and rt may be
// nil.
var modeChecks []func(agent *profile.Profile, rt runtime.Runtime) check

// brokerStatusCheck is the broker row of a broker that answered its control
// socket.
func brokerStatusCheck(st injector.Status) check {
	finding := fmt.Sprintf("brig-broker pid %d on 127.0.0.1:%d, serving %d sandboxes", st.PID, st.Port, len(st.Sandboxes))
	if len(st.Pending) > 0 {
		finding += "; write-back pending: " + strings.Join(st.Pending, ", ")
	}
	if len(st.Recovering) > 0 {
		// Not a failure yet: the broker is settling the journal of a
		// refresh another broker left or holds. It reports the secret as
		// failing if the provider has spent the stored pair.
		finding += "; refresh recovering: " + strings.Join(st.Recovering, ", ")
	}
	if len(st.Failing) > 0 {
		return check{Name: "broker", State: stateFail, Finding: finding + "; refresh failing: " + strings.Join(st.Failing, ", "),
			Fix: "brig secret import claude-code after a fresh login on the host"}
	}
	return check{Name: "broker", State: statePass, Finding: finding}
}

// portHolder reports whether something listens on the loopback port, and
// names it from lsof when lsof can say.
func portHolder(port string) (string, bool) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), 500*time.Millisecond)
	if err != nil {
		return "", false
	}
	_ = conn.Close()
	out, err := exec.Command("lsof", "-nP", "-iTCP:"+port, "-sTCP:LISTEN", "-Fpc").Output()
	if err != nil {
		return "another process", true
	}
	pid, name := "", ""
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.HasPrefix(line, "p") && pid == "":
			pid = line[1:]
		case strings.HasPrefix(line, "c") && name == "":
			name = line[1:]
		}
	}
	if pid == "" {
		return "another process", true
	}
	return fmt.Sprintf("pid %s (%s)", pid, name), true
}

// brigCheck names the build that produced the report: the version, the
// commit and the platform, the same line `brig version` prints. Informational,
// and first, so a bug report pasted whole carries the build without a second
// command.
func brigCheck() check {
	return check{Name: "brig", State: statePass, Finding: buildinfo.Read().String()}
}

// hostCheck names the operating system and architecture a run resolves against.
// Informational: brig does not refuse a host for being what it is, and the row
// exists so a bug report carries the number the reporter would otherwise have to
// go and find.
func hostCheck() check {
	arch := goruntime.GOARCH
	if goruntime.GOOS == "darwin" {
		if v := wrap.MacOSVersion(); v != "" {
			return check{Name: "host", State: statePass, Finding: fmt.Sprintf("macOS %s on %s", v, arch)}
		}
		return check{Name: "host", State: statePass, Finding: "macOS on " + arch}
	}
	return check{Name: "host", State: statePass, Finding: fmt.Sprintf("%s on %s", goruntime.GOOS, arch)}
}

// virtualCheck reports whether the host can back a guest with a kernel of its
// own. It does not gate the exit status: brig cannot be certain the cheap probe
// is the whole story, and #9 says report the fact rather than refuse over it. So
// an unavailable answer prints !! with its fix -- the diagnostic value is the
// point -- but leaves the exit code to the checks that a script has to act on.
func virtualCheck() check {
	ok, detail := virtualization()
	if ok {
		return check{Name: "virtual", State: statePass, Finding: detail}
	}
	return check{Name: "virtual", State: stateFail, Finding: detail,
		Fix: "a sandbox needs hardware virtualization; this host reports it cannot"}
}

// runtimeCheck detects the runtime the way a run does, through the same seam,
// and reports the binary and its version. A missing or broken runtime is the
// one failure here that gates the exit status -- it is exactly "fix the runtime
// before this can run", which is exit 4 -- so its error is carried through
// unchanged for exitCode to class. The runtime comes back beside the row when
// a run would drive it, and nil otherwise, so the boot check asks the same
// runtime rather than detecting a second one. A hull whose version did not
// read is one a run drives: its row fails and the rows after it still ask it.
//
// Given an agent whose profile names a runtimeBin, that binary is the one a run
// of the agent drives, so it is the one detected here. Otherwise `brig doctor
// <agent>` would report on the hull on PATH, and the boot row would name the
// assets directory of a hull the run never asks.
func runtimeCheck(agent *profile.Profile) (check, runtime.Runtime) {
	detect := detectRuntime
	if agent != nil && agent.RuntimeBin != "" {
		detect = func() (runtime.Runtime, error) {
			return detectRuntimeFor(runtime.Preference{Bin: agent.RuntimeBin})
		}
	}
	// The binary came from the profile, so a broken one is the profile's to
	// fix, not a variable the user may never have set.
	fromProfile := agent != nil && agent.RuntimeBin != "" && os.Getenv("BRIG_RUNTIME_BIN") == ""
	rt, err := detect()
	if err != nil {
		fix := "run install.sh: it installs hull on macOS and the runtime bundle on Linux. Or point BRIG_RUNTIME_BIN at a build"
		if fromProfile {
			fix = "fix this profile's runtimeBin (brig agent edit " + agent.Name + "), or remove it so brig finds the runtime on PATH"
		}
		return check{Name: "runtime", State: stateFail, Finding: err.Error(), Fix: fix, err: err}, nil
	}
	sayFallback(rt)
	bin := rt.Bin()
	// Detect takes BRIG_RUNTIME_BIN on trust, where a profile's runtimeBin is
	// checked for being on disk and executable before it is accepted. A doctor
	// that repeated the trust would vouch for a path nothing can run, so the
	// binary is looked up here, and the answer is classed the way a profile's
	// bad runtimeBin already is: the runtime you named is broken, exit 4.
	if _, lerr := exec.LookPath(bin); lerr != nil {
		fix := "fix BRIG_RUNTIME_BIN, or unset it so brig finds the runtime on PATH"
		if fromProfile {
			fix = "fix this profile's runtimeBin (brig agent edit " + agent.Name + "), or remove it so brig finds the runtime on PATH"
		}
		return check{Name: "runtime", State: stateFail,
			Finding: fmt.Sprintf("%s at %s is not an executable on this host", rt.Kind(), bin),
			Fix:     fix,
			err:     fmt.Errorf("%w: %s is not there or not executable", runtime.ErrBadRuntime, bin),
		}, nil
	}
	finding := fmt.Sprintf("%s at %s", rt.Kind(), bin)
	if out, isHull, verr := runtime.HullVersion(rt); isHull {
		if c, failed := hullVersionCheck(rt, out, verr); failed {
			// A hull too old boots nothing brig hands it, and the run refuses
			// it, so nothing after this row has a runtime to ask. One whose
			// version did not read is not refused by the run, most often a
			// new hull still in the macOS security scan after an upgrade, so
			// the rest of the report is checked against it as before. Leaving
			// it out emptied the report at the moment the upgrade is being
			// diagnosed.
			if c.err != nil {
				return c, nil
			}
			return c, rt
		}
		finding = fmt.Sprintf("hull %s at %s", shortVersion(out), bin)
	} else if v, verr := runtime.Version(bin); verr == nil && v != "" {
		// Best-effort for nerdctl: one that will not answer --version is still
		// a runtime, and brig holds it to no version, so the version is added
		// when it is there and left out when it is not.
		finding = fmt.Sprintf("%s %s at %s", rt.Kind(), shortVersion(v), bin)
	}
	return check{Name: "runtime", State: statePass, Finding: finding + gatewayNote(rt) + processNote(rt) + notTheBundle(rt)}, rt
}

// hullVersionCheck is the runtime row for a hull that brig holds to
// runtime.MinHullVersion, and true, when that hull fails it.
//
// A release older than the minimum fails the row and the exit status, with
// the run's own refusal: the run refuses that hull with exit 4, and doctor said
// ok to the hull of #791 that the run then failed on. A hull whose version
// cannot be read fails the row and leaves the exit status alone, and its
// check carries no err, which is how runtimeCheck tells the two apart. The run
// does not refuse it (see runtime.CheckHull), and an ok would vouch for a
// version nobody read. A development build passes, as the run lets it through.
func hullVersionCheck(rt runtime.Runtime, out string, verr error) (check, bool) {
	bin := rt.Bin()
	if verr != nil || out == "" {
		why := "it printed nothing"
		if verr != nil {
			why = verr.Error()
		}
		fix := fmt.Sprintf("run `%s --version`: this brig needs hull %s or later", bin, runtime.MinHullVersion)
		if goruntime.GOOS == "darwin" {
			fix += ". The first run after an install can wait on the macOS security scan, so run brig doctor again"
		}
		return check{Name: "runtime", State: stateFail,
			Finding: fmt.Sprintf("hull at %s did not say which version it is (%s)", bin, why),
			Fix:     fix}, true
	}
	var old *runtime.HullTooOldError
	if err := runtime.CheckHull(rt); errors.As(err, &old) {
		return check{Name: "runtime", State: stateFail,
			Finding: fmt.Sprintf("hull %s at %s, older than the hull %s this brig needs",
				old.Have, bin, runtime.MinHullVersion),
			Fix: old.Remedy(), err: err}, true
	}
	return check{}, false
}

// gatewayNote says how brig learns what this runtime's gateway can do, when
// a policy needs the answer. A hull with a capability report is asked and
// nothing is started. One without is probed, and a plan with a policy runs
// those probes, so the row says which this host gets. It says how, not
// that: with no policy, or on a hypervisor with no gateway of brig's,
// nothing is asked either way.
func gatewayNote(rt runtime.Runtime) string {
	switch runtime.GatewayAnswers(rt) {
	case runtime.GatewayByReport:
		return ", gateway asked by report"
	case runtime.GatewayByProbe:
		return ", gateway asked by probe"
	}
	return ""
}

// processNote says whether a hull offers process isolation, from its own
// report, and what its process sandbox does there: the capabilities
// processCapsNote names. Nothing for a runtime that is not a hull.
func processNote(rt runtime.Runtime) string {
	available, isHull := runtime.ProcessIsolationAvailable(rt)
	switch {
	case !isHull:
		return ""
	case available:
		return ", process isolation available" + processCapsNote(runtime.IsLinuxHull(rt), runtime.ProcessCapabilities(rt))
	}
	return ", no process isolation in this hull"
}

// processCapsNote names, in parentheses, what a hull's process sandbox does
// beyond running: hull's init and its idle mode, which brig takes together,
// and on macOS the gateway's proxy, each only when the hull reports it. On Linux it also says whether
// this host maps a user namespace, which is the one key hull reads off the
// host; one run can still go without, and `brig info` says so for it. A
// hull that reports none of the keys, which is every hull before them, gets
// no parentheses, so the row reads as it always did.
func processCapsNote(linux bool, caps runtime.ProcessCaps) string {
	var named []string
	if caps.Init {
		named = append(named, "init", "idle")
	}
	if linux {
		if len(named) == 0 && !caps.Userns {
			return ""
		}
		if caps.Userns {
			named = append(named, "user namespaces")
		} else {
			named = append(named, "no user namespaces on this host")
		}
	} else if caps.Proxy {
		named = append(named, "proxy")
	}
	if len(named) == 0 {
		return ""
	}
	return " (" + strings.Join(named, ", ") + ")"
}

// shortVersion is the version out of a `--version` line, read the way
// hullVersionPinsDigest reads it (see runtime.VersionToken), so the row reads
// as a version and not as a sentence. A line with no version word, such as a
// build from source, is shown without the binary's own name, which the row
// already carries: `hull dev (go1.26.5, darwin/arm64)` reads as
// `dev (go1.26.5, darwin/arm64)`.
func shortVersion(out string) string {
	if v := runtime.VersionToken(out); v != "" {
		return v
	}
	fields := strings.Fields(out)
	if len(fields) > 1 {
		fields = fields[1:]
	}
	if len(fields) > 1 && fields[0] == "version" {
		fields = fields[1:]
	}
	return strings.Join(fields, " ")
}

// overlayRootFor is the seam a test replaces to give the runtime an overlay
// root, or take it away.
var overlayRootFor = runtime.OverlayRootFor

// overlayMonitorFor is the seam a test replaces to say whether the monitor
// takes the overlay root.
var overlayMonitorFor = runtime.OverlayMonitorFor

// rootfsCheck reports whether the runtime can build the overlay root that a
// profile booting an ordinary image takes by default. Not reached without a
// runtime. It reads BRIG_ROOTFS_MODE and BRIG_ROOTFS_TYPE the way a run of the
// agent reads them.
//
// A host without the overlay is not a failure: a run keeps the runtime's own
// root. It fails when BRIG_ROOTFS_MODE is not a mode brig knows, or when it
// is overlay-block on a host that cannot build the overlay or for a profile
// that cannot take it. A run refuses all three. A monitor that takes no
// overlay, or a HULL_* variable that chooses the root, is reported as such. None touches the exit status,
// as for the boot row.
func rootfsCheck(agent *profile.Profile, rt runtime.Runtime) check {
	if rt == nil {
		return notReached("rootfs")
	}
	name := ""
	if agent != nil {
		name = agent.Name
	}
	env := wrap.NewEnv(name, nil)
	mode := env.String("ROOTFS_MODE", "")
	switch mode {
	case "", runtime.RootfsModeOverlayBlock, runtime.RootfsModeVirtiofs:
	default:
		return check{Name: "rootfs", State: stateFail,
			Finding: fmt.Sprintf("BRIG_ROOTFS_MODE=%s is not a rootfs mode", mode),
			Fix:     "set it to overlay-block or virtiofs, or unset it"}
	}
	// The profile conditions of the run's own decision, so the row does not
	// say "available" for a profile whose run refuses or skips the overlay.
	if agent != nil {
		why := ""
		if rootfsType := env.String("ROOTFS_TYPE", agent.RootfsType); !agent.GenericBoot {
			why = name + " is not a genericBoot profile"
		} else if rootfsType != "" && rootfsType != runtime.RootfsModeVirtiofs {
			why = name + " boots with rootfs type " + rootfsType
		}
		switch {
		case why != "" && mode == runtime.RootfsModeOverlayBlock:
			return check{Name: "rootfs", State: stateFail,
				Finding: "BRIG_ROOTFS_MODE=overlay-block, but " + why,
				Fix:     "unset BRIG_ROOTFS_MODE to boot on the profile's own root"}
		case why != "":
			return check{Name: "rootfs", State: stateInfo, Finding: "no overlay root: " + why}
		}
	}
	// The monitor half of the decision. An explicit overlay-block is passed to
	// the runtime whatever the monitor, so only the default is skipped here.
	hv := ""
	if agent != nil {
		hv = agent.Hypervisor
	}
	if ok, why := overlayMonitorFor(rt, env.String("HYPERVISOR", hv)); !ok && why != "" && mode != runtime.RootfsModeOverlayBlock {
		return check{Name: "rootfs", State: stateInfo, Finding: "no overlay root: " + why}
	}
	o := overlayRootFor(rt)
	switch {
	case o.Available && mode == runtime.RootfsModeVirtiofs:
		return check{Name: "rootfs", State: stateInfo,
			Finding: "overlay root available, and BRIG_ROOTFS_MODE=virtiofs keeps the runtime's own root"}
	case o.Available:
		return check{Name: "rootfs", State: statePass, Finding: "overlay root available"}
	case mode == runtime.RootfsModeOverlayBlock:
		return check{Name: "rootfs", State: stateFail,
			Finding: "overlay root not available, and BRIG_ROOTFS_MODE=overlay-block asks for it: " + o.Why,
			Fix:     "fix the above, or unset BRIG_ROOTFS_MODE to boot on the runtime's own root"}
	}
	return check{Name: "rootfs", State: stateInfo, Finding: "overlay root not available: " + o.Why}
}

// bundleCheck reports a brig inside a runtime bundle's tree that was started
// without the launcher. There is no line on any other host, and it leaves the
// exit status alone, as doctor's other host findings do.
func bundleCheck() (check, bool) {
	exe, err := doctorExecutable()
	if err != nil {
		return check{}, false
	}
	env, missing := runtime.MissingBundleEnv(exe)
	if !missing {
		return check{}, false
	}
	return check{Name: "bundle", State: stateFail,
		Finding: env.Missing() + ", so brig will not find the bundle's CNI plugins or boot assets",
		Fix:     fmt.Sprintf("run brig from %s: %s, or load the environment: . %s", env.Launchers, env.Fix(), env.File),
	}, true
}

// bootCheck reports whether the kernel and initrd an unmodified image boots on
// are already downloaded. Not reached without a runtime, since the runtime is
// what would boot them. A missing bundle is diagnostic, not a gate: a first run
// downloads it, so this names the directory and how to fill it rather than
// failing the exit status over a file that is one boot away from being there.
//
// The directory is the one a run would boot from: rt is asked where its assets
// live the same way the boot path asks it, so a hull that keeps them under its
// store is checked there and not at a path brig compiled in (#314).
func bootCheck(rt runtime.Runtime) check {
	if rt == nil {
		return notReached("boot")
	}
	dir, present, explicit, err := runtime.BootAssetsDir(rt)
	if err != nil {
		return check{Name: "boot", State: stateFail, Finding: "cannot locate the boot assets: " + err.Error(),
			Fix: "set BRIG_BOOT_ASSETS to a directory holding the kernel and initrd"}
	}
	if present {
		return check{Name: "boot", State: statePass, Finding: "assets present at " + dir}
	}
	if explicit {
		// A run does not download into a directory the user chose.
		kernel, initrd := runtime.BootAssetNames()
		return check{Name: "boot", State: stateFail, Finding: "assets missing at " + dir,
			Fix: fmt.Sprintf("put %s and %s in %s, or unset BRIG_BOOT_ASSETS so brig fetches them", kernel, initrd, dir)}
	}
	return check{Name: "boot", State: stateFail, Finding: "assets missing at " + dir,
		Fix: "run any agent once to fetch them, or set BRIG_BOOT_ASSETS to a directory that has them"}
}

// verifyCheck names the signature tooling and the mode it runs under. It reads
// the mode the way a run of the agent does, per-agent first and through the
// same strict parser, so a typo in it is named here rather than swallowed, and
// BRIG_<AGENT>_VERIFY=require is not reported as warn. The row quotes the
// variable the mode came from. Diagnostic throughout: doctor boots nothing, so
// even require-with-no-cosign -- which would refuse every real boot -- is
// reported for the reader to act on rather than made this command's exit code.
func verifyCheck(agent string, policy verify.Policy) check {
	mode, from, err := wrap.HostVerifyMode(agent)
	if err != nil {
		return check{Name: "verify", State: stateFail, Finding: err.Error(),
			Fix: "set " + from + " to off, warn or require"}
	}
	switch path, ok := policy.Tooling(); {
	case ok:
		return check{Name: "verify", State: statePass,
			Finding: fmt.Sprintf("cosign at %s, %s=%s", path, from, mode)}
	case mode == verify.Require:
		return check{Name: "verify", State: stateFail,
			Finding: fmt.Sprintf("%s, %s=%s", policy.CosignMissing(), from, mode),
			Fix:     "supply cosign, or set " + from + "=warn"}
	default:
		return check{Name: "verify", State: statePass,
			Finding: fmt.Sprintf("%s, %s=%s (images boot unchecked)",
				policy.CosignMissing(), from, mode)}
	}
}

// trustCheck names the image trust policy when the host replaced the shipped
// one. Only then: on a host that sets nothing the row says the same thing
// every time, and readers learn to skip a line like that. Informational, since
// a replaced policy is the host owner's choice. It still gets its own row with
// all three settings, because an image check that says ok means ok against
// this policy, and an identity regexp that matches every certificate passes
// everything.
func trustCheck(policy verify.Policy) check {
	return check{Name: "trust", State: stateInfo,
		Finding: fmt.Sprintf("image trust policy replaced: registry %s, identity %s, issuer %s",
			policy.Registry, policy.Identity, policy.Issuer)}
}

// profilesCheck reports how many profiles loaded and from where, and names any
// file that would not parse. It reads the error profile.Load already collected
// -- load reports a bad file and carries on -- so a typo in a profile you are
// not using is diagnostic here rather than a gate: brig still runs the profiles
// that did load.
func profilesCheck(loadErr error) check {
	names := profile.Names()
	custom := 0
	for _, n := range names {
		if profile.IsCustom(n) {
			custom++
		}
	}
	finding := fmt.Sprintf("%d built in, %d in %s", len(names)-custom, custom, profile.Dir())
	if loadErr != nil {
		return check{Name: "profiles", State: stateFail,
			Finding: finding + "; " + oneLine(loadErr.Error()),
			Fix:     "fix or remove the profile file(s) named above"}
	}
	return check{Name: "profiles", State: statePass, Finding: finding}
}

// secretsCheck opens brig's secret store and closes it again, never reading a
// value. A platform with no store at all is informational -- brig runs without
// one -- but a store that is there and will not open is a credential failure
// this run would hit too, so it gates the exit status on the credentials code
// (6), through the same class a run's own store failure joins.
func secretsCheck() check {
	store, err := openStore()
	if err != nil {
		if errors.Is(err, secret.ErrUnsupported) {
			return check{Name: "secrets", State: stateInfo, Finding: "no secret store on this platform"}
		}
		return check{Name: "secrets", State: stateFail,
			Finding: "the secret store could not be opened: " + oneLine(err.Error()),
			Fix:     "unlock your keychain, or check that brig can reach it",
			err:     &creds.StoreUnavailableError{Cause: err}}
	}
	if c, ok := store.(io.Closer); ok {
		_ = c.Close()
	}
	return check{Name: "secrets", State: statePass, Finding: store.Kind() + " reachable"}
}

// brigdCheck reports on the optional daemon: whether its socket is there, that
// it is the invoking user's alone, and whether a daemon is holding the lock.
// Informational when the socket is absent -- brigd is optional and brig runs
// without it -- so this never gates the exit status; the one thing it will call
// out is a socket whose mode is wider than 0600, which is a lifecycle-control
// channel left readable by others.
func brigdCheck() check {
	socket, _ := brigsock.Default()
	info, err := os.Stat(socket)
	if err != nil {
		return check{Name: "brigd", State: stateInfo, Finding: "not running (no socket at " + socket + ")"}
	}
	finding := "socket at " + socket
	running, pid := brigdHolder(socket)
	if running {
		if pid != "" {
			finding += " (daemon pid " + pid + ")"
		} else {
			finding += " (a daemon holds the lock)"
		}
	} else {
		finding += " (no daemon holds the lock)"
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		return check{Name: "brigd", State: stateFail,
			Finding: fmt.Sprintf("%s, mode %04o", finding, mode),
			Fix:     fmt.Sprintf("chmod 600 %s -- it carries lifecycle control over sandboxes holding live credentials", socket)}
	}
	if !running {
		return check{Name: "brigd", State: statePass, Finding: finding}
	}
	// A daemon that is up is asked which build it is. One left running across
	// an upgrade serves the old code with no other sign, so a build other than
	// this brig's is the failure, and the fix is a restart.
	theirs, err := askBrigdBuild(socket)
	if err != nil {
		return check{Name: "brigd", State: statePass,
			Finding: fmt.Sprintf("%s, did not answer a version request: %v", finding, err)}
	}
	finding += ", build " + buildLabel(theirs)
	if mine := buildinfo.Read(); !sameBuild(theirs, mine) {
		return check{Name: "brigd", State: stateFail, Finding: finding,
			Fix: fmt.Sprintf("restart brigd -- it is %s and this brig is %s", buildLabel(theirs), buildLabel(mine))}
	}
	return check{Name: "brigd", State: statePass, Finding: finding}
}

// sameBuild is whether two builds are the same code. The commit and the
// modified flag are compared only when both builds name a commit: a binary
// installed with `go install` names none, and restarting brigd would not give
// it one.
func sameBuild(a, b buildinfo.Info) bool {
	if a.Version != b.Version {
		return false
	}
	if a.Commit == "" || b.Commit == "" {
		return true
	}
	return a.Commit == b.Commit && a.Modified == b.Modified
}

// buildLabel is a build as the brigd row names one: the version, and the
// short commit when there is one, marked modified when the version does not
// already end in +dirty.
func buildLabel(b buildinfo.Info) string {
	if b.Commit == "" {
		return b.Version
	}
	commit := buildinfo.ShortCommit(b.Commit)
	if b.Modified && !strings.HasSuffix(b.Version, "+dirty") {
		commit += ", modified"
	}
	return fmt.Sprintf("%s (%s)", b.Version, commit)
}

// brigdHolder reports whether a daemon holds the lock on the socket, and the
// pid recorded beside it. It reads the pid from the sidecar lock file and tests
// the flock non-blocking: if the lock cannot be taken, a daemon has it; if it
// can, it is released at once and nothing did. The probe is read-only about the
// daemon -- taking and dropping a lock nobody holds changes nothing.
func brigdHolder(socket string) (running bool, pid string) {
	lockPath := socket + ".lock"
	if b, err := os.ReadFile(lockPath); err == nil {
		pid = strings.TrimSpace(string(b))
	}
	f, err := os.OpenFile(lockPath, os.O_RDWR, 0)
	if err != nil {
		// No lock file, or one this user cannot open: nothing to be certain of,
		// so claim nothing.
		return false, pid
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return true, pid
	}
	_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return false, pid
}

// imageCheck resolves the named agent's image against the trust policy and
// reports the digest it booted. Skipped with a hint when no agent was named --
// brig doctor checks the host and the runtime for everyone, and one agent's
// image only when asked. Not reached without a runtime, which is what would boot
// the image. Diagnostic: a check that reaches a registry and a signature is not
// one to hang an exit code on, so a mismatch prints !! and its fix and leaves
// the status alone.
func imageCheck(agent *profile.Profile, runtimeOK bool, policy verify.Policy) check {
	if agent == nil {
		return check{Name: "image", State: stateInfo,
			Finding: "pass an agent to check its image: brig doctor claude"}
	}
	if !runtimeOK {
		return notReached("image")
	}
	if agent.Image == "" {
		return check{Name: "image", State: stateInfo,
			Finding: fmt.Sprintf("no image is published for %s -- build it yourself and pass --image", agent.Name)}
	}
	// No local digest: doctor has no runtime store to compare against here, and
	// the question it asks is what the registry serves for this reference, not
	// what a boot on this host already holds.
	res := policy.Verify(agent.Image, "")
	switch res.Outcome {
	case verify.Verified:
		return check{Name: "image", State: statePass,
			Finding: fmt.Sprintf("%s resolves to %s", agent.Image, res.Digest)}
	case verify.Failed, verify.Mismatch:
		return check{Name: "image", State: stateFail, Finding: oneLine(res.Message()),
			Fix: "check the image reference and your BRIG_VERIFY settings"}
	default:
		// NotOurs, NoTooling, Unresolved: nothing brig can positively verify --
		// a bring-your-own image, no cosign, or a registry it could not reach --
		// which is not a failure of the host, so it is reported rather than
		// flagged.
		return check{Name: "image", State: stateInfo, Finding: oneLine(res.Message())}
	}
}

// notReached is a check a failed prerequisite kept from running. It says so in
// those words rather than in the words of the layer it would have called, which
// is the misdiagnosis doctor is here to replace.
func notReached(name string) check {
	return check{Name: name, State: stateInfo, Finding: "not reached"}
}

// oneLine flattens a multi-line message onto one, so a check that borrows an
// error built for a paragraph -- the profile loader's list of bad files, a
// store failure -- still renders as the one line per check the report is.
func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// renderDoctor writes the report as aligned text: the state, the name, then the
// finding, with a failed check's fix on the next line, indented under it.
func renderDoctor(w io.Writer, checks []check) {
	for _, c := range checks {
		fmt.Fprintf(w, "  %-2s  %-8s  %s\n", c.State, c.Name, c.Finding)
		if c.State == stateFail && c.Fix != "" {
			fmt.Fprintf(w, "          %s\n", c.Fix)
		}
	}
}
