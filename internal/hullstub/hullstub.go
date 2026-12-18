// Package hullstub turns a test's stub script into a stub of the macOS hull.
//
// It is a test helper like internal/ttytest: nothing outside a test uses it.
// On a Linux host brig drives a hull as the macOS one only when its --version
// says it was built for darwin, and a stub that answers nothing is the Linux
// hull. Tests that check the macOS paths run on Linux CI, so their stubs say
// darwin, and they say it here once: a copy per package would be a copy to
// miss when hull's --version moves. script/smoke.sh's stub, in bash, keeps
// its own.
package hullstub

import "strings"

// MacOS is script with a --version answer of the macOS hull inserted after
// its shebang line. The version carries no release number, so what brig reads
// from it is what it read from a stub that answered nothing.
func MacOS(script string) string {
	shebang, rest, _ := strings.Cut(script, "\n")
	return shebang + "\n[ \"$1\" = --version ] && { echo 'hull dev (go1.26.4, darwin/arm64)'; exit 0; }\n" + rest
}

// MacOSProcess is MacOS for a hull that runs process sandboxes: its `version
// --json` says run.isolation, and its `inspect <name>` prints the record of a
// process instance under Seatbelt. STUB_ISOLATION changes the isolation the
// record names (process by default), and STUB_INSTANCE_DIR the directory its
// log file is in (/tmp by default), whose home and tmp brig reads.
func MacOSProcess(script string) string {
	shebang, rest, _ := strings.Cut(MacOS(script), "\n")
	return shebang + "\n" + macOSProcessAnswers + rest
}

// macOSProcessAnswers are the two answers MacOSProcess adds ahead of the
// script's own.
const macOSProcessAnswers = `[ "$1" = version ] && [ "$2" = --json ] && { echo '{"version":"v0.4.0","capabilities":{"gateway":{"api":true,"egressDefault":true,"divert":true,"divertLinkLocal":true},"run":{"hostname":true,"isolation":true}}}'; exit 0; }
[ "$1" = inspect ] && [ -n "$2" ] && { printf '{"id":"%s","isolation":"%s","logFile":"%s/log","boundary":{"type":"process","sharedKernel":true,"mechanism":"a host process under Seatbelt (sandbox-exec)"}}\n' "$2" "${STUB_ISOLATION:-process}" "${STUB_INSTANCE_DIR:-/tmp}"; exit 0; }
`

// Caps is what MacOSProcessWith's hull says its process sandbox does, beyond
// what MacOSProcess's says, under run in `version --json`. Init adds
// processInit and processIdle, which hull reports together, and Proxy adds
// processProxy. processUserns is a key of hull on Linux, and a macOS stub
// never prints it.
// Inspect is JSON members spliced into the inspect record, such as
// `"init":"hull","proxyAddr":"127.0.0.1:5000"`, and empty for none.
type Caps struct {
	Init, Proxy bool
	Inspect     string
}

// MacOSProcessWith is MacOSProcess for a hull that also says c: its version
// report carries the keys c sets, and its inspect record c.Inspect's
// members. STUB_ISOLATION and STUB_INSTANCE_DIR work as they do there.
// MacOSProcess is unchanged, so a stub that does not ask for the init still
// stands for a hull without one.
func MacOSProcessWith(script string, c Caps) string {
	run := `"hostname":true,"isolation":true`
	for _, k := range []struct {
		on   bool
		name string
	}{{c.Init, "processInit"}, {c.Init, "processIdle"}, {c.Proxy, "processProxy"}} {
		if k.on {
			run += `,"` + k.name + `":true`
		}
	}
	extra := ""
	if c.Inspect != "" {
		extra = "," + c.Inspect
	}
	answers := `[ "$1" = version ] && [ "$2" = --json ] && { echo '{"version":"v0.4.0","capabilities":{"gateway":{"api":true,"egressDefault":true,"divert":true,"divertLinkLocal":true},"run":{` + run + `}}}'; exit 0; }
[ "$1" = inspect ] && [ -n "$2" ] && { printf '{"id":"%s","isolation":"%s","logFile":"%s/log"%s,"boundary":{"type":"process","sharedKernel":true,"mechanism":"a host process under Seatbelt (sandbox-exec)"}}\n' "$2" "${STUB_ISOLATION:-process}" "${STUB_INSTANCE_DIR:-/tmp}" '` + strings.ReplaceAll(extra, "'", `'\''`) + `'; exit 0; }
`
	shebang, rest, _ := strings.Cut(MacOS(script), "\n")
	return shebang + "\n" + answers + rest
}
