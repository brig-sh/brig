package runtime

import (
	"os"
	goruntime "runtime"
)

// placeOS is the host ContainerdPlace answers for, a variable so a test on
// one host can ask as another.
var placeOS = goruntime.GOOS

// ContainerdPlace is where a runtime of kind keeps its sandboxes in
// containerd: the namespace, and the address when one is set. It is "" for a
// runtime with no such place, docker and hull on macOS.
//
// hull on Linux and nerdctl read CONTAINERD_NAMESPACE and CONTAINERD_ADDRESS
// themselves; brig passes neither. A brig run without the bundle launcher's
// environment therefore lists the default namespace, which holds none of the
// sandboxes the launcher's runs booted. A listing from one place says nothing
// about the sandboxes of another, so `brig ls` records the place with each
// session and prunes only those of the place it listed.
func ContainerdPlace(kind string) string {
	switch {
	case kind == "nerdctl":
	case kind == "hull" && placeOS == "linux":
	default:
		return ""
	}
	place := os.Getenv("CONTAINERD_NAMESPACE")
	if place == "" {
		place = "default"
	}
	if addr := os.Getenv("CONTAINERD_ADDRESS"); addr != "" {
		place += " at " + addr
	}
	return place
}
