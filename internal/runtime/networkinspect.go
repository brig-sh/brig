package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Inspect exposes the VMM argv hull persisted at boot. A gateway's absence
// cannot stand in for it: an offline guest and an isolated guest whose gateway
// died both have no listening socket, and neither is a shared-network guest.
func (h *hull) SandboxNetwork(name string) (string, error) {
	out, stderr, err := inspectNetwork(h.bin, "inspect", name)
	if err != nil {
		// hull rc29 also says "instance not found" for unreadable or corrupt
		// metadata, and ps silently omits those records. Neither proves
		// absence, so an indexed legacy session must stay unknown here.
		// `brig rm` acts on the same answer anyway, through Exists: it
		// forgets the session with its record, which leaves nothing here to
		// recover. See hull.Exists.
		return "", fmt.Errorf("inspect network of %s: %w: %s", name, err, firstLines(stderr, 3))
	}
	return readInspectedNetwork(name, out, h.linux, inspectedGatewayControl)
}

// gatewayReader says which network a sandbox on the gateway with this control
// socket is on.
type gatewayReader func(name, control string) (string, error)

// readInspectedNetwork is the network in what `hull inspect` printed for name.
// gateway is asked about a sandbox that hull records on a gateway.
func readInspectedNetwork(name string, out []byte, linux bool, gateway gatewayReader) (string, error) {
	if linux {
		return linuxHullSandboxNetwork(name, out, gateway)
	}
	var state struct {
		ID      string   `json:"id"`
		Backend string   `json:"backend"`
		CmdLine []string `json:"cmdLine"`
	}
	if err := json.Unmarshal(out, &state); err != nil {
		return "", fmt.Errorf("inspect network of %s: invalid hull response: %w", name, err)
	}
	if state.ID != name || len(state.CmdLine) < 2 {
		return "", fmt.Errorf("inspect network of %s: hull returned no matching VMM configuration", name)
	}
	backend := ""
	switch filepath.Base(state.CmdLine[0]) {
	case "hvi":
		backend = "hvi"
	case "vz-runner":
		backend = "vz"
	case "qemu-system-aarch64":
		backend = "qemu"
	default:
		return "", fmt.Errorf("inspect network of %s: unrecognised VMM executable", name)
	}
	args := state.CmdLine[1:]
	unknown := fmt.Errorf("inspect network of %s: unrecognised %s network configuration", name, backend)
	if state.Backend != "" && state.Backend != backend {
		return "", unknown
	}
	kernelFlag := "--kernel"
	if backend == "qemu" {
		kernelFlag = "-kernel"
	}
	if kernel, ok := argvValue(args, kernelFlag); !ok || kernel == "" {
		return "", unknown
	}
	// Future network flags cannot be read as the absence of a NIC merely
	// because this version does not know how they attach one.
	for _, arg := range args {
		if strings.HasPrefix(arg, "--net") && arg != "--net" && arg != "--net-gateway" && arg != "--net-mac" && arg != "--net-fd" {
			return "", unknown
		}
	}
	switch backend {
	case "hvi":
		if hasArg(args, "--net-fd") || hasArg(args, "--no-net") {
			return "", unknown
		}
		sock, hasGateway := argvValue(args, "--net-gateway")
		if hasGateway {
			if sock == "" || hasArg(args, "--net") {
				return "", unknown
			}
			return inspectedGateway(name, sock, gateway)
		}
		if hasArg(args, "--net") {
			return "shared", nil
		}
		return "none", nil
	case "vz":
		if hasArg(args, "--net-fd") || hasArg(args, "--net-gateway") || hasArg(args, "--net") {
			// An inherited descriptor does not identify its gateway in argv.
			return "", unknown
		}
		if hasArg(args, "--no-net") {
			return "none", nil
		}
		return "shared", nil
	case "qemu":
		netdev, hasNetdev := argvValue(args, "-netdev")
		nic, hasNIC := argvValue(args, "-nic")
		if hasArg(args, "-net") || (hasNetdev && hasNIC) {
			return "", unknown
		}
		if hasNIC && nic == "none" {
			return "none", nil
		}
		if hasNetdev && strings.HasPrefix(netdev, "vmnet-shared,") {
			return "shared", nil
		}
		if hasNetdev && strings.HasPrefix(netdev, "stream,") && strings.Contains(","+netdev+",", ",addr.type=unix,") {
			for _, field := range strings.Split(netdev, ",") {
				if sock, ok := strings.CutPrefix(field, "addr.path="); ok {
					return inspectedGateway(name, sock, gateway)
				}
			}
		}
	}
	return "", unknown
}

// linuxHullSandboxNetwork reads the network of a sandbox on hull on Linux.
// There is no VMM command line there: urunc boots the guest, and hull inspect
// prints cmdLine empty. hull labels the container with the network its run
// attached instead, and prints the label as network, for a stopped instance
// too, and the gateway's control socket as gatewaySocket.
//
// none is offline. gateway is a hull network gateway, read from its socket
// as on macOS: the sandbox's own is isolated, any other shared. shared is
// hull's CNI bridge, which brig no longer boots on but a sandbox started
// before it moved to the gateway still has: every sandbox on it shares it. A
// container with no label, from another client or an older hull, is unknown,
// as is a gateway with no socket and anything else: neither is evidence of a
// shared network.
func linuxHullSandboxNetwork(name string, out []byte, gateway gatewayReader) (string, error) {
	var state struct {
		ID            string `json:"id"`
		Network       string `json:"network"`
		GatewaySocket string `json:"gatewaySocket"`
	}
	if err := json.Unmarshal(out, &state); err != nil {
		return "", fmt.Errorf("inspect network of %s: invalid hull response: %w", name, err)
	}
	if state.ID != name {
		return "", fmt.Errorf("inspect network of %s: hull returned another instance", name)
	}
	switch state.Network {
	case "none", "shared":
		return state.Network, nil
	case "gateway":
		if state.GatewaySocket == "" {
			return "", fmt.Errorf("inspect network of %s: hull names no socket for its gateway", name)
		}
		return gateway(name, state.GatewaySocket)
	case "":
		return "", fmt.Errorf("inspect network of %s: hull recorded no network for it", name)
	}
	return "", fmt.Errorf("inspect network of %s: unrecognised hull on Linux network %q", name, state.Network)
}

func inspectNetwork(bin string, args ...string) ([]byte, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = mergeEnv(telemetryEnv(false))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	return out, strings.TrimSpace(stderr.String()), err
}

// Duplicate flags are not a single known configuration. In particular a
// second network device must not be hidden behind the first one's isolation.
func argvValue(args []string, flag string) (string, bool) {
	value, found := "", false
	for i, arg := range args {
		if arg == flag {
			if found || i+1 == len(args) || strings.HasPrefix(args[i+1], "-") {
				return "", true
			}
			value, found = args[i+1], true
		}
	}
	return value, found
}

func hasArg(args []string, flag string) bool {
	for _, arg := range args {
		if arg == flag {
			return true
		}
	}
	return false
}
