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
	if h.linux {
		return linuxHullSandboxNetwork(name, out)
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
		gateway, hasGateway := argvValue(args, "--net-gateway")
		if hasGateway {
			if gateway == "" || hasArg(args, "--net") {
				return "", unknown
			}
			return inspectedGateway(name, gateway)
		}
		if hasArg(args, "--net") {
			return "shared", nil
		}
		return "none", nil
	case "vz":
		if hasArg(args, "--net-gateway") || hasArg(args, "--net") {
			return "", unknown
		}
		if hasArg(args, "--net-fd") {
			if hasArg(args, "--no-net") {
				return "", unknown
			}
			return inspectedVzGateway(name)
		}
		if hasArg(args, "--no-net") {
			return "none", nil
		}
		// Neither flag is Apple NAT, which vz-runner attached before hull
		// networked vz through the gateway alone. Every sandbox on it
		// shares vmnet.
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
					return inspectedGateway(name, sock)
				}
			}
		}
	}
	return "", unknown
}

// inspectedVzGateway reads the network of a vz guest on a hull network
// gateway. hull joins the gateway itself and hands vz-runner the datagram
// socket as --net-fd 3, so the VMM's argv names a descriptor and no socket,
// and hull inspect records no gateway on macOS. What is left is brig's own
// bookkeeping, which is written only for a gateway brig asked hull to join:
// an address on the shared network, or a network of the sandbox's own. Both
// are kept until `brig rm`.
//
// Exactly one of them decides it. The shared address alone is shared. The
// network alone is isolated, confirmed as hvi's is, by the spec its gateway
// recorded. Both, from a sandbox that moved between postures, or neither,
// from a gateway brig did not start, is unknown: neither is evidence of a
// shared network.
func inspectedVzGateway(name string) (string, error) {
	_, isolated := lookupSandboxNet(name)
	shared := false
	if alloc, err := sharedIPs(); err == nil {
		_, shared = alloc.lookup(name)
	}
	switch {
	case shared && !isolated:
		return "shared", nil
	case isolated && !shared:
		control, err := isolatedSocket(name)
		if err != nil {
			return "", fmt.Errorf("inspect network of %s: %w", name, err)
		}
		return inspectedGatewayControl(name, control)
	}
	return "", fmt.Errorf("inspect network of %s: vz joined a gateway through an inherited descriptor, "+
		"and brig holds no single record of which one", name)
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
func linuxHullSandboxNetwork(name string, out []byte) (string, error) {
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
		return inspectedGatewayControl(name, state.GatewaySocket)
	case "":
		return "", fmt.Errorf("inspect network of %s: hull recorded no network for it", name)
	}
	return "", fmt.Errorf("inspect network of %s: unrecognised hull on Linux network %q", name, state.Network)
}

// nerdctl's Docker-compatible inspect records NetworkMode from its persisted
// networks label, so it remains available after stop. Interface addresses do
// not: NetworkSettings can be empty for a stopped container.
func (n *nerdctl) SandboxNetwork(name string) (string, error) {
	out, stderr, err := inspectNetwork(n.bin, "inspect", "--format", "{{json .}}", name)
	if err != nil {
		// An inspect failure alone is not evidence of absence. List has an
		// unambiguous all-containers form on this runtime, unlike hull.
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if exists, listErr := n.exists(ctx, name); listErr == nil && !exists {
			return "", nil
		}
		return "", fmt.Errorf("inspect network of %s: %w: %s", name, err, firstLines(stderr, 3))
	}
	var state struct {
		HostConfig      struct{ NetworkMode, Runtime string }
		Config          struct{ Labels map[string]string }
		NetworkSettings struct{ Networks map[string]json.RawMessage }
	}
	if err := json.Unmarshal(out, &state); err != nil {
		return "", fmt.Errorf("inspect network of %s: invalid container response: %w", name, err)
	}
	mode := state.HostConfig.NetworkMode
	persistedMode := false
	if raw, ok := state.Config.Labels["nerdctl/networks"]; ok {
		var networks []string
		if err := json.Unmarshal([]byte(raw), &networks); err != nil || len(networks) != 1 || networks[0] != mode {
			return "", fmt.Errorf("inspect network of %s: ambiguous container network attachments", name)
		}
		persistedMode = true
	}
	// nerdctl reports interfaces in the container's network namespace,
	// including the addressless TAP urunc wires to its one CNI interface.
	// That pair is one attachment. Require its persisted label and exact
	// runtime/interface shape so an unexpected second network stays unknown.
	if persistedMode && mode != "none" && state.HostConfig.Runtime == "io.containerd.urunc.v2" &&
		len(state.NetworkSettings.Networks) == 2 && addresslessUruncTAP(state.NetworkSettings.Networks["unknown-tap0_urunc"]) {
		delete(state.NetworkSettings.Networks, "unknown-tap0_urunc")
	}
	if len(state.NetworkSettings.Networks) > 1 {
		return "", fmt.Errorf("inspect network of %s: multiple container network attachments", name)
	}
	for network := range state.NetworkSettings.Networks {
		// nerdctl can name the guest-facing interface unknown-eth0. Only
		// the unambiguous persisted attachment can identify that network;
		// the placeholder alone is not evidence of any posture.
		if persistedMode && mode != "none" && network == "unknown-eth0" {
			continue
		}
		if network != mode && !(mode == "default" && network == "bridge") {
			return "", fmt.Errorf("inspect network of %s: container network configuration disagrees with its attachment", name)
		}
	}
	switch mode {
	case "none":
		return "none", nil
	case "bridge", "default":
		return "shared", nil
	case sandboxNetwork(name):
		return "isolated", nil
	default:
		return "", fmt.Errorf("inspect network of %s: unrecognised container network mode %q", name, mode)
	}
}

func addresslessUruncTAP(raw json.RawMessage) bool {
	var tap struct {
		IPAddress, GlobalIPv6Address     *string
		IPPrefixLen, GlobalIPv6PrefixLen *int
	}
	// Missing fields are not evidence of an addressless interface. A null,
	// truncated or differently shaped inspect response must still fail closed.
	if err := json.Unmarshal(raw, &tap); err != nil {
		return false
	}
	return tap.IPAddress != nil && *tap.IPAddress == "" &&
		tap.GlobalIPv6Address != nil && *tap.GlobalIPv6Address == "" &&
		tap.IPPrefixLen != nil && *tap.IPPrefixLen == 0 &&
		tap.GlobalIPv6PrefixLen != nil && *tap.GlobalIPv6PrefixLen == 0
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
