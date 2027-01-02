package runtime

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

// VM reads `hull inspect`. The memory and vCPU count come from the VMM's own
// command line, which is what the VM booted with.
func (h *hull) VM(ctx context.Context, name string) (VM, error) {
	out, err := inspectOutput(ctx, h.bin, "inspect", name)
	if err != nil {
		return VM{}, err
	}
	var doc struct {
		PID       int       `json:"pid"`
		Status    string    `json:"status"`
		Paused    bool      `json:"paused"`
		StartTime time.Time `json:"startTime"`
		LogFile   string    `json:"logFile"`
		CmdLine   []string  `json:"cmdLine"`
		Backend   string    `json:"backend"`
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		return VM{}, fmt.Errorf("%s inspect %s: %w", h.bin, name, err)
	}
	// hull keeps the status of a paused instance at running, and says that it
	// is paused beside it. A hull with no pause has no such field.
	if doc.Paused {
		doc.Status = "paused"
	}
	mem, cpus := vmSize(doc.CmdLine)
	return VM{
		PID:     doc.PID,
		MemMiB:  mem,
		CPUs:    cpus,
		Backend: doc.Backend,
		Status:  doc.Status,
		Started: doc.StartTime,
		LogFile: doc.LogFile,
	}, nil
}

// GatewayFiles names the files of the network gateway that serves one
// sandbox alone.
type GatewayFiles struct {
	// hull runs such a gateway for every isolated sandbox, so missing files
	// are a fault. The runtime cannot tell from the name alone whether the
	// sandbox is isolated: the caller checks its network posture first.
	Log, PID string
	// Owns reports whether pid is this gateway. A gateway that died gives
	// its pid back, and a live process at the recorded pid may be any
	// other; the runtime tells its own by the command line.
	Owns func(pid int) bool
}

// GatewayFiler is implemented by a runtime that can name those files.
type GatewayFiler interface {
	GatewayFiles(name string) (GatewayFiles, error)
}

// GatewayFiles: every isolated hull sandbox has a gateway of its own.
func (h *hull) GatewayFiles(name string) (GatewayFiles, error) {
	sock, err := isolatedSocket(name)
	if err != nil {
		return GatewayFiles{}, err
	}
	return GatewayFiles{
		Log:  gatewayLogPath(sock),
		PID:  gatewayPIDPath(sock),
		Owns: func(pid int) bool { return ownsGateway(pid, sock) },
	}, nil
}

func inspectOutput(ctx context.Context, bin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = agentCallWaitDelay
	cmd.Env = mergeEnv(telemetryEnv(false))
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		if said := strings.TrimSpace(errb.String()); said != "" {
			return nil, fmt.Errorf("%s %s: %w: %s", bin, strings.Join(args, " "), err, firstLines(said, 3))
		}
		return nil, fmt.Errorf("%s %s: %w", bin, strings.Join(args, " "), err)
	}
	return out.Bytes(), nil
}

// vmSize reads the memory in MiB and the vCPU count from a monitor's command
// line, 0 for a figure it does not carry. Each monitor spells them its own
// way:
//
//	hvi               --mem-mib 2048 --cpus 2
//	vz-runner         --mem 2048 --cpus 2
//	qemu              -m 2048M | -m size=2G   -smp 2 | -smp cpus=2,sockets=1
//	cloud-hypervisor  --memory size=2048M     --cpus boot=2,max=4
//
// A flag may also be written --flag=value.
func vmSize(argv []string) (memMiB, cpus int) {
	for i, a := range argv {
		flag, v, inline := strings.Cut(a, "=")
		if !inline {
			if i+1 >= len(argv) {
				continue
			}
			v = argv[i+1]
		}
		switch flag {
		case "--mem-mib", "--mem":
			if n, err := strconv.Atoi(v); err == nil && memMiB == 0 {
				memMiB = n
			}
		case "-m":
			if n := sizeMiB(strings.TrimPrefix(firstField(v, "size"), "size="), 1<<20); memMiB == 0 {
				memMiB = n
			}
		case "--memory":
			if n := sizeMiB(strings.TrimPrefix(firstField(v, "size"), "size="), 1); memMiB == 0 {
				memMiB = n
			}
		case "--cpus", "-smp":
			if n := countField(v); cpus == 0 {
				cpus = n
			}
		}
	}
	return memMiB, cpus
}

// firstField returns the key=value part of a comma list whose key is key, or
// the first part when none is keyed.
func firstField(v, key string) string {
	parts := strings.Split(v, ",")
	for _, p := range parts {
		if strings.HasPrefix(p, key+"=") {
			return p
		}
	}
	return parts[0]
}

// countField reads a vCPU count: a bare number, or the cpus= or boot= part
// of a comma list.
func countField(v string) int {
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		return n
	}
	for _, p := range strings.Split(v, ",") {
		for _, key := range []string{"cpus=", "boot="} {
			if after, ok := strings.CutPrefix(p, key); ok {
				if n, err := strconv.Atoi(after); err == nil && n > 0 {
					return n
				}
			}
		}
	}
	return 0
}

// sizeMiB reads a size with an optional K, M or G suffix, in MiB. A bare
// number is in unit bytes: qemu's -m counts MiB, cloud-hypervisor's bytes.
func sizeMiB(v string, unit int64) int {
	mult := unit
	switch {
	case strings.HasSuffix(v, "G"), strings.HasSuffix(v, "g"):
		mult, v = 1<<30, v[:len(v)-1]
	case strings.HasSuffix(v, "M"), strings.HasSuffix(v, "m"):
		mult, v = 1<<20, v[:len(v)-1]
	case strings.HasSuffix(v, "K"), strings.HasSuffix(v, "k"):
		mult, v = 1<<10, v[:len(v)-1]
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return int(n * mult >> 20)
}
