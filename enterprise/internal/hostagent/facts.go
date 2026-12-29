// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bufio"
	"bytes"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/internal/buildinfo"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
)

// factReaders are where the host facts come from; the tests replace them.
type factReaders struct {
	version  string
	os, arch string
	cpus     int
	// memory is the physical memory in bytes, and osVersion the platform's
	// release string; each is 0 or "" when it cannot be read.
	memory    func() uint64
	osVersion func() string
	// runtimeVersion is what the runtime binary at bin prints for --version.
	runtimeVersion func(bin string) (string, error)
}

func hostFactReaders() factReaders {
	return factReaders{
		version:        buildinfo.Read().Version,
		os:             runtime.GOOS,
		arch:           runtime.GOARCH,
		cpus:           runtime.NumCPU(),
		memory:         physicalMemory,
		osVersion:      osVersion,
		runtimeVersion: brigruntime.Version,
	}
}

// read gathers the facts of this host and of rt, the runtime the agent found,
// or nil. What cannot be read is left out.
func (f factReaders) read(rt sandboxRuntime) controlroom.HostFacts {
	facts := controlroom.HostFacts{
		BrigVersion: f.version,
		OS:          f.os,
		Arch:        f.arch,
		CPUs:        f.cpus,
		MemoryMB:    f.memory() >> 20,
	}
	if v := f.osVersion(); utf8.ValidString(v) {
		facts.OSVersion = v
	}
	named, ok := rt.(interface {
		Kind() string
		Bin() string
	})
	if !ok {
		return facts
	}
	facts.Runtime = &controlroom.HostRuntime{Kind: named.Kind()}
	// Only an absolute path is run: a relative one would be looked up from
	// wherever the agent happens to stand. Only the version word is sent,
	// never the rest of the output.
	if bin := named.Bin(); filepath.IsAbs(bin) {
		if out, err := f.runtimeVersion(bin); err == nil {
			facts.Runtime.Version = brigruntime.VersionToken(out)
		}
	}
	return facts
}

// memTotal is the MemTotal of a /proc/meminfo, in bytes, or 0.
func memTotal(meminfo []byte) uint64 {
	sc := bufio.NewScanner(bytes.NewReader(meminfo))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 3 && f[0] == "MemTotal:" && f[2] == "kB" {
			kb, err := strconv.ParseUint(f[1], 10, 54)
			if err != nil {
				return 0
			}
			return kb << 10
		}
	}
	return 0
}

// prettyName is the PRETTY_NAME of an os-release file, or "".
func prettyName(osRelease []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(osRelease))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "PRETTY_NAME="); ok {
			return strings.TrimSpace(strings.Trim(v, `"'`))
		}
	}
	return ""
}
