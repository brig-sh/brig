// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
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

// versionRefresh is the longest the runtime's version is kept before its
// binary is asked again, when the file has not changed.
const versionRefresh = time.Hour

// versionRetry is how long after a failed probe the binary is asked again. The
// wait doubles with each failure that follows, up to versionRefresh.
const versionRetry = time.Minute

// maxOSVersion is the most characters of a release string that are sent, and
// the most a version word may have to be sent at all.
const maxOSVersion = 64

// runtimeBinary is what tells one runtime binary from another without running
// it.
type runtimeBinary struct {
	path        string
	size, mtime int64
}

// hostFacts holds the facts of a host and of its runtime. Asking the runtime
// for its version starts a process, which can take seconds or wedge, so
// refresh does that away from the agent's loop, and read, which the loop
// calls, only takes what refresh left.
type hostFacts struct {
	readers factReaders
	rt      sandboxRuntime // the runtime the agent found, or nil

	mu      sync.Mutex
	version string        // the runtime's version, or "" when none was read
	asked   runtimeBinary // the binary last asked
	askedAt time.Time     // when; zero before the first time
	retry   time.Duration // the wait after a failed probe, or 0 after one that answered
}

// binary is the runtime's binary when it may be run. Only an absolute path is:
// a relative one would be looked up from wherever the agent happens to stand.
func (h *hostFacts) binary() (string, bool) {
	named, ok := h.rt.(interface{ Bin() string })
	if !ok || !filepath.IsAbs(named.Bin()) {
		return "", false
	}
	return named.Bin(), true
}

// refresh asks the runtime for its version when it was never asked, when
// versionRefresh has passed, or when the binary's path, size or modification
// time changed. A probe that fails leaves the version of an unchanged binary as
// it was, and is tried again sooner, from versionRetry on. It waits for the
// answer.
func (h *hostFacts) refresh(now time.Time) {
	bin, ok := h.binary()
	if !ok {
		return
	}
	seen := runtimeBinary{path: bin}
	// A binary that cannot be read is asked all the same, and does not answer.
	if fi, err := os.Stat(bin); err == nil {
		seen.size, seen.mtime = fi.Size(), fi.ModTime().UnixNano()
	}
	h.mu.Lock()
	wait := versionRefresh
	if h.retry > 0 {
		wait = h.retry
	}
	if !h.askedAt.IsZero() && seen == h.asked && now.Sub(h.askedAt) < wait {
		h.mu.Unlock()
		return
	}
	if seen != h.asked {
		h.version, h.retry = "", 0 // they were another binary's
	}
	h.asked, h.askedAt = seen, now
	h.mu.Unlock()
	out, err := h.readers.runtimeVersion(bin)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		// A loaded host can time a probe out, which says nothing new about
		// the binary.
		h.retry = min(max(2*h.retry, versionRetry), versionRefresh)
		return
	}
	// Only the version word is kept, never the rest of the output.
	h.version, h.retry = brigruntime.VersionToken(out), 0
}

// watch refreshes at once and then each interval, until ctx ends.
func (h *hostFacts) watch(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		h.refresh(time.Now())
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// read gathers the facts of this host and of its runtime. It starts no
// process. What cannot be read is left out.
func (h *hostFacts) read() controlroom.HostFacts {
	f := h.readers
	facts := controlroom.HostFacts{
		BrigVersion: boundVersion(f.version),
		OS:          f.os,
		Arch:        f.arch,
		CPUs:        f.cpus,
		MemoryMB:    f.memory() >> 20,
		OSVersion:   cleanOSVersion(f.osVersion()),
	}
	named, ok := h.rt.(interface{ Kind() string })
	if !ok {
		return facts
	}
	facts.Runtime = &controlroom.HostRuntime{Kind: named.Kind()}
	h.mu.Lock()
	facts.Runtime.Version = boundVersion(h.version)
	h.mu.Unlock()
	return facts
}

// cleanOSVersion bounds a release string, which on Linux is text an
// administrator can edit: its first line, printable characters only, and at
// most maxOSVersion of them. One that is not UTF-8 is left out.
func cleanOSVersion(v string) string {
	if !utf8.ValidString(v) {
		return ""
	}
	if i := strings.IndexAny(v, "\r\n\u2028\u2029"); i >= 0 {
		v = v[:i]
	}
	v = strings.TrimSpace(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, v))
	if r := []rune(v); len(r) > maxOSVersion {
		v = strings.TrimSpace(string(r[:maxOSVersion]))
	}
	return v
}

// boundVersion is v when it can be sent as a version, and "" otherwise. A
// version word is what a binary says of itself, a runtime wrapper included,
// so it is held to the rule of a release string: UTF-8, printable characters
// only, at most maxOSVersion of them. One that breaks it is dropped whole,
// since part of a version names another one.
func boundVersion(v string) string {
	if !utf8.ValidString(v) || utf8.RuneCountInString(v) > maxOSVersion ||
		strings.ContainsFunc(v, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return ""
	}
	return v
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

// osReleasePaths are where os-release(5) has the file, in the order it is
// looked for.
var osReleasePaths = []string{"/etc/os-release", "/usr/lib/os-release"}

// releaseName is the PRETTY_NAME of the first of paths that can be read and
// has one, or "".
func releaseName(paths []string) string {
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if name := prettyName(b); name != "" {
			return name
		}
	}
	return ""
}
