// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/controlroom"
)

// factsRuntime is a runtime that says its kind and binary, as brig's do.
type factsRuntime struct {
	sandboxRuntime
	kind, bin string
}

func (r factsRuntime) Kind() string { return r.kind }
func (r factsRuntime) Bin() string  { return r.bin }

func fakeFactReaders(goos, arch, release, versionLine string) factReaders {
	return factReaders{
		version: "v1.2.3", os: goos, arch: arch, cpus: 8,
		memory:         func() uint64 { return 16 << 30 },
		osVersion:      func() string { return release },
		runtimeVersion: func(string) (string, error) { return versionLine, nil },
		ttySignals:     func(string) (bool, error) { return false, nil },
	}
}

func encodeFacts(t *testing.T, f factReaders, rt sandboxRuntime) string {
	t.Helper()
	h := &hostFacts{readers: f, rt: rt}
	h.refresh(time.Now())
	b, err := json.Marshal(h.read())
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestHostFactsOfLinuxAndMacOS(t *testing.T) {
	for _, c := range []struct {
		f    factReaders
		rt   sandboxRuntime
		want string
	}{
		{
			fakeFactReaders("linux", "amd64", prettyName([]byte("NAME=Ubuntu\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n")),
				"nerdctl version 2.3.5"),
			factsRuntime{kind: "nerdctl", bin: "/usr/local/bin/nerdctl"},
			`{"brig_version":"v1.2.3","os":"linux","arch":"amd64","os_version":"Ubuntu 24.04.1 LTS","cpus":8,"memory_mb":16384,"runtime":{"kind":"nerdctl","version":"2.3.5"}}`,
		},
		{
			fakeFactReaders("darwin", "arm64", "14.5", "hull v0.3.1 (4f5b4cb, 2026-09-24, go1.26.5, darwin/arm64)"),
			factsRuntime{kind: "hull", bin: "/opt/homebrew/bin/hull"},
			`{"brig_version":"v1.2.3","os":"darwin","arch":"arm64","os_version":"14.5","cpus":8,"memory_mb":16384,"runtime":{"kind":"hull","version":"0.3.1"}}`,
		},
	} {
		if got := encodeFacts(t, c.f, c.rt); got != c.want {
			t.Errorf("facts = %s\nwant    %s", got, c.want)
		}
	}
}

func TestAnUnreadableHostFactIsLeftOut(t *testing.T) {
	f := fakeFactReaders("linux", "amd64", "", "")
	f.memory = func() uint64 { return memTotal([]byte("MemFree: 12 kB\nMemTotal: lots kB\n")) }
	f.runtimeVersion = func(string) (string, error) { return "hull 9.9.9", errors.New("exit status 1") }
	want := `{"brig_version":"v1.2.3","os":"linux","arch":"amd64","cpus":8,"runtime":{"kind":"hull"}}`
	if got := encodeFacts(t, f, factsRuntime{kind: "hull", bin: "/usr/bin/hull"}); got != want {
		t.Errorf("facts = %s\nwant    %s", got, want)
	}
	// A relative path is not run.
	f.runtimeVersion = func(bin string) (string, error) { t.Errorf("ran %q", bin); return "", nil }
	if got := encodeFacts(t, f, factsRuntime{kind: "hull", bin: "tools/hull"}); got != want {
		t.Errorf("facts = %s\nwant    %s", got, want)
	}
	// With no runtime there is no runtime key.
	if got := encodeFacts(t, f, nil); strings.Contains(got, "runtime") {
		t.Errorf("facts = %s, want no runtime", got)
	}
}

func TestMemTotalAndPrettyName(t *testing.T) {
	if got := memTotal([]byte("MemTotal:       16384 kB\nMemFree: 1 kB\n")); got != 16<<20 {
		t.Errorf("memTotal = %d", got)
	}
	if got := prettyName([]byte("NAME=x\n")); got != "" {
		t.Errorf("prettyName with none = %q", got)
	}
}

// What a runtime is installed as and prints can name a user and a home. The
// markers are made up, so the test does not depend on who runs it.
func TestHostFactsNameNoUserHomeOrPath(t *testing.T) {
	const user = "zq7kx-user"
	home := filepath.Join(t.TempDir(), "zq7kx-home", user)
	bin := filepath.Join(home, "zq7kx-bin", "hull")
	f := fakeFactReaders("linux", "amd64", "Ubuntu 24.04.1 LTS", "")
	f.runtimeVersion = func(ran string) (string, error) {
		return "hull v0.3.1 (" + ran + ", " + home + ", " + user + ")", nil
	}
	got := encodeFacts(t, f, factsRuntime{kind: "hull", bin: bin})
	for _, private := range []string{"zq7kx", user, home, bin} {
		if strings.Contains(got, private) {
			t.Errorf("the facts hold %q: %s", private, got)
		}
	}
	var block map[string]json.RawMessage
	var rt map[string]string
	if err := json.Unmarshal([]byte(got), &block); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(block["runtime"], &rt); err != nil {
		t.Fatal(err)
	}
	keys := slices.Sorted(maps.Keys(block))
	want := []string{"arch", "brig_version", "cpus", "memory_mb", "os", "os_version", "runtime"}
	if !slices.Equal(keys, want) {
		t.Errorf("keys = %q, want %q", keys, want)
	}
	if keys, want := slices.Sorted(maps.Keys(rt)), []string{"kind", "version"}; !slices.Equal(keys, want) {
		t.Errorf("runtime keys = %q, want %q", keys, want)
	}
}

func TestOSVersionIsBoundedAndCleaned(t *testing.T) {
	long := strings.Repeat("é", 200)
	for in, want := range map[string]string{
		long:                               strings.Repeat("é", maxOSVersion),
		"Ubuntu\x00 \x1b[31m24.04\t\u202e": "Ubuntu [31m24.04",
		"Debian 13\nsecond line":           "Debian 13",
		"Debian 13\u2028second line":       "Debian 13",
		"\x01\x02 \t":                      "",
		"bad \xff":                         "",
	} {
		if got := cleanOSVersion(in); got != want {
			t.Errorf("cleanOSVersion(%q) = %q, want %q", in, got, want)
		}
	}
	f := fakeFactReaders("linux", "amd64", "\x7f", "")
	if got := encodeFacts(t, f, nil); strings.Contains(got, "os_version") {
		t.Errorf("facts = %s, want no os_version", got)
	}
}

// A version word that is long or holds anything but version characters is
// left out, not cut.
func TestAVersionWordIsBoundedOrLeftOut(t *testing.T) {
	// A word of n runes with the shape of a version.
	word := func(n int) string { return "1.2.3-" + strings.Repeat("a", n-len("1.2.3-")) }
	for name, c := range map[string]struct{ in, want string }{
		"normal":             {"0.3.1-rc2", "0.3.1-rc2"},
		"escape byte":        {"0.3.1\x1b[31m", ""},
		"control character":  {"0.3.1\x01", ""},
		"a path":             {"1.2.3/home/x", ""},
		"a non-ASCII letter": {"1.2.3-é", ""},
		"every allowed sign": {"1.2.3-rc.1+build_7~x", "1.2.3-rc.1+build_7~x"},
		"65 runes":           {word(maxOSVersion + 1), ""},
		"64 runes":           {word(maxOSVersion), word(maxOSVersion)},
		"not UTF-8":          {"0.3.1\xff", ""},
		"empty":              {"", ""},
	} {
		f := fakeFactReaders("linux", "amd64", "", "hull "+c.in)
		f.version = c.in
		h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: "/usr/bin/hull"}}
		h.refresh(time.Now())
		got := h.read()
		if got.BrigVersion != c.want {
			t.Errorf("%s: brig_version = %q, want %q", name, got.BrigVersion, c.want)
		}
		if got.Runtime.Version != c.want {
			t.Errorf("%s: runtime version = %q, want %q", name, got.Runtime.Version, c.want)
		}
	}
}

// TestOSReleaseFallsBackWhenTheFirstFileNamesNothing: an /etc/os-release that
// can be read but holds no PRETTY_NAME does not end the search.
func TestOSReleaseFallsBackWhenTheFirstFileNamesNothing(t *testing.T) {
	dir := t.TempDir()
	etc, lib := filepath.Join(dir, "etc"), filepath.Join(dir, "lib")
	if err := os.WriteFile(etc, []byte("NAME=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lib, []byte("PRETTY_NAME=\"Lib OS\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := releaseName([]string{etc, lib}); got != "Lib OS" {
		t.Fatalf("releaseName = %q, want the name from the second file", got)
	}
}

func TestOSReleaseFallsBackToUsrLib(t *testing.T) {
	for _, c := range []struct {
		name     string
		etc, lib string // the PRETTY_NAME of each file, "" for no file
		want     string
	}{
		{name: "only etc", etc: "Etc OS", want: "Etc OS"},
		{name: "only usr/lib", lib: "Lib OS", want: "Lib OS"},
		{name: "both", etc: "Etc OS", lib: "Lib OS", want: "Etc OS"},
		{name: "neither"},
	} {
		dir := t.TempDir()
		paths := []string{filepath.Join(dir, "etc"), filepath.Join(dir, "lib")}
		for i, name := range []string{c.etc, c.lib} {
			if name == "" {
				continue
			}
			if err := os.WriteFile(paths[i], []byte("PRETTY_NAME=\""+name+"\"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		f := fakeFactReaders("linux", "amd64", "", "")
		f.osVersion = func() string { return releaseName(paths) }
		got := encodeFacts(t, f, nil)
		if c.want == "" {
			if strings.Contains(got, "os_version") {
				t.Errorf("%s: facts = %s, want no os_version", c.name, got)
			}
		} else if !strings.Contains(got, `"os_version":"`+c.want+`"`) {
			t.Errorf("%s: facts = %s, want os_version %q", c.name, got, c.want)
		}
	}
	if want := []string{"/etc/os-release", "/usr/lib/os-release"}; !slices.Equal(osReleasePaths, want) {
		t.Errorf("paths = %q, want %q", osReleasePaths, want)
	}
}

// readAtOnce is h.read(), failing the test when it waits.
func readAtOnce(t *testing.T, h *hostFacts) controlroom.HostFacts {
	t.Helper()
	done := make(chan controlroom.HostFacts, 1)
	go func() { done <- h.read() }()
	select {
	case f := <-done:
		return f
	case <-time.After(5 * time.Second):
		t.Fatal("reading the facts waited on the version probe")
		return controlroom.HostFacts{}
	}
}

func TestReadingHostFactsDoesNotWaitForTheVersionProbe(t *testing.T) {
	entered, answer := make(chan struct{}), make(chan string)
	f := fakeFactReaders("linux", "amd64", "", "")
	f.runtimeVersion = func(string) (string, error) {
		entered <- struct{}{}
		return <-answer, nil
	}
	h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: "/usr/bin/hull"}}
	start := time.Now()
	for i, c := range []struct{ cached, answer string }{
		{"", "hull 1.0.0"},
		{"1.0.0", "hull 1.1.0"},
	} {
		done := make(chan struct{})
		go func() { defer close(done); h.refresh(start.Add(time.Duration(i) * versionRefresh)) }()
		<-entered
		if got := readAtOnce(t, h).Runtime.Version; got != c.cached {
			t.Errorf("version while probing = %q, want %q", got, c.cached)
		}
		answer <- c.answer
		<-done
	}
	if got := readAtOnce(t, h).Runtime.Version; got != "1.1.0" {
		t.Errorf("version = %q, want 1.1.0", got)
	}
}

func TestTheRuntimeVersionIsAskedAgainHourlyOrOnANewBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	write := func(body string, mtime time.Time) {
		t.Helper()
		if err := os.WriteFile(bin, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(bin, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	f := fakeFactReaders("linux", "amd64", "", "")
	f.runtimeVersion = func(string) (string, error) { asked++; return "hull 1.0.0", nil }
	h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: bin}}
	now, then := time.Now(), time.Unix(1_700_000_000, 0)
	check := func(what string, at time.Time, want int) {
		t.Helper()
		h.refresh(at)
		if asked != want {
			t.Errorf("%s: asked %d times, want %d", what, asked, want)
		}
	}
	write("a", then)
	check("first", now, 1)
	check("within the hour", now.Add(versionRefresh-time.Second), 1)
	check("after an hour", now.Add(versionRefresh), 2)
	write("ab", then)
	check("another size", now.Add(versionRefresh), 3)
	write("ab", then.Add(time.Second))
	check("another time", now.Add(versionRefresh), 4)
	h.rt = factsRuntime{kind: "hull", bin: bin + "-other"}
	check("another path", now.Add(versionRefresh), 5)
}

func TestAFailedVersionProbeKeepsTheVersionOfAnUnchangedBinary(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	if err := os.WriteFile(bin, []byte("a"), 0o600); err != nil {
		t.Fatal(err)
	}
	var fail error
	f := fakeFactReaders("linux", "amd64", "", "")
	f.runtimeVersion = func(string) (string, error) { return "hull 1.0.0", fail }
	h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: bin}}
	now := time.Now()
	h.refresh(now)
	fail = errors.New("signal: killed")
	h.refresh(now.Add(versionRefresh))
	if got := h.read().Runtime.Version; got != "1.0.0" {
		t.Errorf("version after a failed probe = %q, want 1.0.0", got)
	}
	if err := os.WriteFile(bin, []byte("ab"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.refresh(now.Add(versionRefresh))
	if got := h.read().Runtime.Version; got != "" {
		t.Errorf("version after a failed probe of a new binary = %q, want none", got)
	}
}

func TestAFailedVersionProbeIsRetriedWithADoublingWait(t *testing.T) {
	asked, fail := 0, errors.New("signal: killed")
	f := fakeFactReaders("linux", "amd64", "", "")
	f.runtimeVersion = func(string) (string, error) { asked++; return "hull 1.0.0", fail }
	h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: "/usr/bin/hull"}}
	at := time.Now()
	h.refresh(at)
	// after asserts that the next probe comes wait after the last, not sooner.
	after := func(wait time.Duration) {
		t.Helper()
		before := asked
		h.refresh(at.Add(wait - time.Second))
		if asked != before {
			t.Errorf("asked again before %v", wait)
		}
		at = at.Add(wait)
		h.refresh(at)
		if asked != before+1 {
			t.Errorf("asked %d times after %v, want %d", asked, wait, before+1)
		}
	}
	for _, minutes := range []time.Duration{1, 2, 4, 8, 16, 32, 60, 60} {
		after(minutes * time.Minute)
	}
	// An answer ends the retries, and the next failure starts them over.
	fail = nil
	after(versionRefresh)
	if got := h.read().Runtime.Version; got != "1.0.0" {
		t.Errorf("version = %q, want 1.0.0", got)
	}
	fail = errors.New("signal: killed")
	after(versionRefresh)
	after(versionRetry)
}

// The agent starts the version probe itself: a runtime that names an absolute
// binary has its kind and version in the agent's reports.
func TestTheAgentReportsTheRuntimeVersion(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("no sh to run the stub runtime with")
	}
	bin := filepath.Join(t.TempDir(), "hull")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\necho 'hull v0.3.1'\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	e, room, srv := startAgentRoom(t)
	defer srv.Close()
	room.hostFacts = true
	journal(t, e.stateDir, "brig-a", e.deployment)
	journal(t, e.stateDir, "brig-b", e.deployment)
	// The clock of these tests stands still, so a report that left before the
	// probe answered is followed by another only when the sandboxes change:
	// they do after every report.
	brig := func() map[string]bool {
		room.mu.Lock()
		defer room.mu.Unlock()
		live := map[string]bool{"brig-a": true}
		if len(room.reports)%2 == 1 {
			live["brig-b"] = true
		}
		return live
	}
	cfg := e.config(srv, brig)
	cfg.runtime = func() (sandboxRuntime, error) {
		return factsRuntime{sandboxRuntime: brigRuntime(brig), kind: "hull", bin: bin}, nil
	}
	if !runAgent(t, cfg, func() bool {
		room.mu.Lock()
		defer room.mu.Unlock()
		return slices.ContainsFunc(room.reports, func(p []byte) bool {
			return strings.Contains(string(p), `"runtime":{"kind":"hull","version":"0.3.1"}`)
		})
	}) {
		t.Error("no report held the runtime's version")
	}
}

// The agent reads the facts of its host and sends them in a signed report,
// only to a control plane that announced it takes them.
func TestTheAgentReportsHostFactsOnceAnnounced(t *testing.T) {
	for _, announce := range []bool{false, true} {
		e, room, srv := startAgentRoom(t)
		room.hostFacts = announce
		touchJournal(t, e.stateDir)
		cfg := e.config(srv, func() map[string]bool { return map[string]bool{"brig-a": true} })
		reports := func() (n, with int) {
			room.mu.Lock()
			defer room.mu.Unlock()
			for _, p := range room.reports {
				if strings.Contains(string(p), `"host_facts":{"brig_version":`) {
					with++
				}
			}
			return len(room.reports), with
		}
		// The first report precedes any announcement. An announced host's
		// second comes at the next tick.
		ok := runAgent(t, cfg, func() bool {
			n, with := reports()
			if announce {
				return with > 0
			}
			return n > 0
		})
		srv.Close()
		_, with := reports()
		if !ok || (with == 1) != announce || with > 1 {
			t.Errorf("announce %v: done %v, %d reports held host facts", announce, ok, with)
		}
	}
}

// On macOS the hull in place decides whether a terminal is served, also after it
// was replaced under the agent, and the first answer waits for the first probe. A
// probe that fails changes nothing, and before one that answered nothing is known.
func TestServesTerminalGoesByTheHullInPlace(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "hull")
	install := func(content string) {
		t.Helper()
		if err := os.WriteFile(bin, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	says := true
	var fail error
	f := fakeFactReaders("darwin", "arm64", "", "hull v0.3.3")
	f.ttySignals = func(string) (bool, error) { return says, fail }
	h := &hostFacts{readers: f, rt: factsRuntime{kind: "hull", bin: bin}, first: make(chan struct{})}
	ctx, cancel := context.WithCancel(t.Context())
	answer := make(chan bool, 1)
	serves := func() bool { got, _ := h.servesTerminal(t.Context()); return got }
	go func() { got, _ := h.servesTerminal(ctx); answer <- got }()
	select {
	case got := <-answer:
		t.Fatalf("it answered %v before any probe", got)
	case <-time.After(50 * time.Millisecond):
	}
	install("a")
	go h.watch(ctx, time.Hour)
	if !<-answer {
		t.Error("the first hull that serves a terminal does not")
	}
	cancel()
	check := func(what, content string, want bool) {
		t.Helper()
		install(content)
		h.refresh(time.Now())
		if got := serves(); got != want {
			t.Errorf("%s: it serves a terminal: %v, want %v", what, got, want)
		}
	}
	says = false
	check("an older one in its place", "ab", false)
	says = true
	check("a newer one", "abc", true)
	fail = errors.New("signal: killed")
	h.refresh(time.Now().Add(versionRefresh))
	if !serves() {
		t.Error("a report of the same hull that failed withdrew it")
	}
	check("one that does not answer", "abcd", true)
	if got := h.read().Runtime.Version; got != "0.3.3" {
		t.Errorf("the version is %q, want the one it printed", got)
	}
	fail = nil
	h.refresh(time.Now().Add(versionRefresh + 2*versionRetry))
	if !serves() {
		t.Error("a report that failed was not asked for again")
	}
	says = false
	h.refresh(time.Now().Add(3 * versionRefresh))
	if serves() {
		t.Error("the same hull now says no, and it still serves a terminal")
	}
	h.readers.os = "linux"
	check("the same on Linux", "abcd", true)

	mute := &hostFacts{readers: f, rt: h.rt, first: make(chan struct{})}
	mute.readers.ttySignals = func(string) (bool, error) { return false, errors.New("signal: killed") }
	close(mute.first)
	mute.refresh(time.Now())
	if served, known := mute.servesTerminal(t.Context()); served || known {
		t.Errorf("a hull that never answered: served %v, known %v", served, known)
	}
}
