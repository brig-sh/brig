// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"encoding/json"
	"errors"
	"os"
	"os/user"
	"strings"
	"testing"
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
	}
}

func encodeFacts(t *testing.T, f factReaders, rt sandboxRuntime) string {
	t.Helper()
	b, err := json.Marshal(f.read(rt))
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

// The readers of this machine, with a runtime installed under the home and
// printing it, send no user name, home or path.
func TestHostFactsNameNoUserHomeOrPath(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip(err)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip(err)
	}
	f := hostFactReaders()
	f.runtimeVersion = func(bin string) (string, error) { return "hull v0.3.1 (" + bin + ", " + u.Username + ")", nil }
	got := encodeFacts(t, f, factsRuntime{kind: "hull", bin: home + "/bin/hull"})
	for _, private := range []string{u.Username, home} {
		if strings.Contains(got, private) {
			t.Errorf("the facts hold %q: %s", private, got)
		}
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
