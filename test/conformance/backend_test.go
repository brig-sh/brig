package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"
)

const fakeSource = "ghcr.io/brig-sh/boot-assets:0.2.1-linux-amd64@sha256:77c9ed66bb6f48136187a28adb64dbf14b5f89ce7a6911b681aa6ed956fa5b11"

// brig ignores a profile's hypervisor on Linux, and BRIG_HYPERVISOR with it.
// A profile that named one would read as if it chose something. On hvi both
// still name it, since that is what picks the backend there.
func TestOnlyHviAsksForAHypervisor(t *testing.T) {
	for backend, want := range map[string]string{"hvi": "hvi", "hull-linux": ""} {
		t.Run(backend, func(t *testing.T) {
			f := newFake(t)
			s := newSuite(t, f)
			s.backend = backend
			root := t.TempDir()
			env, err := s.prepare(root)
			if err != nil {
				t.Fatal(err)
			}
			b, err := os.ReadFile(filepath.Join(root, "profiles", profileName+".yaml"))
			if err != nil {
				t.Fatal(err)
			}
			var p map[string]any
			if err := yaml.Unmarshal(b, &p); err != nil {
				t.Fatal(err)
			}
			got, _ := p["hypervisor"].(string)
			if got != want {
				t.Errorf("the profile asks for hypervisor %q, want %q", got, want)
			}
			if got := envValue(env, "BRIG_HYPERVISOR"); got != want {
				t.Errorf("brig runs with BRIG_HYPERVISOR=%q, want %q", got, want)
			}
			if p["genericBoot"] != true {
				t.Errorf("the profile does not boot the image as it is: %v", p)
			}
		})
	}
}

// brigRuntimeOf is every BRIG_RUNTIME value in env, in order.
func brigRuntimeOf(env []string) []string {
	var got []string
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "BRIG_RUNTIME="); ok {
			got = append(got, v)
		}
	}
	return got
}

// The hvi backend names no runtime of its own: brig picks hull on macOS
// without one, and a BRIG_RUNTIME the shell exported still reaches brig, as
// before.
func TestTheHviBackendKeepsTheShellsRuntime(t *testing.T) {
	for name, tt := range map[string]struct {
		inherited []string
		want      []string
	}{
		"none in the shell": {nil, nil},
		"hull in the shell": {[]string{"BRIG_RUNTIME=hull"}, []string{"hull"}},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFake(t)
			s := newSuite(t, f)
			s.env = append(s.env, tt.inherited...)
			root := t.TempDir()
			env, err := s.prepare(root)
			if err != nil {
				t.Fatal(err)
			}
			if got := brigRuntimeOf(env); !slices.Equal(got, tt.want) {
				t.Errorf("brig runs with BRIG_RUNTIME %q, want %q", got, tt.want)
			}
		})
	}
}

// Pins that name no bundle version are not a bundle. Filing a record under
// another field, or under nothing, would put it where the next bundle's goes.
// hull on Linux has no version of its own to fall back to, so pins that are
// no bundle leave the run filed under nothing at all.
func TestPinsWithoutABundleVersionAreNoBundle(t *testing.T) {
	f, s := hullLinuxSuite(t)
	f.pinsOut = strings.Replace(fakeHullPins, "BUNDLE_VERSION=v0.1.0-rc22\n", "", 1)
	rep := run(t, s)
	if rep.bundle != "" || rep.unfiled == "" {
		t.Errorf("hull-linux: bundle %q, unfiled %q", rep.bundle, rep.unfiled)
	}
}

// A backend the runner does not know is a failed run that boots nothing, and
// a usage error at the command line. Running the hvi cases against it would
// judge a runtime nobody measured.
func TestUnknownBackendBootsNothing(t *testing.T) {
	f := newFake(t)
	s := newSuite(t, f)
	s.backend = "qemu"
	rep := run(t, s)
	if !rep.failed() || len(rep.problems) == 0 || !strings.Contains(rep.problems[0], "hull-linux and hvi") {
		t.Fatalf("problems %v, want a refusal naming the backends there are", rep.problems)
	}
	if calls := f.brigCalls("run"); len(calls) != 0 {
		t.Errorf("booted on an unknown backend: %v", calls)
	}

	var stdout, stderr bytes.Buffer
	if code := mainErr([]string{"-brig", "brig", "-probe", "p", "-backend", "qemu"}, &stdout, &stderr); code != 2 {
		t.Errorf("exit %d, want 2", code)
	}
	if !strings.Contains(stderr.String(), "hull-linux and hvi") {
		t.Errorf("the usage error does not name the backends: %q", stderr.String())
	}
}

// brig sh asks for a pty whatever brig is attached to (#335). hvi probes
// through it, the path its records were measured on, and so does hull on
// Linux, which has not needed brig exec on any run.
func TestEachBackendProbesThroughAVerbThatRunsWithoutATerminal(t *testing.T) {
	for backend, want := range map[string]string{"hvi": "sh", "hull-linux": "sh"} {
		t.Run(backend, func(t *testing.T) {
			f, s := hullLinuxSuite(t)
			if backend == "hvi" {
				f = newFake(t)
				s = newSuite(t, f)
			}
			if rep := run(t, s); rep.failed() {
				t.Fatalf("a well-behaved guest failed: %v", rep.problems)
			}
			other := map[string]string{"sh": "exec", "exec": "sh"}[want]
			if n := len(f.brigCalls(other)); n != 0 {
				t.Errorf("%d probes went through brig %s", n, other)
			}
			if len(f.brigCalls(want)) == 0 {
				t.Errorf("no probe went through brig %s", want)
			}
		})
	}
}

// A record gives the reason for what its own run saw. On hvi hull's gateway
// reset is the reason for an unproven metadata case, and on hull on Linux,
// which puts its guest behind the same gateway, it is too.
func TestUnprovenReasonIsTheBackendsOwn(t *testing.T) {
	c := caseByID(t, "metadata")
	for backend, want := range map[string]string{
		"hvi":        "hull's gateway resets every connection to 169.254.0.0/16, with a policy or without one",
		"hull-linux": "hull's gateway resets every connection to 169.254.0.0/16, with a policy or without one",
	} {
		if got := c.on(backend).unprovenWhy; got != want {
			t.Errorf("%s: %q, want %q", backend, got, want)
		}
	}
}

// What goes into the record's table from the bundle, or from a flag, cannot
// break the table or carry a home path into a committed record.
func TestRecordTableHoldsWhatTheBundleSays(t *testing.T) {
	for _, tc := range []struct {
		backend string
		suite   func(*testing.T) (*fakeBrig, *suite)
		pins    string
		probes  string
	}{
		{"hull-linux", hullLinuxSuite, fakeHullPins, "| probes ran under | `brig sh` |"},
	} {
		t.Run(tc.backend, func(t *testing.T) {
			f, s := tc.suite(t)
			f.pinsOut = strings.Replace(tc.pins, "KERNEL_SOURCE="+fakeSource, "KERNEL_SOURCE=a|b", 1)
			s.brigCtl = "/home/someone/.local/share/brig/data/bin/brig-ctl"
			f.pinsCode = 0
			out := run(t, s).markdown()
			if !strings.Contains(out, `built from a\|b`) {
				t.Errorf("a pipe in the bundle's pins is not escaped:\n%s", out)
			}
			if strings.Contains(out, "/home/someone") {
				t.Errorf("the record carries the brig-ctl path:\n%s", out)
			}
			if !strings.Contains(out, tc.probes) {
				t.Errorf("the record does not say which verb the probes ran under:\n%s", out)
			}

			// With no bundle, hull on Linux fails the run and says why, so
			// the path reaches the record through the reasons as well as
			// through the bundle row.
			f.pinsCode = 127
			out = run(t, s).markdown()
			if strings.Contains(out, "/home/someone") {
				t.Errorf("the record carries the brig-ctl path from its error:\n%s", out)
			}
		})
	}
}

func TestBackendNamesReadAsAList(t *testing.T) {
	if got := backendNames(); got != "hull-linux and hvi" {
		t.Errorf("%q", got)
	}
}

// The reason an unproven case gives is the one its own run's backend has, all
// the way into the record. Taking it from the case alone would give the hvi
// record the Linux reason, and lose the hull clause without anything failing.
func TestRecordGivesTheBackendsOwnUnprovenReason(t *testing.T) {
	for backend, want := range map[string]string{
		"hvi":        "hull's gateway resets every connection to 169.254.0.0/16",
		"hull-linux": "hull's gateway resets every connection to 169.254.0.0/16",
	} {
		t.Run(backend, func(t *testing.T) {
			f, s := hullLinuxSuite(t)
			if backend == "hvi" {
				f = newFake(t)
				s = newSuite(t, f)
			}
			well := f.answer
			f.answer = func(policy string, env, args []string, n int) outcome {
				if policy == noPolicy && caseFor(t, s, policy, env, args).id == "metadata" {
					return timedOut
				}
				return well(policy, env, args, n)
			}
			rep := run(t, s)
			var row string
			for _, line := range strings.Split(rep.markdown(), "\n") {
				if strings.HasPrefix(line, "| `metadata` |") {
					row = line
				}
			}
			if !strings.Contains(row, "unproven") || !strings.Contains(row, want) {
				t.Errorf("the metadata row does not give %q:\n%s", want, row)
			}
		})
	}
}

// The variant goes into the file name, so only one this runner knows does.
func TestRecordPathTakesOnlyAKnownVariant(t *testing.T) {
	for _, backend := range []string{"hull-linux"} {
		for variant, want := range map[string]string{
			"rootless": "docs/manual-tests/egress-conformance-" + backend + "-v0.1.0-rc17-rootless.md",
			"rootful":  "",
			"../x":     "",
			"Rootless": "",
		} {
			if got := recordPath(backend, "v0.1.0-rc17", variant); got != want {
				t.Errorf("%s, %q: %q, want %q", backend, variant, got, want)
			}
		}
	}
}
