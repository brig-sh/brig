// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// guardListing is nft -j's listing of the table installGuard puts in place.
const guardListing = `{"nftables": [` +
	`{"metainfo": {"version": "1.0.9", "release_name": "Old Doc Yak #3", "json_schema_version": 1}},` +
	`{"table": {"family": "inet", "name": "brig_managed_guard", "handle": 7}},` +
	`{"chain": {"family": "inet", "table": "brig_managed_guard", "name": "forward", "handle": 1,` +
	` "type": "filter", "hook": "forward", "prio": 0, "policy": "accept"}},` +
	`{"rule": {"family": "inet", "table": "brig_managed_guard", "chain": "forward", "handle": 2,` +
	` "expr": [{"match": {"op": "==", "left": {"payload": {"protocol": "ip", "field": "daddr"}},` +
	` "right": {"prefix": {"addr": "169.254.0.0", "len": 16}}}}, {"drop": null}]}}]}`

// fakeNFT stands for nft: it records each call, answers a listing with
// listing or listErr, and an install with installErr.
type fakeNFT struct {
	mu         sync.Mutex
	listing    string
	listErr    error
	installErr error
	calls      [][]string
	scripts    []string
}

func (f *fakeNFT) run(_ context.Context, args []string, stdin string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, append([]string(nil), args...))
	if len(args) > 0 && args[0] == "-f" {
		f.scripts = append(f.scripts, stdin)
		return nil, f.installErr
	}
	if f.listErr != nil {
		return nil, f.listErr
	}
	return []byte(f.listing), nil
}

func (f *fakeNFT) set(listing string, listErr error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.listing, f.listErr = listing, listErr
}

// count returns how many installs and listings were asked for.
func (f *fakeNFT) count() (installs, lists int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if len(c) > 0 && c[0] == "-f" {
			installs++
		} else {
			lists++
		}
	}
	return installs, lists
}

// kindRuntime is a sandboxRuntime that names its kind.
type kindRuntime struct {
	sandboxRuntime
	kind string
}

func (k kindRuntime) Kind() string { return k.kind }

// ofKind wraps a runtime seam so that the runtime it finds names kind.
func ofKind(rt func() (sandboxRuntime, error), kind string) func() (sandboxRuntime, error) {
	return func() (sandboxRuntime, error) {
		r, err := rt()
		if err != nil {
			return nil, err
		}
		return kindRuntime{r, kind}, nil
	}
}

// The install is one transaction that adds the table, deletes it with what it
// holds and builds it again: a chain on the forward hook with policy accept,
// whose first and only rule drops IPv4 traffic to 169.254.0.0/16.
func TestTheGuardScriptDropsLinkLocalOnTheForwardHook(t *testing.T) {
	f := &fakeNFT{}
	if err := installGuard(context.Background(), f.run); err != nil {
		t.Fatal(err)
	}
	if len(f.calls) != 1 || strings.Join(f.calls[0], " ") != "-f -" {
		t.Fatalf("nft was run as %v, want one run of nft -f -", f.calls)
	}
	lines := strings.Split(strings.TrimSpace(f.scripts[0]), "\n")
	want := []string{
		"add table inet brig_managed_guard",
		"delete table inet brig_managed_guard",
		"add table inet brig_managed_guard",
		"add chain inet brig_managed_guard forward { type filter hook forward priority filter; policy accept; }",
		"add rule inet brig_managed_guard forward ip daddr 169.254.0.0/16 drop",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("script:\n%s\nwant:\n%s", f.scripts[0], strings.Join(want, "\n"))
	}
	var rules int
	for _, l := range lines {
		if strings.HasPrefix(l, "add rule") {
			rules++
			if strings.Contains(l, "accept") {
				t.Errorf("a rule accepts: %s", l)
			}
		}
	}
	if rules != 1 {
		t.Errorf("%d rules, want the drop alone", rules)
	}
}

// The check takes the listing of the table installGuard puts there and
// nothing else.
func TestTheGuardCheckIsStrict(t *testing.T) {
	if err := parseGuard([]byte(guardListing)); err != nil {
		t.Fatalf("the installed table was refused: %v", err)
	}
	extraRule := `,{"rule": {"family": "inet", "table": "brig_managed_guard", "chain": "forward", "handle": 3,` +
		` "expr": [{"accept": null}]}}]}`
	extraChain := `,{"chain": {"family": "inet", "table": "brig_managed_guard", "name": "other", "handle": 4,` +
		` "type": "filter", "hook": "forward", "prio": -10, "policy": "accept"}}]}`
	end := strings.LastIndex(guardListing, "]}")
	for name, listing := range map[string]string{
		"no rule":  strings.Replace(guardListing, guardListing[strings.Index(guardListing, `,{"rule"`):end], "", 1),
		"no table": `{"nftables": []}`,
		"accept":   strings.Replace(guardListing, `{"drop": null}`, `{"accept": null}`, 1),
		"wider":    strings.Replace(guardListing, `"len": 16`, `"len": 15`, 1),
		"other":    strings.Replace(guardListing, `"169.254.0.0"`, `"169.255.0.0"`, 1),
		"saddr":    strings.Replace(guardListing, `"daddr"`, `"saddr"`, 1),
		"not eq":   strings.Replace(guardListing, `"op": "=="`, `"op": "!="`, 1),
		"counted":  strings.Replace(guardListing, `{"drop": null}`, `{"counter": null}, {"drop": null}`, 1),
		"policy":   strings.Replace(guardListing, `"policy": "accept"`, `"policy": "drop"`, 1),
		"hook":     strings.Replace(guardListing, `"hook": "forward"`, `"hook": "output"`, 1),
		"prio":     strings.Replace(guardListing, `"prio": 0`, `"prio": 10`, 1),
		"family":   strings.ReplaceAll(guardListing, `"family": "inet"`, `"family": "ip"`),
		"rule":     guardListing[:end] + extraRule,
		"chain":    guardListing[:end] + extraChain,
		"set":      guardListing[:end] + `,{"set": {"family": "inet", "name": "s", "table": "brig_managed_guard"}}]}`,
		"not json": `nftables`,
	} {
		if err := parseGuard([]byte(listing)); err == nil {
			t.Errorf("%s: the listing was taken:\n%s", name, listing)
		}
	}
}

// An agent that cannot install the guard does not serve: it ends with an
// error a restart may fix, says what it needs, and asks for no lease.
func TestServeRefusesToServeWhenTheGuardCannotBeInstalled(t *testing.T) {
	for name, err := range map[string]error{
		"no nft":        errors.New("nft is not installed"),
		"no permission": errors.New("nft: exit status 1: Error: Could not process rule: Operation not permitted"),
	} {
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			s.nft.installErr = err
			got := s.cfg.run(context.Background())
			if got == nil || errors.Is(got, ErrNoRestart) {
				t.Fatalf("err = %v, want an error a restart may fix", got)
			}
			for _, want := range []string{"brig_managed_guard", "CAP_NET_ADMIN", "nft binary"} {
				if !strings.Contains(got.Error(), want) {
					t.Errorf("the error does not name %q: %v", want, got)
				}
			}
			if n := s.mr.requests(); n != 0 {
				t.Errorf("%d lease requests: the gate opened with no guard", n)
			}
		})
	}
}

// At each gate check the guard must stand as it was installed. A table gone
// or changed ends the agent with an error a restart may fix, which installs
// it again; one that stands keeps it running, and a stop leaves it in place.
func TestServeEndsWhenTheGuardIsGoneOrChanged(t *testing.T) {
	for name, c := range map[string]struct {
		listing string
		err     error
	}{
		"gone":    {err: errors.New("nft: exit status 1: Error: No such file or directory")},
		"no drop": {listing: strings.Replace(guardListing, `{"drop": null}`, `{"accept": null}`, 1)},
	} {
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			done, _ := s.start(t)
			if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
				t.Fatalf("the gate did not open:\n%s", s.out)
			}
			s.nft.set(c.listing, c.err)
			s.clock.add(time.Minute)
			err := ended(t, done)
			if err == nil || errors.Is(err, ErrNoRestart) || !strings.Contains(err.Error(), "brig_managed_guard") {
				t.Fatalf("err = %v, want an error a restart may fix", err)
			}
			if n := s.count("brig_managed_guard"); n != 2 {
				t.Errorf("the guard was logged %d times, want the install and the stop:\n%s", n, s.out)
			}
		})
	}
	t.Run("stands", func(t *testing.T) {
		s := newServeEnv(t)
		done, cancel := s.start(t)
		if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
			t.Fatalf("the gate did not open:\n%s", s.out)
		}
		for i := 1; i <= 2; i++ {
			s.clock.add(time.Minute)
			if !waitFor(t, func() bool { _, lists := s.nft.count(); return lists >= i }) {
				t.Fatalf("the guard was not checked at gate check %d", i)
			}
		}
		if !done.running() {
			t.Fatalf("the agent ended: %v\n%s", done.err, s.out)
		}
		cancel()
		if err := ended(t, done); err != nil {
			t.Fatal(err)
		}
		// The stop changed nothing: the one install is all that was written.
		if installs, _ := s.nft.count(); installs != 1 {
			t.Errorf("%d nft scripts were run, want the one install", installs)
		}
	})
}

// The managed agent serves hull and rootful nerdctl alone. Any other runtime,
// docker that brig fell back to included, or none, ends it for good before it
// touches nft or asks for a lease.
func TestServeRefusesARuntimeOutsideTheList(t *testing.T) {
	for _, c := range []struct {
		kind     string
		rootless bool
		none     bool
		ok       bool
		says     string
	}{
		{kind: "hull", ok: true},
		{kind: "hull", rootless: true, ok: true},
		{kind: "nerdctl", ok: true},
		{kind: "nerdctl", rootless: true, says: "rootless nerdctl"},
		{kind: "docker", says: "docker"},
		{kind: "podman", says: "podman"},
		{kind: "", says: "names no kind"},
		{none: true, says: "no runtime was found"},
	} {
		name := c.kind
		if c.rootless {
			name += " rootless"
		}
		if c.none {
			name = "none"
		}
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			rootless := c.rootless
			s.cfg.rootless = func() bool { return rootless }
			switch {
			case c.none:
				s.cfg.runtime = func() (sandboxRuntime, error) { return nil, errors.New("install nerdctl") }
			case c.kind == "":
				s.cfg.runtime = func() (sandboxRuntime, error) { return brigRuntime(func() map[string]bool { return nil }), nil }
			default:
				s.cfg.runtime = ofKind(func() (sandboxRuntime, error) {
					return brigRuntime(func() map[string]bool { return nil }), nil
				}, c.kind)
			}
			if c.ok {
				done, cancel := s.start(t)
				if !waitFor(t, func() bool { return s.logged("the gate is open") }) {
					t.Fatalf("the gate did not open on %s:\n%s", name, s.out)
				}
				cancel()
				if err := ended(t, done); err != nil {
					t.Fatal(err)
				}
				if installs, _ := s.nft.count(); installs != 1 {
					t.Errorf("%d installs of the guard, want 1", installs)
				}
				return
			}
			err := s.cfg.run(context.Background())
			if !errors.Is(err, ErrNoRestart) {
				t.Fatalf("err = %v, want one a restart cannot fix", err)
			}
			for _, want := range []string{c.says, "a managed host supports hull and rootful nerdctl"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q: %v", want, err)
				}
			}
			if installs, lists := s.nft.count(); installs+lists != 0 || s.mr.requests() != 0 {
				t.Errorf("%d nft runs and %d lease requests for a refused runtime", installs+lists, s.mr.requests())
			}
		})
	}
}

// brig host report, the laptop agent, never runs the guard, whatever runtime
// it finds.
func TestTheLaptopAgentNeverRunsTheGuard(t *testing.T) {
	e, _, srv := startAgentRoom(t)
	defer srv.Close()
	cfg := e.config(srv, func() map[string]bool { return map[string]bool{} })
	start := time.Now()
	cfg.Now = func() time.Time { return testNow.Add(time.Since(start)) }
	cfg.IdleStop, cfg.GateEvery = 50*time.Millisecond, time.Millisecond
	cfg.runtime = ofKind(cfg.runtime, "docker")
	nft := &fakeNFT{listing: guardListing}
	cfg.nft = nft.run
	if err := cfg.run(context.Background()); err != nil {
		t.Fatal(err)
	}
	log, _ := os.ReadFile(hostlease.ReportFilesFor(e.stateDir, e.deployment).Log)
	if !strings.Contains(string(log), "no sandbox live and nothing unsent") {
		t.Fatalf("the agent did not run to its idle exit:\n%s", log)
	}
	if installs, lists := nft.count(); installs+lists != 0 {
		t.Errorf("the laptop agent ran nft %d times", installs+lists)
	}
}
