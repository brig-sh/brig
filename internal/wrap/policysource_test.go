package wrap

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/brig-sh/brig/internal/policy"
	"github.com/brig-sh/brig/internal/profile"
)

// localNoNet binds the no-net policy to claude-code the way a profile's own
// policy list does, with its document in a policy directory.
func localNoNet(t *testing.T) profile.Profile {
	t.Helper()
	p, ok := profile.Lookup("claude-code")
	if !ok {
		t.Fatal("no claude-code profile")
	}
	dir := t.TempDir()
	writeTestPolicy(t, dir, "no-net")
	t.Setenv("BRIG_POLICY_DIR", dir)
	p.Policy = []string{"no-net"}
	p.Network = "shared"
	return p
}

// noteOf captures what Load says to the person running it.
func noteOf(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old := Stderr.W
	Stderr.W = &buf
	t.Cleanup(func() { Stderr.W = old })
	return &buf
}

// ownedNote is what a run with the egress-only no-net policy is told when a
// set from "the build" carries egress.
const ownedNote = "the build decides the egress of this run. Not applied: the egress of no-net"

// A PolicySource decides what a run is bound to: nil changes nothing, a set
// with egress owns the egress and the local rules do not join it, a set that
// carries nothing owns nothing, and an error stops the run.
func TestPolicySourceDecidesTheRunsPolicies(t *testing.T) {
	supplied := &PolicySet{
		Docs:    []policy.Policy{egressPolicy("supplied", "supplied.example")},
		Origins: []string{"the build"},
	}
	refusal := &PolicyRefusal{Message: "this run is not allowed: ask your admin"}
	for _, tc := range []struct {
		name      string
		source    PolicySource
		wantNames []string
		wantHosts []string
		wantErr   string
		wantNote  bool
	}{
		{name: "no source", source: nil, wantNames: []string{"no-net"}, wantHosts: []string{"api.anthropic.com"}},
		{
			name:      "no opinion",
			source:    func(context.Context, PolicyRun) (*PolicySet, error) { return nil, nil },
			wantNames: []string{"no-net"}, wantHosts: []string{"api.anthropic.com"},
		},
		{
			name:      "a set with egress owns the egress",
			source:    func(context.Context, PolicyRun) (*PolicySet, error) { return supplied, nil },
			wantNames: []string{"supplied"}, wantHosts: []string{"supplied.example"}, wantNote: true,
		},
		{
			name:      "an empty set owns nothing",
			source:    func(context.Context, PolicyRun) (*PolicySet, error) { return &PolicySet{}, nil },
			wantNames: []string{"no-net"}, wantHosts: []string{"api.anthropic.com"},
		},
		{
			name: "an error stops the run",
			source: func(context.Context, PolicyRun) (*PolicySet, error) {
				return nil, errors.New("no route to the policy server")
			},
			wantErr: "the policy source failed, so the run did not start: no route to the policy server",
		},
		{
			name:    "a refusal is shown as written",
			source:  func(context.Context, PolicyRun) (*PolicySet, error) { return nil, refusal },
			wantErr: refusal.Message,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := localNoNet(t)
			buf := noteOf(t)
			c, err := Load(p, Options{PolicySource: tc.source}, nil)
			if tc.wantErr != "" {
				if err == nil || err.Error() != tc.wantErr {
					t.Fatalf("Load error = %v, want %q", err, tc.wantErr)
				}
				if c != nil {
					t.Error("a refused run still produced a Config")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(c.Policies, tc.wantNames) {
				t.Errorf("policies = %v, want %v", c.Policies, tc.wantNames)
			}
			var hosts []string
			for _, r := range c.Egress.Allow {
				hosts = append(hosts, r.Host)
			}
			if !slices.Equal(hosts, tc.wantHosts) {
				t.Errorf("allowed hosts = %v, want %v: the local rules must not be merged in", hosts, tc.wantHosts)
			}
			if got := strings.Contains(buf.String(), ownedNote); got != tc.wantNote {
				t.Errorf("note printed = %v, want %v; output %q", got, tc.wantNote, buf.String())
			}
			if !tc.wantNote && buf.Len() != 0 {
				t.Errorf("printed %q, want nothing", buf.String())
			}
		})
	}
}

// With no policy of the user's there is nothing of theirs to speak of, and -q
// says nothing either.
func TestPolicySourceSaysNothingWhenNothingIsDropped(t *testing.T) {
	supplied := func(context.Context, PolicyRun) (*PolicySet, error) {
		return &PolicySet{Docs: []policy.Policy{egressPolicy("supplied", "supplied.example")}}, nil
	}
	for _, tc := range []struct {
		name  string
		local bool
		verb  Verbosity
	}{
		{"no local policy", false, Normal},
		{"quiet", true, Quiet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := localNoNet(t)
			if !tc.local {
				p.Policy = nil
			}
			buf := noteOf(t)
			if _, err := Load(p, Options{PolicySource: supplied, Verbosity: tc.verb}, nil); err != nil {
				t.Fatal(err)
			}
			if buf.Len() != 0 {
				t.Errorf("printed %q, want nothing", buf.String())
			}
		})
	}
}

// The source is asked once, with the run it is asked about, and a source set
// on a run whose set the caller resolved (a Brigfile target) owns the egress
// of that set too.
func TestPolicySourceIsAskedOncePerLoadAboutThisRun(t *testing.T) {
	p := localNoNet(t)
	var runs []PolicyRun
	source := func(_ context.Context, r PolicyRun) (*PolicySet, error) {
		runs = append(runs, r)
		return &PolicySet{Docs: []policy.Policy{egressPolicy("supplied", "supplied.example")}}, nil
	}
	given := &PolicySet{Docs: []policy.Policy{egressPolicy("brigfile", "brigfile.example")}, Origins: []string{"brigfile x"}}
	buf := noteOf(t)
	c, err := Load(p, Options{
		Name:         "work",
		Project:      t.TempDir(),
		Policies:     given,
		PolicySource: source,
		Identity:     &Identity{Sandbox: NamePrefix + "tgt-1", Key: "tgt-1", EnvAgent: ""},
		Target:       &Target{Name: "dev"},
		Verbosity:    Verbose,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(runs) != 1 {
		t.Fatalf("source asked %d times, want 1", len(runs))
	}
	if r := runs[0]; r.Profile != "claude-code" || r.Session != "work" || r.Sandbox != NamePrefix+"tgt-1" || r.Target != "dev" || r.Project == "" || r.Verbosity != Verbose {
		t.Errorf("run = %+v", r)
	}
	if !slices.Equal(c.Policies, []string{"supplied"}) {
		t.Errorf("policies = %v, want only the supplied one", c.Policies)
	}
	want := "the policy source decides the egress of this run. Not applied: the egress of brigfile"
	if !strings.Contains(buf.String(), want) {
		t.Errorf("the egress of a Brigfile policy was not applied without a word: %q", buf.String())
	}
}

// The boot record lists a supplied policy with a digest of its rules, like any
// other bound policy.
func TestBootRecordListsASuppliedPolicy(t *testing.T) {
	p := localNoNet(t)
	noteOf(t)
	c, err := Load(p, Options{PolicySource: func(context.Context, PolicyRun) (*PolicySet, error) {
		return &PolicySet{Docs: []policy.Policy{egressPolicy("supplied", "supplied.example")}}, nil
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := c.bootRecord(time.Now()).Policies
	if len(got) != 1 || got[0].Name != "supplied" || !strings.HasPrefix(got[0].Digest, "sha256:") {
		t.Fatalf("boot record policies = %+v, want the supplied one with a digest", got)
	}
	if want := policyDigests([]policy.Policy{egressPolicy("supplied", "supplied.example")}); got[0] != want[0] {
		t.Errorf("digest = %+v, want %+v", got[0], want[0])
	}
}

// A supplied set reaches the runtime's own comparison of the rules a running
// sandbox was booted with, the one that restarts a sandbox when local policies
// change between runs. If the rules differ, the runtime says stale and the run
// restarts it.
func TestASuppliedSetIsWhatTheRunningSandboxIsComparedWith(t *testing.T) {
	p := localNoNet(t)
	noteOf(t)
	asked := &recordingChecker{stale: true}
	c, err := Load(p, Options{PolicySource: func(context.Context, PolicyRun) (*PolicySet, error) {
		return &PolicySet{Docs: []policy.Policy{egressPolicy("supplied", "supplied.example")}}, nil
	}}, asked)
	if err != nil {
		t.Fatal(err)
	}
	if !c.networkStale() {
		t.Fatal("the runtime said stale and the answer was dropped")
	}
	if len(asked.egress.Allow) != 1 || asked.egress.Allow[0].Host != "supplied.example" {
		t.Errorf("the runtime compared %+v, want the supplied rules alone", asked.egress)
	}
}
