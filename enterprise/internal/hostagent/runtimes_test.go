// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"strings"
	"testing"
)

// kindRuntime is a sandboxRuntime that names its kind, and its binary: the
// wrapped runtime's own, else one named for the kind.
type kindRuntime struct {
	sandboxRuntime
	kind string
}

func (k kindRuntime) Kind() string { return k.kind }

func (k kindRuntime) Bin() string {
	if b, ok := k.sandboxRuntime.(interface{ Bin() string }); ok {
		return b.Bin()
	}
	return "/usr/local/bin/" + k.kind
}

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

// The managed agent serves hull alone. Any other runtime, or none, ends it for good before it
// asks for a lease.
func TestServeRefusesARuntimeOutsideTheList(t *testing.T) {
	for _, c := range []struct {
		kind string
		none bool
		ok   bool
		says string
	}{
		{kind: "hull", ok: true},
		{kind: "podman", says: "podman"},
		{kind: "", says: "names no kind"},
		{none: true, says: "no runtime was found"},
	} {
		name := c.kind
		if c.none {
			name = "none"
		}
		t.Run(name, func(t *testing.T) {
			s := newServeEnv(t)
			switch {
			case c.none:
				s.cfg.runtime = func() (sandboxRuntime, error) { return nil, errors.New("install hull") }
			case c.kind == "":
				s.cfg.runtime = func() (sandboxRuntime, error) { return brigRuntime(func() map[string]bool { return nil }), nil }
			default:
				kind := c.kind
				s.cfg.runtime = func() (sandboxRuntime, error) {
					return kindRuntime{brigRuntime(func() map[string]bool { return nil }), kind}, nil
				}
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
				return
			}
			// Through start and ended, so a runtime wrongly accepted fails
			// the test within ended's bound instead of hanging it.
			done, _ := s.start(t)
			err := ended(t, done)
			if !errors.Is(err, ErrNoRestart) {
				t.Fatalf("err = %v, want one a restart cannot fix", err)
			}
			for _, want := range []string{c.says, "a managed host supports hull"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("the error does not say %q: %v", want, err)
				}
			}
			if n := s.mr.requests(); n != 0 {
				t.Errorf("%d lease requests for a refused runtime", n)
			}
		})
	}
}
