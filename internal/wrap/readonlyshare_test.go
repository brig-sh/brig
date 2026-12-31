package wrap

import (
	"slices"
	"testing"

	"github.com/brig-sh/brig/internal/runtime"
)

// A directory the host agent shows a guest is read-only whatever the caller
// set, and comes after the home. No other run has one.
func TestAReadOnlyShareIsReadOnly(t *testing.T) {
	_, home, load := claudeHost(t)
	c := load(Options{ReadOnlyShares: []runtime.Share{{Host: "/h", Guest: "/etc/x"}}})
	want := []runtime.Share{{Host: home, Guest: "/root"}, {Host: "/h", Guest: "/etc/x", ReadOnly: true}}
	if got := c.shares(home, "", nil); !slices.Equal(got, want) {
		t.Errorf("shares = %+v, want %+v", got, want)
	}
	if got := load(Options{}).shares(home, "", nil); !slices.Equal(got, want[:1]) {
		t.Errorf("an ordinary run shares %+v, want its home alone", got)
	}
}

// notHull is a runtime that is not told that a share is read-only.
type notHull struct{ *sourceGuest }

func (notHull) Kind() string { return "podman" }

// A runtime that would mount it for writing gets none of it.
func TestAReadOnlyShareNeedsHull(t *testing.T) {
	g, _, load := claudeHost(t)
	p := load(Options{}).Profile
	o := Options{Workspace: t.TempDir(), ReadOnlyShares: []runtime.Share{{Host: "/h", Guest: "/etc/x"}}}
	if _, err := Load(p, o, notHull{g}); err == nil {
		t.Error("a runtime that ignores the flag is given a read-only share")
	}
	o.ReadOnlyShares = nil
	if _, err := Load(p, o, notHull{g}); err != nil {
		t.Errorf("a run with no such share is refused: %v", err)
	}
}
