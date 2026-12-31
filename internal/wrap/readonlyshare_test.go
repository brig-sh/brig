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
