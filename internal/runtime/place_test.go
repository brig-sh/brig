package runtime

import "testing"

// The place is what hull on Linux reads for itself: the namespace, "default"
// when none is set, and the address when one is. hull on macOS keeps no
// sandbox in containerd, so it has none, and neither does a runtime brig does
// not drive.
func TestContainerdPlace(t *testing.T) {
	for _, c := range []struct {
		kind, goos, ns, addr, want string
	}{
		{"hull", "linux", "brig", "/run/user/1000/brig/containerd.sock", "brig at /run/user/1000/brig/containerd.sock"},
		{"hull", "linux", "brig", "", "brig"},
		{"hull", "linux", "", "", "default"},
		{"hull", "darwin", "brig", "", ""},
		{"other", "linux", "brig", "", ""},
	} {
		orig := placeOS
		placeOS = c.goos
		t.Setenv("CONTAINERD_NAMESPACE", c.ns)
		t.Setenv("CONTAINERD_ADDRESS", c.addr)
		if got := ContainerdPlace(c.kind); got != c.want {
			t.Errorf("ContainerdPlace(%s) on %s with namespace %q, address %q = %q, want %q", c.kind, c.goos, c.ns, c.addr, got, c.want)
		}
		placeOS = orig
	}
}
