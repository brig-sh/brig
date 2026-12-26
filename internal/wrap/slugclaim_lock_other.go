//go:build !(darwin || linux)

package wrap

// lockIndex has no lock to take on this platform. The claim index is then the
// read-modify-write it was before the lock, which is no worse than that.
func lockIndex(name string) (func(), error) { return func() {}, nil }
