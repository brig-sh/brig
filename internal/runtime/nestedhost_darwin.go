//go:build darwin

package runtime

import (
	"os"
	"syscall"
)

// sysctlString reads a string sysctl, or "" when the kernel does not answer.
func sysctlString(name string) string {
	v, err := syscall.Sysctl(name)
	if err != nil {
		return ""
	}
	return v
}

func readHostFile(path string) ([]byte, error) { return os.ReadFile(path) }
