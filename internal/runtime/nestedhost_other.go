//go:build !darwin

package runtime

import "os"

// sysctlString answers nothing off macOS: the names NestedSupport asks are
// macOS sysctls.
func sysctlString(string) string { return "" }

func readHostFile(path string) ([]byte, error) { return os.ReadFile(path) }
