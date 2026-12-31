// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"golang.org/x/sys/unix"

	"github.com/brig-sh/brig/internal/wrap"
)

func physicalMemory() uint64 {
	n, err := unix.SysctlUint64("hw.memsize")
	if err != nil {
		return 0
	}
	return n
}

func osVersion() string { return wrap.MacOSVersion() }
