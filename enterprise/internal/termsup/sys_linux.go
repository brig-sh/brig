// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	getTermios = unix.TCGETS
	// vdisable in the place of a control character says that there is none.
	vdisable = 0
)

// noCore turns the core file off, and the dump as such: a core_pattern that
// pipes to a program ignores the limit of the file. A program that this process
// starts can be dumped again.
func noCore() {
	noCoreFile()
	_ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0)
}

// peerUID is the user of the process on the other end of conn, as the kernel
// recorded it.
func peerUID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}
