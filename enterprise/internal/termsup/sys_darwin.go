// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"net"

	"golang.org/x/sys/unix"
)

const (
	getTermios = unix.TIOCGETA
	// vdisable in the place of a control character says that there is none.
	vdisable = 0xff
)

// noDump does nothing: the limit of the core file is all that this system has.
func noDump() {}

// hidden is false, as this system shows a user all of the user's processes.
func hidden(int) bool { return false }

// peerUID is the user of the process on the other end of conn, as the kernel
// recorded it.
func peerUID(conn *net.UnixConn) (int, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if credErr != nil {
		return 0, credErr
	}
	return int(cred.Uid), nil
}
