// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"errors"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

const (
	getTermios = unix.TCGETS
	// vdisable in the place of a control character says that there is none.
	vdisable = 0
)

// noDump turns the core dump as such off: a core_pattern that pipes to a program
// ignores the limit of the core file. A program that this process starts can be
// dumped again.
func noDump() { _ = unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0) }

// hidden reports whether pid, whose start time cannot be read, is a process of
// this user. A /proc that is mounted with hidepid shows no process that cannot
// be dumped, which a supervisor is, and a signal still finds it.
func hidden(pid int) bool { return unix.Kill(pid, 0) == nil }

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

// listenOn takes over a listening Unix socket. Go accepts with accept4 here,
// which makes a connection and marks it closed at exec in one step.
func listenOn(fd uintptr) (listener, error) {
	// FileListener makes a copy that is closed at exec. The descriptor itself
	// is not, and the program must not inherit it.
	f := os.NewFile(fd, "socket")
	ln, err := net.FileListener(f)
	f.Close()
	if err != nil {
		return nil, err
	}
	uln, ok := ln.(*net.UnixListener)
	if !ok {
		ln.Close()
		return nil, errors.New("not a Unix socket")
	}
	return uln, nil
}
