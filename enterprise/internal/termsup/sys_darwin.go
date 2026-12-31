// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"errors"
	"net"
	"os"
	"sync/atomic"
	"syscall"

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

// forkSafeListener accepts under syscall.ForkLock. This system has no accept4,
// and Go's own accept marks a connection closed at exec in a second step
// without that lock, so a program that starts between the two inherits it.
type forkSafeListener struct {
	f   *os.File
	raw syscall.RawConn
	// closed is kept here as the error of a read on a closed file is one that
	// only the standard library can name.
	closed atomic.Bool
}

// listenOn takes over a listening Unix socket.
func listenOn(fd uintptr) (listener, error) {
	unix.CloseOnExec(int(fd))
	if sa, err := unix.Getsockname(int(fd)); err != nil {
		return nil, err
	} else if _, ok := sa.(*unix.SockaddrUnix); !ok {
		return nil, errors.New("not a Unix socket")
	}
	// Before NewFile, which waits for a descriptor only when it does not block.
	// It also keeps the lock from being held while there is no client.
	if err := unix.SetNonblock(int(fd), true); err != nil {
		return nil, err
	}
	f := os.NewFile(fd, "socket")
	raw, err := f.SyscallConn()
	if err != nil {
		f.Close()
		return nil, err
	}
	return &forkSafeListener{f: f, raw: raw}, nil
}

func (l *forkSafeListener) AcceptUnix() (*net.UnixConn, error) {
	var fd int
	var acceptErr error
	err := l.raw.Read(func(ln uintptr) bool {
		for {
			fd, acceptErr = acceptCloexec(int(ln))
			if acceptErr != unix.EINTR && acceptErr != unix.ECONNABORTED {
				return acceptErr != unix.EAGAIN
			}
		}
	})
	switch {
	case l.closed.Load():
		if err == nil && acceptErr == nil {
			unix.Close(fd)
		}
		return nil, net.ErrClosed
	case err != nil:
		return nil, err
	case acceptErr != nil:
		return nil, acceptErr
	}
	// FileConn makes a copy, which is closed at exec as well.
	f := os.NewFile(uintptr(fd), "client")
	defer f.Close()
	conn, err := net.FileConn(f)
	if err != nil {
		return nil, err
	}
	return conn.(*net.UnixConn), nil
}

func (l *forkSafeListener) Close() error {
	l.closed.Store(true)
	return l.f.Close()
}

func acceptCloexec(ln int) (int, error) {
	syscall.ForkLock.RLock()
	defer syscall.ForkLock.RUnlock()
	fd, _, err := unix.Accept(ln)
	if err == nil {
		unix.CloseOnExec(fd)
	}
	return fd, err
}
