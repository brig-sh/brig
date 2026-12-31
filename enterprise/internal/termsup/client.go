// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package termsup

import (
	"bufio"
	"errors"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"sync"
)

// Client is one connection to a supervisor. Send and Next may be called at the
// same time.
type Client struct {
	conn *net.UnixConn
	r    *bufio.Reader
	mu   sync.Mutex
}

// Dial connects to the supervisor of dir. It refuses a directory another user
// can write in, anything but this user's 0600 socket at the socket's name, a
// symlink included, and a supervisor that is not this user's.
func Dial(dir string) (*Client, error) {
	root, err := openDir(dir, false)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	fi, err := root.Lstat(socketName)
	if err != nil {
		return nil, err
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return nil, errNotSocket
	}
	if fi.Mode().Perm() != 0o600 || !owned(fi) {
		return nil, errors.New("termsup: the socket is not a 0600 one of this user")
	}
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: filepath.Join(dir, socketName), Net: "unix"})
	if err != nil {
		return nil, err
	}
	if uid, err := peerUID(conn); err != nil || uid != os.Getuid() {
		conn.Close()
		return nil, errors.New("termsup: the supervisor is not a process of this user")
	}
	return &Client{conn: conn, r: bufio.NewReader(conn)}, nil
}

// Send sends one message.
//
// The supervisor takes the messages of a connection in order. While the program
// does not read its terminal, input past what the supervisor queues waits, and
// so does what the same connection sends after it. Input and an Interrupt of
// other connections wait too, as all share one queue. An End, a Terminate, a
// HangUp or a Resize on another connection does not. A client that closes while
// its input waits loses that input and what it typed after it.
func (c *Client) Send(m Message) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return writeMessage(c.conn, m)
}

// Next waits for the next message of the supervisor. It returns io.EOF once the
// supervisor has gone.
func (c *Client) Next() (Message, error) { return readMessage(c.r) }

// Close drops the connection. The program is not affected.
func (c *Client) Close() error { return c.conn.Close() }
