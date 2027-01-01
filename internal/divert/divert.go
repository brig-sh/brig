// Package divert holds the contract by which a guest's TCP connections are
// handed to brig's injector.
//
// A diverted destination is a host and a port, such as brig.internal's
// address on port 443. A guest connection to it must reach the injector
// (cmd/brig-broker), which serves it. The connection must never be routed to
// the destination directly.
//
// hull's network gateway, on macOS and on Linux, diverts such a connection to
// the injector's unix socket after a one-line preamble. The preamble and the
// socket are the divert contract. See Preamble.
package divert

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
)

// Magic starts every preamble. The number is the version of the contract.
const Magic = "BRIG-DIVERT/1"

// MaxPreamble is the longest preamble, newline included.
const MaxPreamble = 160

// Preamble returns the line the diverter writes to the injector before the
// guest's bytes:
//
//	BRIG-DIVERT/1 <dst-ip> <dst-port> <src-ip> <src-port>\n
//
// dst is where the guest connection was going, and src is the guest's end.
// The addresses are in netip.Addr.String form, with no zone and IPv4 not
// mapped into IPv6.
func Preamble(dst, src netip.AddrPort) ([]byte, error) {
	if !dst.IsValid() || !src.IsValid() || dst.Port() == 0 || src.Port() == 0 {
		return nil, errors.New("a divert preamble needs both ends of the connection, each with a port")
	}
	da, sa := dst.Addr().Unmap().WithZone(""), src.Addr().Unmap().WithZone("")
	line := fmt.Sprintf("%s %s %d %s %d\n", Magic, da, dst.Port(), sa, src.Port())
	if len(line) > MaxPreamble {
		return nil, fmt.Errorf("the divert preamble is %d bytes, above %d", len(line), MaxPreamble)
	}
	return []byte(line), nil
}

// ParsePreamble reads a preamble line, newline included. It accepts only the
// exact form Preamble writes: each address as netip.Addr.String prints it,
// and each port in decimal with no leading zero and not 0. The injector
// reads the preamble with it too.
func ParsePreamble(line []byte) (dst, src netip.AddrPort, err error) {
	if len(line) > MaxPreamble {
		return dst, src, fmt.Errorf("the divert preamble is longer than %d bytes", MaxPreamble)
	}
	text, ok := strings.CutSuffix(string(line), "\n")
	if !ok {
		return dst, src, errors.New("the divert preamble does not end in a newline")
	}
	f := strings.Split(text, " ")
	if len(f) != 5 || f[0] != Magic {
		return dst, src, fmt.Errorf("%q is not a %s preamble", text, Magic)
	}
	if dst, err = addrPort(f[1], f[2]); err != nil {
		return dst, src, err
	}
	if src, err = addrPort(f[3], f[4]); err != nil {
		return dst, src, err
	}
	return dst, src, nil
}

// ReadPreamble reads the preamble from r one byte at a time, so that no byte
// of the guest's stream after it is consumed. It reads at most MaxPreamble
// bytes, and returns io.EOF from an r that ends before the first.
func ReadPreamble(r io.Reader) (dst, src netip.AddrPort, err error) {
	var buf [MaxPreamble]byte
	for n := range buf {
		if _, err := io.ReadFull(r, buf[n:n+1]); err != nil {
			if n > 0 && err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return dst, src, err
		}
		if buf[n] == '\n' {
			return ParsePreamble(buf[:n+1])
		}
	}
	return dst, src, fmt.Errorf("the divert preamble is longer than %d bytes", MaxPreamble)
}

func addrPort(addr, port string) (netip.AddrPort, error) {
	a, err := netip.ParseAddr(addr)
	if err != nil || a.Zone() != "" || a.String() != addr {
		return netip.AddrPort{}, fmt.Errorf("%q is not an address in its canonical form", addr)
	}
	p, err := strconv.ParseUint(port, 10, 16)
	if err != nil || p == 0 || strconv.FormatUint(p, 10) != port {
		return netip.AddrPort{}, fmt.Errorf("%q is not a port in decimal", port)
	}
	return netip.AddrPortFrom(a, uint16(p)), nil
}
