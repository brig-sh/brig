package divert

import (
	"net/netip"
	"strings"
	"testing"
)

func TestPreambleIsOneExactLine(t *testing.T) {
	got, err := Preamble(netip.MustParseAddrPort("160.79.104.10:443"), netip.MustParseAddrPort("10.4.1.2:51234"))
	if err != nil {
		t.Fatal(err)
	}
	if want := "BRIG-DIVERT/1 160.79.104.10 443 10.4.1.2 51234\n"; string(got) != want {
		t.Errorf("Preamble = %q, want %q", got, want)
	}
}

// IPv6 is written without brackets or a zone, and an IPv4 address mapped into
// IPv6 as plain IPv4, which is what netip.Addr.String gives for each.
func TestPreambleWritesTheContractsAddressForm(t *testing.T) {
	dst := netip.AddrPortFrom(netip.MustParseAddr("fe80::1%eth0"), 443)
	src := netip.MustParseAddrPort("[::ffff:10.4.1.2]:40000")
	got, err := Preamble(dst, src)
	if err != nil {
		t.Fatal(err)
	}
	if want := "BRIG-DIVERT/1 fe80::1 443 10.4.1.2 40000\n"; string(got) != want {
		t.Errorf("Preamble = %q, want %q", got, want)
	}
	// The longest preamble, two full IPv6 addresses, fits.
	long := netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe")
	got, err = Preamble(netip.AddrPortFrom(long, 65535), netip.AddrPortFrom(long, 65535))
	if err != nil || len(got) > MaxPreamble {
		t.Errorf("the longest preamble is %d bytes: %v", len(got), err)
	}
	if _, err := Preamble(netip.AddrPort{}, src); err == nil {
		t.Error("Preamble accepted an empty destination")
	}
	if _, err := Preamble(netip.AddrPortFrom(long, 0), src); err == nil {
		t.Error("Preamble accepted a destination on port 0, which ParsePreamble refuses")
	}
}

func TestParsePreambleReadsWhatPreambleWrites(t *testing.T) {
	for _, c := range [][2]string{
		{"160.79.104.10:443", "10.4.1.2:51234"},
		{"[2001:db8::1]:443", "[2001:db8::2]:1"},
	} {
		dst, src := netip.MustParseAddrPort(c[0]), netip.MustParseAddrPort(c[1])
		line, err := Preamble(dst, src)
		if err != nil {
			t.Fatal(err)
		}
		gd, gs, err := ParsePreamble(line)
		if err != nil || gd != dst || gs != src {
			t.Errorf("ParsePreamble(%q) = %s %s %v", line, gd, gs, err)
		}
	}
}

func TestParsePreambleRefusesWhatPreambleNeverWrites(t *testing.T) {
	for _, line := range []string{
		"BRIG-DIVERT/1 1.2.3.4 443 10.4.1.2 5",
		"BRIG-DIVERT/2 1.2.3.4 443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 1.2.3.4 443 10.4.1.2 5 extra\n",
		"BRIG-DIVERT/1  1.2.3.4 443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 1.2.3.4 0443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 1.2.3.4 65536 10.4.1.2 5\n",
		// No connection goes to or comes from port 0.
		"BRIG-DIVERT/1 1.2.3.4 0 10.4.1.2 5\n",
		"BRIG-DIVERT/1 1.2.3.4 443 10.4.1.2 0\n",
		"BRIG-DIVERT/1 [2001:db8::1] 443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 2001:DB8::1 443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 fe80::1%eth0 443 10.4.1.2 5\n",
		"BRIG-DIVERT/1 1.2.3.4 443 10.4.1.2 5\r\n",
		"BRIG-DIVERT/1 1.2.3.4 443 10.4.1.2 " + strings.Repeat("5", 200) + "\n",
	} {
		if _, _, err := ParsePreamble([]byte(line)); err == nil {
			t.Errorf("ParsePreamble accepted %q", line)
		}
	}
}
