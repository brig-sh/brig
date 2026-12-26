package egress

import "testing"

// DivertAllow is the one derivation of the allows wrap gives the diverted
// hosts at boot.
func TestDivertAllow(t *testing.T) {
	for host, want := range map[string]string{
		"api.example.test": "host=api.example.test",
		"203.0.113.9":      "cidr=203.0.113.9/32",
		"2001:db8::9":      "cidr=2001:db8::9/128",
		"169.254.170.2":    "",
		"fe80::1":          "",
	} {
		name, cidr, ok := DivertAllow(host)
		got := ""
		switch {
		case ok && cidr.IsValid() && name == "":
			got = "cidr=" + cidr.String()
		case ok && !cidr.IsValid():
			got = "host=" + name
		case ok:
			got = "both"
		}
		if got != want {
			t.Errorf("DivertAllow(%q) = %q, want %q", host, got, want)
		}
	}
}
