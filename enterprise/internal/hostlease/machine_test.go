// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostlease

import (
	"errors"
	"io/fs"
	"strings"
	"testing"
)

const ioregSample = `+-o Root  <class IORegistryEntry, id 0x100000100, retain 31>
  +-o MacBookPro18,3  <class IOPlatformExpertDevice, id 0x10000020f, registered, matched, active, busy 0 (111 ms), retain 40>
    {
      "IOPolledInterface" = "AppleARMWatchdogTimerHibernateHandler is not serializable"
      "#address-cells" = <02000000>
      "AAPL,phandle" = <01000000>
      "serial-number" = <432a3330464b46544a4400000000000000000000>
      "IOBusyInterest" = "IOCommand is not serializable"
      "target-type" = <"J316s">
      "model" = <"MacBookPro18,3">
      "IOPlatformSerialNumber" = "F2K30FKFTJD"
      "IOPlatformUUID" = "9F3C7A52-1B64-4D0E-8A71-5C2E6B0D4F18"
      "manufacturer" = <"Apple Inc.">
    }
`

func TestParseIORegValue(t *testing.T) {
	cases := []struct {
		name, out, key, want string
	}{
		{"uuid", ioregSample, "IOPlatformUUID", "9F3C7A52-1B64-4D0E-8A71-5C2E6B0D4F18"},
		{"serial", ioregSample, "IOPlatformSerialNumber", "F2K30FKFTJD"},
		{"key missing", "{\n  \"model\" = \"x\"\n}\n", "IOPlatformUUID", ""},
		{"key is a prefix of another", `"IOPlatformUUIDX" = "abc"`, "IOPlatformUUID", ""},
		{"garbage", "\x00\xff not ioreg \"IOPlatformUUID\" nonsense", "IOPlatformUUID", ""},
		{"empty output", "", "IOPlatformUUID", ""},
		{"empty value", `  "IOPlatformUUID" = ""`, "IOPlatformUUID", ""},
		{"value with a quote or space", `  "IOPlatformUUID" = "a b"`, "IOPlatformUUID", ""},
		{"value too long", `  "IOPlatformUUID" = "` + strings.Repeat("a", 65) + `"`, "IOPlatformUUID", ""},
		{"crlf", "  \"IOPlatformUUID\" = \"AB-12\"\r\n", "IOPlatformUUID", "AB-12"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ParseIORegValue([]byte(c.out), c.key); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestParseMachineIDFile(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	cases := []struct{ name, in, want string }{
		{"trailing newline", id + "\n", id},
		{"no newline", id, id},
		{"empty", "", ""},
		{"only newline", "\n", ""},
		{"two lines", id + "\nsecond\n", ""},
		{"garbage", "not an id!\n", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := ParseMachineIDFile([]byte(c.in)); got != c.want {
				t.Errorf("got %q, want %q", got, c.want)
			}
		})
	}
}

func TestMachineIDBySystem(t *testing.T) {
	const id = "0123456789abcdef0123456789abcdef"
	ioreg := func(out string, err error) func() ([]byte, error) {
		return func() ([]byte, error) { return []byte(out), err }
	}
	files := func(m map[string]string) func(string) ([]byte, error) {
		return func(p string) ([]byte, error) {
			if v, ok := m[p]; ok {
				return []byte(v), nil
			}
			return nil, fs.ErrNotExist
		}
	}
	cases := []struct {
		name    string
		goos    string
		ioreg   func() ([]byte, error)
		files   map[string]string
		want    string
		wantErr string
	}{
		{"darwin", "darwin", ioreg(ioregSample, nil), nil, "9F3C7A52-1B64-4D0E-8A71-5C2E6B0D4F18", ""},
		{"darwin without the key", "darwin", ioreg("{}", nil), nil, "", "IOPlatformUUID"},
		{"darwin ioreg fails", "darwin", ioreg("", errors.New("boom")), nil, "", "boom"},
		{"linux etc", "linux", nil, map[string]string{"/etc/machine-id": id + "\n"}, id, ""},
		{"linux falls back to dbus", "linux", nil, map[string]string{"/var/lib/dbus/machine-id": id + "\n"}, id, ""},
		{"linux empty etc falls back", "linux", nil, map[string]string{"/etc/machine-id": "", "/var/lib/dbus/machine-id": id}, id, ""},
		{"linux both empty", "linux", nil, map[string]string{"/etc/machine-id": "\n"}, "", "missing or empty"},
		{"windows", "windows", nil, nil, "", "not supported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := machineID(c.goos, c.ioreg, files(c.files))
			if c.wantErr != "" {
				if err == nil || (!strings.Contains(err.Error(), c.wantErr) && !(c.goos == "windows" && errors.Is(err, ErrUnsupported))) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
				return
			}
			if err != nil || got != c.want {
				t.Errorf("got %q, %v; want %q", got, err, c.want)
			}
		})
	}
}
