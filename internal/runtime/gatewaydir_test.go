package runtime

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// hull r2 joins a gateway's control socket only in a directory that belongs
// to the user or root and that nobody else may enter. brig keeps its gateway
// sockets in such a directory, or says why it cannot before it starts one.

// defaultGatewayHome points HOME somewhere short with no gateway directory
// named by the environment, so the gateway directory is the default ~/.brig.
// Short, because a unix socket path is capped at 104 bytes.
func defaultGatewayHome(t *testing.T) (home, dir string) {
	t.Helper()
	home, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(home) })
	t.Setenv("HOME", home)
	t.Setenv("BRIG_GATEWAY_DIR", "")
	t.Setenv("BRIG_GATEWAY_SOCK", "")
	return home, filepath.Join(home, ".brig")
}

// mkdirMode makes dir with exactly mode, whatever the umask.
func mkdirMode(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
}

func modeOf(t *testing.T, dir string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// asOwner makes every gateway directory read as owned by owner, with brig
// running as euid.
func asOwner(t *testing.T, owner uint32, euid int) {
	t.Helper()
	prevOwner, prevEuid := gatewayDirOwner, gatewayDirEuid
	t.Cleanup(func() { gatewayDirOwner, gatewayDirEuid = prevOwner, prevEuid })
	gatewayDirOwner = func(os.FileInfo) uint32 { return owner }
	gatewayDirEuid = func() int { return euid }
}

// startDefaultSharedGateway starts the shared gateway in the default
// directory through a stand-in hull, and fails the test unless it comes up.
func startDefaultSharedGateway(t *testing.T) {
	t.Helper()
	sock, err := gatewaySocket()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { killGatewaysOn(sock) })
	bin, _ := fakeRuntime(t)
	got, release, err := ensureGateway(bin)
	if err != nil {
		t.Fatalf("the gateway did not start in the default directory: %v", err)
	}
	release()
	if got != sock {
		t.Fatalf("ensureGateway returned %s, want %s", got, sock)
	}
	if !gatewayReachable(sock) {
		t.Fatalf("no gateway answers on %s", sock)
	}
}

// The default ~/.brig is brig's own. Older brigs made it 0755, and a gateway
// started there now would be refused by every hull r2 run that joins it, so
// the start tightens it and goes ahead.
func TestTheDefaultGatewayDirIsMadeOwnerOnly(t *testing.T) {
	_, dir := defaultGatewayHome(t)
	mkdirMode(t, dir, 0o755)

	startDefaultSharedGateway(t)

	if got := modeOf(t, dir); got != 0o700 {
		t.Errorf("the default gateway directory is %#o after a start, want 0700", got)
	}
}

// Negative: a directory the user named is the user's, and brig does not
// change its mode. One others may enter is refused before anything is
// started or written there: no gateway process, no lease, no log.
func TestAGatewayDirOthersMayEnterIsRefusedBeforeAnyGatewayStarts(t *testing.T) {
	for _, env := range []string{"BRIG_GATEWAY_DIR", "BRIG_GATEWAY_SOCK"} {
		for _, mode := range []os.FileMode{0o755, 0o750, 0o701, 0o777} {
			t.Run(env+"/"+strconv.FormatUint(uint64(mode), 8), func(t *testing.T) {
				dir, err := os.MkdirTemp("/tmp", "brig-gd-")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.RemoveAll(dir) })
				mkdirMode(t, dir, mode)
				t.Setenv("BRIG_GATEWAY_DIR", "")
				t.Setenv("BRIG_GATEWAY_SOCK", "")
				if env == "BRIG_GATEWAY_DIR" {
					t.Setenv(env, dir)
				} else {
					t.Setenv(env, filepath.Join(dir, "gw.sock"))
				}
				bin, marker := fakeRuntime(t)

				_, _, sharedErr := ensureGateway(bin)
				_, isolatedErr := ensureIsolatedGateway(bin, macGatewayPath, "brig-wide", 0, Egress{})
				for what, err := range map[string]error{"shared": sharedErr, "isolated": isolatedErr} {
					if err == nil {
						t.Fatalf("the %s gateway started in a directory at %#o", what, mode)
					}
					msg := err.Error()
					for _, want := range []string{dir, "%#o", "chmod 700 " + dir, "BRIG_GATEWAY_DIR", "nobody else may enter"} {
						if want == "%#o" {
							want = "0" + strconv.FormatUint(uint64(mode), 8)
						}
						if !strings.Contains(msg, want) {
							t.Errorf("the %s refusal does not name %q: %s", what, want, msg)
						}
					}
				}
				if _, err := os.Stat(marker); err == nil {
					t.Error("hull was run although the gateway directory was refused")
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				for _, e := range entries {
					t.Errorf("a refused gateway directory gained %s", e.Name())
				}
				if got := modeOf(t, dir); got != mode {
					t.Errorf("brig changed a directory the user named from %#o to %#o", mode, got)
				}
			})
		}
	}
}

// Negative: a directory that belongs to somebody else is refused, even at
// 0700 and even as the default ~/.brig, which is then left as it is. Another
// user could put a socket of their own there.
func TestAGatewayDirOfAnotherUserIsRefused(t *testing.T) {
	euid := os.Geteuid()
	other := uint32(euid + 4242)

	t.Run("named", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "brig-gd-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		t.Setenv("BRIG_GATEWAY_DIR", dir)
		t.Setenv("BRIG_GATEWAY_SOCK", "")
		asOwner(t, other, euid)
		bin, marker := fakeRuntime(t)

		_, _, err = ensureGateway(bin)
		if err == nil {
			t.Fatal("a gateway started in a directory of another user")
		}
		for _, want := range []string{dir, "uid " + strconv.FormatUint(uint64(other), 10), "BRIG_GATEWAY_DIR"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the refusal does not name %q: %v", want, err)
			}
		}
		if _, err := os.Stat(marker); err == nil {
			t.Error("hull was run although the gateway directory was refused")
		}
	})

	t.Run("default", func(t *testing.T) {
		_, dir := defaultGatewayHome(t)
		mkdirMode(t, dir, 0o755)
		asOwner(t, other, euid)

		if err := ensureGatewayDir(dir); err == nil {
			t.Fatal("a default gateway directory of another user was accepted")
		}
		if got := modeOf(t, dir); got != 0o755 {
			t.Errorf("brig changed the mode of another user's directory to %#o", got)
		}
	})

	// SUDO_UID names the user sudo ran brig for, and counts only while brig
	// runs as root. A user who sets it by hand gains nothing.
	t.Run("sudo uid without root", func(t *testing.T) {
		dir, err := os.MkdirTemp("/tmp", "brig-gd-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		t.Setenv("BRIG_GATEWAY_DIR", dir)
		t.Setenv("SUDO_UID", strconv.FormatUint(uint64(other), 10))
		asOwner(t, other, 1000)

		if err := ensureGatewayDir(dir); err == nil {
			t.Fatal("SUDO_UID made another user's directory trusted for a brig not running as root")
		}
	})
}

// The owners hull trusts: the user, root, and under sudo the user sudo ran
// for. Anyone else is refused.
func TestRootAndTheSudoCallerOwnATrustedGatewayDir(t *testing.T) {
	cases := []struct {
		name    string
		owner   uint32
		euid    int
		sudoUID string
		ok      bool
	}{
		{"the user", 501, 501, "", true},
		{"root", 0, 501, "", true},
		{"the sudo caller under root", 501, 0, "501", true},
		{"root under sudo", 0, 0, "501", true},
		{"another user under root", 502, 0, "501", false},
		{"another user", 502, 501, "", false},
		{"the sudo uid without root", 502, 501, "502", false},
		{"a malformed sudo uid", 501, 0, "x501", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir, err := os.MkdirTemp("/tmp", "brig-gd-")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			t.Setenv("BRIG_GATEWAY_DIR", dir)
			t.Setenv("BRIG_GATEWAY_SOCK", "")
			t.Setenv("SUDO_UID", tc.sudoUID)
			asOwner(t, tc.owner, tc.euid)

			err = ensureGatewayDir(dir)
			if tc.ok && err != nil {
				t.Errorf("refused: %v", err)
			}
			if !tc.ok && err == nil {
				t.Error("accepted a directory owned by uid", tc.owner)
			}
		})
	}
}

// Under sudo the workspace setup can create ~/.brig as the caller's at 0755
// before any gateway starts. That directory is the caller's own default, and
// a root brig tightens it as it would its own, and the start goes ahead.
func TestTheSudoCallersDefaultGatewayDirIsTightened(t *testing.T) {
	_, dir := defaultGatewayHome(t)
	mkdirMode(t, dir, 0o755)
	t.Setenv("SUDO_UID", "4242")
	asOwner(t, 4242, 0)

	startDefaultSharedGateway(t)

	if got := modeOf(t, dir); got != 0o700 {
		t.Errorf("the sudo caller's default gateway directory is %#o after a start, want 0700", got)
	}
}

// A directory that does not exist yet is created owner-only, named or not.
func TestAMissingGatewayDirIsCreatedOwnerOnly(t *testing.T) {
	t.Run("named", func(t *testing.T) {
		parent, err := os.MkdirTemp("/tmp", "brig-gd-")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(parent) })
		dir := filepath.Join(parent, "a", "gw")
		t.Setenv("BRIG_GATEWAY_DIR", dir)
		t.Setenv("BRIG_GATEWAY_SOCK", "")

		if err := ensureGatewayDir(dir); err != nil {
			t.Fatal(err)
		}
		if got := modeOf(t, dir); got != 0o700 {
			t.Errorf("a created gateway directory is %#o, want 0700", got)
		}
	})
	t.Run("default", func(t *testing.T) {
		_, dir := defaultGatewayHome(t)
		startDefaultSharedGateway(t)
		if got := modeOf(t, dir); got != 0o700 {
			t.Errorf("a created default gateway directory is %#o, want 0700", got)
		}
	})
}
