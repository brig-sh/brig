package runtime

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/brig-sh/brig/api/policy/v1alpha1"
)

// The hvi backend brings no network of its own. Its built-in stack answers
// ARP and ICMP and resolves DNS through the host, but TCP is observed and
// never forwarded -- a guest that looks online right up until its first
// connection, which is the worst shape a network failure can take. Real
// egress comes from hull's user-mode gateway (gvisor netstack), so on hvi
// brig owns that gateway's lifecycle rather than leaving it to the user.
//
// There are two kinds of gateway here, one per posture:
//
//   - shared: one gateway for the host, serving every sandbox that asked for
//     the shared network. It is host-wide: every brig state dir and every
//     session on this host uses the same socket, so whether anything is on it
//     is read from the process table on macOS (see sharedGatewayProcs), and
//     from the gateway's guest list and hull's instances on hull on Linux,
//     or from the instances alone for a gateway too old to list its guests
//     or whose API socket is gone (see hull.PruneSharedNetwork).
//   - isolated: a gateway per sandbox, each on a /30 of its own out of the
//     same space. No other sandbox is on that network, whatever the backend
//     would have done with a shared one.
//
// isolated is also what a policy needs. An egress policy belongs to a gateway:
// it covers every member of that gateway's network and no rule can name one
// member, so a sandbox that is to answer to rules of its own needs a gateway
// of its own. hull's gateway documentation says exactly that. A sandbox
// carrying a policy is therefore isolated whether or not it asked to be.
//
// An isolated gateway costs one process per running sandbox, measured at
// 28.7 MB resident with no member attached (hull 0.1.0-rc21, arm64). Against
// a guest's gigabytes that is the cheap half of a sandbox, and it is only
// spent while the sandbox runs: `brig stop` and `brig rm` take it with them.
// A sandbox that dies without either leaves its gateway behind, which is
// bounded and self-clearing rather than unbounded: the socket is named after
// the sandbox, so the next run of that sandbox reuses that gateway or replaces
// it, and a sandbox that never runs again has its gateway stopped by the
// `brig rm` that removes it.
//
// vz needs none of this: it gets NAT from vmnet directly.

const (
	// gatewayReadyTimeout bounds the wait for a gateway we just started. It
	// is a local process opening two unix sockets, so this is generous.
	gatewayReadyTimeout = 10 * time.Second
	gatewayPollInterval = 100 * time.Millisecond

	// gatewayStopTimeout bounds the wait for one to go away. Nothing is
	// flushed on the way out, so this only covers process teardown.
	gatewayStopTimeout = 3 * time.Second

	// The virtual network the shared gateway serves. brig passes it explicitly
	// rather than leaning on hull's default: brig also hands out the addresses
	// on it, and an allocator working from a different subnet than the gateway
	// is a failure nobody would find quickly. formatGatewayCIDR derives guest
	// addresses from this rather than repeating it, so the two cannot drift.
	//
	// 198.18.0.0/15 is the range RFC 2544 reserves for network benchmarking.
	// It is never routed on the public internet and almost nothing claims it,
	// which is the property that matters here: a sandbox network that collides
	// with something real takes the workspace's own traffic with it. The
	// obvious candidates all lose. 10.0.0.0/8 is where corporate VPNs and
	// cloud VPCs live, and the previous 10.87.0.0/24 sat one octet from
	// Podman's default 10.88.0.0/16. 172.16.0.0/12 is Docker's, which walks up
	// from 172.17 as networks are created. 192.168.0.0/16 is home routers, and
	// on macOS vmnet already uses 192.168.64.0/24. 100.64.0.0/10 looks unused
	// until you notice Tailscale lives there.
	//
	// The sibling 198.19.0.0/16 is left alone: OrbStack uses it. The isolated
	// networks are the adjacent /24; see isolatedSpace.
	gatewaySubnet = "198.18.0.0/24"
	gatewayAddr   = "198.18.0.1"
	gatewayPrefix = 24

	// Guests start at .2. The gateway is the network address plus one, which
	// is how hull derives it from whatever --gateway-cidr it is given.
	firstGuestHost = 2
	lastGuestHost  = 254
)

// gatewayDir is where the sockets, the logs and the network map live.
//
// BRIG_GATEWAY_SOCK named the single shared socket. It still names it, because
// that gateway still exists; the isolated ones are siblings beside it, and
// BRIG_GATEWAY_DIR moves the lot.
func gatewayDir() (string, error) {
	if d := os.Getenv("BRIG_GATEWAY_DIR"); d != "" {
		return d, nil
	}
	if s := os.Getenv("BRIG_GATEWAY_SOCK"); s != "" {
		return filepath.Dir(s), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no home directory to place the gateway sockets in: %w", err)
	}
	return filepath.Join(home, ".brig"), nil
}

// The owner and the effective uid ensureGatewayDir judges a directory by.
// Tests replace them to play another owner, or root under sudo.
var (
	gatewayDirOwner = func(fi os.FileInfo) uint32 {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			return st.Uid
		}
		return ^uint32(0)
	}
	gatewayDirEuid = os.Geteuid
)

// ensureGatewayDir makes sure the gateway sockets live in a directory nobody
// else may enter, before any gateway is started there or reused from there.
//
// hull r2 joins a control socket only when its directory belongs to the user
// or root and carries no group or other bits (verifyControlSocket): whoever
// serves the socket gets the guest's frames, or picks the loopback port a
// process sandbox may reach, and nobody else may put a socket at that path.
// A gateway started in a wider directory would come up and then be refused
// by every run that names it, so the directory is checked here, where the
// remedy can still be named.
//
// The default ~/.brig is brig's own, and a wider one is tightened: older
// brigs made it 0755, and under sudo the workspace setup can create it as
// the caller's at 0755 before a gateway is ever started. A directory named
// by BRIG_GATEWAY_DIR or BRIG_GATEWAY_SOCK is the user's, and is refused
// rather than changed. As in hull, the user sudo ran brig for (SUDO_UID)
// counts as the user only while brig runs as root.
func ensureGatewayDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("could not create the gateway directory %s: %w", dir, err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("could not read the gateway directory %s: %w", dir, err)
	}
	if !fi.IsDir() {
		return fmt.Errorf("the gateway directory %s is not a directory", dir)
	}
	const remedy = "hull joins a gateway's control socket only in a directory nobody else may enter"
	owner := gatewayDirOwner(fi)
	if !gatewayDirTrusted(owner) {
		return fmt.Errorf("the gateway directory %s belongs to uid %d, not to you or root; %s. "+
			"Set BRIG_GATEWAY_DIR to a directory of your own with mode 0700", dir, owner, remedy)
	}
	mode := fi.Mode().Perm()
	if mode&0o077 == 0 {
		return nil
	}
	if defaultGatewayDir(dir) {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("could not make the gateway directory %s owner-only (mode %#o): %w", dir, mode, err)
		}
		return nil
	}
	return fmt.Errorf("the gateway directory %s has mode %#o, which others may enter; %s. "+
		"Run `chmod 700 %s`, or set BRIG_GATEWAY_DIR to a directory with mode 0700", dir, mode, remedy, dir)
}

func gatewayDirTrusted(owner uint32) bool {
	euid := gatewayDirEuid()
	if euid < 0 {
		return false
	}
	if owner == uint32(euid) || owner == 0 {
		return true
	}
	caller, err := strconv.ParseUint(os.Getenv("SUDO_UID"), 10, 32)
	return euid == 0 && err == nil && uint32(caller) == owner
}

// defaultGatewayDir reports whether dir is ~/.brig, chosen by brig because
// nothing named another.
func defaultGatewayDir(dir string) bool {
	if os.Getenv("BRIG_GATEWAY_DIR") != "" || os.Getenv("BRIG_GATEWAY_SOCK") != "" {
		return false
	}
	def, err := gatewayDir()
	return err == nil && filepath.Clean(def) == filepath.Clean(dir)
}

// gatewaySocket is the control socket of the shared gateway.
//
// One gateway serves every sandbox that asked for the shared network. That is
// not only cheaper than one per VM: members of a single virtual network can
// reach each other, which is what makes two sandboxes able to talk at all.
//
// The network it serves is part of the name. ensureGateway reuses whatever is
// already listening here without asking what network it serves, so a gateway
// left over from a different subnet would be reused for guests that are not
// on it: brig would hand out an address the process on the other end does not
// route, and the sandbox would come up with no network and nothing pointing
// at the cause.
// A different network is a different socket, which also lets sandboxes from
// before a subnet move keep the gateway they were booted against until they
// are removed.
func gatewaySocket() (string, error) {
	if s := os.Getenv("BRIG_GATEWAY_SOCK"); s != "" {
		if sandboxSocketName(s) {
			return "", fmt.Errorf("BRIG_GATEWAY_SOCK %q uses a name reserved for isolated gateways; "+
				"choose a shared socket name that does not match sandbox-*.sock", s)
		}
		return s, nil
	}
	dir, err := gatewayDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "gateway-"+socketTag(gatewaySubnet)+".sock"), nil
}

func sandboxSocketName(sock string) bool {
	// The usual macOS filesystem also resolves case variants to the same name.
	base := strings.ToLower(filepath.Base(sock))
	return strings.HasPrefix(base, "sandbox-") && strings.HasSuffix(base, ".sock")
}

// GatewayLogPath is where the shared gateway's own output is written, beside
// its socket, and IsolatedGatewayLogPath is the same for the gateway serving
// one sandbox alone. ensureGateway and ensureIsolatedGateway open them, and
// `brig logs --gateway` points at them: the gateway logs a boot's network
// failure to a file no command named until now, so a network that never came up
// was invisible unless you already knew the file was there. Both are derived
// from the socket by the same rule startGateway uses, so the writer and the
// reader cannot drift onto two paths.
//
// The shared log stays put; an isolated one does not. clearGatewayRecord
// removes it with the gateway it belongs to, once that gateway is confirmed
// stopped, which is what keeps ~/.brig from growing a file for every sandbox
// ever isolated. So an isolated log is there while its gateway runs -- and
// after one that failed to start, which is the case a reader most needs -- and
// gone once the sandbox is stopped.
func GatewayLogPath() (string, error) {
	sock, err := gatewaySocket()
	if err != nil {
		return "", err
	}
	return gatewayLogPath(sock), nil
}

func IsolatedGatewayLogPath(name string) (string, error) {
	sock, err := isolatedSocket(name)
	if err != nil {
		return "", err
	}
	return gatewayLogPath(sock), nil
}

// socketTag turns a subnet into something that can sit in a filename.
func socketTag(subnet string) string {
	return strings.NewReplacer("/", "_", ".", "-").Replace(subnet)
}

// sockaddrUnMax is what a unix socket path fits in: 104 bytes on macOS,
// counting the trailing NUL. Exceeding it fails at bind, and what the user
// would see is a gateway that never came up after a ten second wait, with
// nothing about the length in the message.
//
// The shared socket never had to think about this, because its name is fixed.
// One named after the sandbox does, because the name is not brig's to bound.
const sockaddrUnMax = 103

// isolatedSocket is the control socket of the gateway serving one sandbox.
//
// Named after the sandbox rather than placed in a directory of its own: the
// path is charged against the limit above, and a directory level costs more of
// that budget than it buys in tidiness.
//
// A name too long to fit is hashed rather than refused. The path stays
// readable for every name that fits, a name that does not still gets a path of
// its own, and it is the same path on every call so the sandbox finds the
// gateway it had.
//
// The subnet is not in the name, as it is for the shared socket. The hazard it
// guards against there is real and unchanged, but an isolated gateway is
// checked against a record of everything it was started to serve -- its
// network and its rules both -- and a name can only carry one of the two. See
// gatewaySpec.
func isolatedSocket(name string) (string, error) {
	dir, err := gatewayDir()
	if err != nil {
		return "", err
	}
	sock := filepath.Join(dir, "sandbox-"+name+".sock")
	if len(qemuGatewaySocket(sock)) <= sockaddrUnMax {
		return sock, nil
	}
	sum := sha256.Sum256([]byte(name))
	sock = filepath.Join(dir, "sandbox-"+hex.EncodeToString(sum[:4])+".sock")
	if len(qemuGatewaySocket(sock)) > sockaddrUnMax {
		return "", fmt.Errorf("the gateway directory %s is too deep for a unix socket: "+
			"a path there exceeds the %d bytes one fits in. Set BRIG_GATEWAY_DIR to "+
			"somewhere shorter", dir, sockaddrUnMax)
	}
	return sock, nil
}

// qemuGatewaySocket mirrors hull's own derivation. hull takes the control
// socket on --gateway-sock and pre-flights this path, so the two have to
// agree; keeping the convention in one function on each side is the best
// available version of that.
func qemuGatewaySocket(controlSock string) string { return controlSock + ".qemu" }

// The files kept beside a socket. The pid and the spec belong to an isolated
// gateway -- which process is serving it, and what that process was started to
// serve; the log belongs to every gateway.
//
// A log per socket rather than one for the lot. There is a gateway per
// isolated sandbox now, and a single file would interleave them, which costs
// exactly what a log is for: the run that failed is the one you cannot pick
// out of it. It is also what the "did not come up" error points at, and
// pointing every sandbox at the same file would send a reader to the wrong
// gateway's output.
func gatewayPIDPath(sock string) string  { return strings.TrimSuffix(sock, ".sock") + ".pid" }
func gatewaySpecPath(sock string) string { return strings.TrimSuffix(sock, ".sock") + ".spec" }
func gatewayLogPath(sock string) string  { return strings.TrimSuffix(sock, ".sock") + ".log" }

// ensureGateway returns the control socket of the shared gateway, starting one
// if nothing answers on it, and a release the caller runs once `hull run` has
// returned.
//
// Readiness is judged on the QEMU stream socket rather than the control
// socket, because that is the one hull dials before boot and the one hvi
// shuttles frames over. A gateway whose control socket exists but whose
// stream socket does not is not yet usable.
//
// A gateway started by a brig from before port publishing has no --api, and
// it can never publish a port. After an upgrade it is still the
// gateway every boot finds here, so it is replaced when nothing is on it.
// With a sandbox on it, it is kept: stopping it takes that sandbox's network,
// and reconcilePublications refuses only a boot that publishes.
//
// This runs before `hull run`, so the sandbox being booted is not yet in the
// process table. The lease stands in for it until the release. See
// leaseSharedGateway.
func ensureGateway(bin string) (string, func(), error) { return ensureSharedGateway(bin, true) }

// ensureSharedGateway is ensureGateway. membersSeen says whether the process
// table shows the guests on the gateway, which it does on macOS, where hvi's
// argv names the socket. On hull on Linux it does not: urunc binds the socket
// into hvi's root and hvi names it there, at a path every gateway guest
// shares. With no way to tell an unused gateway from one with guests, an old
// one is reused rather than stopped, and an upgrade of hull leaves it running.
// One reused there may serve no /forwards API, or have lost its API socket,
// and a run that publishes through it is refused by linuxUnpublishable. That
// refusal names `brig rm --all`, because PruneSharedNetwork stops such a
// gateway once hull lists no instance on it, and a boot here never does.
func ensureSharedGateway(bin string, membersSeen bool) (string, func(), error) {
	sock, err := gatewaySocket()
	if err != nil {
		return "", nil, err
	}
	if err := ensureGatewayDir(filepath.Dir(sock)); err != nil {
		return "", nil, err
	}
	lease, release, err := leaseSharedGateway(sock)
	if err != nil {
		return "", nil, err
	}
	if gatewayReachable(sock) {
		// The API answering is the common case, and it costs no ps.
		if !membersSeen || !apiMissing(sock) || !stopOldGateway(sock, lease) {
			return sock, release, nil
		}
		// Something still answers: a stop that failed, or a gateway another
		// brig started in the meantime. Either is reused.
		if gatewayReachable(sock) {
			return sock, release, nil
		}
	}
	if _, err := startGateway(bin, sock, gatewaySubnet, gatewayAddr, Egress{}, ""); err != nil {
		release()
		return "", nil, err
	}
	return sock, release, nil
}

// leaseSharedGateway marks one boot as on the shared gateway, and returns the
// lease file and its release.
//
// A boot looks at the gateway, installs its forwards, fetches boot assets and
// only then starts `hull run`, the first process that names the socket. The
// fetch takes seconds. A `brig rm --all` in another session in that window
// sees no sandbox on the gateway and stops it, and the boot comes up with no
// network. The lease closes that window: a file beside the socket, locked for
// as long as the boot holds it. A lock goes with its process, so a brig that
// crashed mid-boot holds nothing. A name of its own per lease, because brigd
// boots several sandboxes from one process, and two locks on one file in one
// process conflict.
//
// It is created under the gateway lock, so a prune that is between reading
// the leases and signalling the gateway finishes before this boot looks at
// the socket.
func leaseSharedGateway(sock string) (string, func(), error) {
	unlock, err := flock(sock)
	if err != nil {
		return "", nil, fmt.Errorf("could not lock the network gateway directory: %w", err)
	}
	defer unlock()
	f, err := os.CreateTemp(filepath.Dir(sock), filepath.Base(sock)+leaseInfix+"*")
	if err != nil {
		return "", nil, fmt.Errorf("could not hold the network gateway for this boot: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return "", nil, fmt.Errorf("could not hold the network gateway for this boot: %w", err)
	}
	// Removed before the unlock, so nobody finds it unlocked and takes it for
	// one left by a crash.
	return f.Name(), func() {
		_ = os.Remove(f.Name())
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}

// leaseInfix sits between the socket's name and a lease's own part.
const leaseInfix = ".boot-"

// bootsInFlight reports whether a boot other than own holds a lease on sock.
// A lease whose lock can be taken has no holder, and it is removed. One that
// cannot be opened or tested counts as held: nobody can say it is not.
//
// Called under the gateway lock, which makes the removal safe. A lease is
// created and locked under the same lock, so none is ever seen between the
// two.
func bootsInFlight(sock, own string) bool {
	entries, err := os.ReadDir(filepath.Dir(sock))
	if err != nil {
		return !errors.Is(err, os.ErrNotExist)
	}
	prefix := filepath.Base(sock) + leaseInfix
	// Compared by name, because own is the path os.CreateTemp returned, and
	// that is ./gw.sock.boot-N for a relative socket where filepath.Join
	// below gives gw.sock.boot-N. The boot would take its own lease for
	// another's and never replace the old gateway.
	ownName := ""
	if own != "" {
		ownName = filepath.Base(own)
	}
	held := false
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), prefix) || e.Name() == ownName {
			continue
		}
		path := filepath.Join(filepath.Dir(sock), e.Name())
		f, err := os.Open(path)
		if err != nil {
			held = true
			continue
		}
		if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
			held = true
		} else {
			_ = os.Remove(path)
			_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		}
		_ = f.Close()
	}
	return held
}

// apiMissing reports whether nothing can be listening on the gateway's API
// socket: the file is not there, or nothing accepts on it. Any other failure
// says nothing about how the gateway was started, so it is not read as old.
func apiMissing(sock string) bool {
	conn, err := net.DialTimeout("unix", gatewayAPISocket(sock), 2*time.Second)
	if err == nil {
		_ = conn.Close()
		return false
	}
	return errors.Is(err, syscall.ENOENT) || errors.Is(err, syscall.ECONNREFUSED)
}

// stopOldGateway stops the shared gateway on sock if it was started without
// --api and no sandbox is on it, and reports whether it did. own is this
// boot's lease, which is not another boot on the gateway.
//
// Only a process started without --api is ever signalled. A gateway with
// --api whose API does not answer yet is one another brig started a moment
// ago, and stopping it breaks that brig's boot. So two brigs booting at
// once cannot stop each other's gateway, and this can happen once per host,
// at the first boot after an upgrade.
//
// Only the process listening on the socket is signalled, and its own argv is
// what says whether it was started without --api. See listeningGateway.
//
// A process table that cannot be read leaves the gateway alone: nobody can
// say it is unused.
func stopOldGateway(sock, own string) bool {
	unlock, err := flock(sock)
	if err != nil {
		return false
	}
	defer unlock()
	if bootsInFlight(sock, own) {
		return false
	}
	procs, err := listProcesses()
	if err != nil {
		return false
	}
	gateways, members := sharedGatewayProcs(sock, procs)
	if len(members) > 0 {
		return false
	}
	g, ok := listeningGateway(sock, gateways)
	if !ok || startedWithAPI(g.argv) {
		return false
	}
	return signalGateway(g.pid, func() bool {
		argv, ok := procArgv(g.pid)
		return ok && servesSocket(argv, sock) && !startedWithAPI(argv) || listensOn(g.pid, sock)
	})
}

// listeningGateway picks the one process on sock that brig may signal: the
// one the kernel says is listening on the gateway's QEMU socket, when its argv
// also reads as a gateway on sock.
//
// argv alone is not enough to kill on. Any process of this user can carry
// `network-gateway --socket <sock>` in its argv, and a gateway from brig
// 0.2.0 left no record to check it against. The listener is the process
// actually serving the socket brig owns, whatever else names it. A gateway
// process that is not listening is left running: it serves no sandbox, and
// nobody can say brig started it.
func listeningGateway(sock string, gateways []hostProc) (hostProc, bool) {
	pid, ok := listenerPID(qemuGatewaySocket(sock))
	if !ok {
		return hostProc{}, false
	}
	for _, g := range gateways {
		if g.pid == pid {
			return g, true
		}
	}
	return hostProc{}, false
}

// listenerPID is the pid of the process listening on a unix socket. darwin
// answers only while the connection is up, so a listener that closes the
// moment it accepts can win the race. hull's gateway holds a connection until
// the other end closes it. A few tries cover one that does not.
func listenerPID(path string) (int, bool) {
	for range 3 {
		conn, err := net.DialTimeout("unix", path, 2*time.Second)
		if err != nil {
			return 0, false
		}
		pid, err := peerPID(conn.(*net.UnixConn))
		_ = conn.Close()
		if err == nil && pid > 1 {
			return pid, true
		}
	}
	return 0, false
}

// listensOn reports whether pid is the process listening on the QEMU socket
// of sock.
//
// A stop asks this beside the argv, because the argv goes first. On Linux an
// exiting process reads with an empty /proc/<pid>/cmdline for a millisecond
// or two before it closes its sockets. A gateway counted as gone in that
// window still accepts, so the caller finds the socket answering and keeps a
// gateway that is about to go. A pid that changed hands cannot be listening
// on brig's socket, so the stop still signals only the gateway.
func listensOn(pid int, sock string) bool {
	got, ok := listenerPID(qemuGatewaySocket(sock))
	return ok && got == pid
}

// ensureIsolatedGateway returns the control socket of the gateway serving this
// sandbox alone, starting one if nothing answers on it.
//
// path is the run path a refusal names. hull on macOS and hull on Linux start
// the same gateway, but a user is told the remedy of the path they are on.
//
// A gateway already running to serve something else is replaced rather than
// reused. Its network and its rules are both read once, when it starts, so a
// running one cannot be told a new rule or moved to another subnet -- and
// reusing it would enforce the policy as it stood when the sandbox last
// booted, or route guests on a network the process on the other end does not
// serve. Restarting is safe here because this runs before the guest attaches.
func ensureIsolatedGateway(bin string, path RunPath, name string, index int, policy Egress) (string, error) {
	sock, err := isolatedSocket(name)
	if err != nil {
		return "", err
	}
	if err := ensureGatewayDir(filepath.Dir(sock)); err != nil {
		return "", err
	}
	want := gatewaySpec(index, policy)
	if gatewayReachable(sock) && recordedSpec(sock) == want {
		return sock, nil
	}
	// Below the reuse check, so the common path -- the same sandbox restarted
	// under the same policy -- does not pay for a probe process on every boot.
	if policy.Filtered() {
		if err := gatewayEnforcesOn(bin, path); err != nil {
			return "", err
		}
	}
	if policy.Divert.Requested() {
		if err := gatewayDivertsOn(bin, path); err != nil {
			return "", err
		}
	}
	if policy.Divert.linkLocal() {
		if err := probeLinkLocalOn(bin, path); err != nil {
			return "", err
		}
	}
	// A gateway serving something else has to be gone before the replacement
	// starts, and gone is not the same as asked to go. shutDownGateway is best
	// effort: the record can be missing, the pid can belong to something else,
	// hull can outlive the grace period. Any of those leaves the old process
	// listening -- and startGateway judges success on the socket answering, so
	// the old one would satisfy it while the new one died unseen on "socket is
	// in use". The boot would then run under the previous rules with the new
	// ones recorded beside it, which NetworkStale reads as current, so it would
	// never be corrected.
	if gatewayReachable(sock) {
		shutDownGateway(name)
		if gatewayReachable(sock) {
			return "", fmt.Errorf("the gateway serving %s is still running and could not be "+
				"stopped, so it cannot be replaced with one that serves the network and rules "+
				"this run asks for. Stop the sandbox with `brig stop %s`, or kill the process "+
				"holding %s", name, name, qemuGatewaySocket(sock))
		}
	}
	sock, err = startGateway(bin, sock, sandboxSubnet(index), sandboxGatewayIP(index), policy, want)
	// A gateway that takes --divert and does not come up with it diverts
	// nothing, and the guest's connections go nowhere brig serves. That is a
	// refusal of the route, with exit 7.
	if err != nil && policy.Divert.Requested() {
		prop, without := policy.Divert.refusal()
		return "", &CapabilityError{Property: prop, Path: path,
			State: Unknown, Why: "the network gateway that diverts the route's connections did not start",
			Remedy: "Read the gateway log, or " + without, Err: err}
	}
	return sock, err
}

// startGateway runs one gateway and waits for it to answer.
//
// spec is what it was started to serve, recorded beside the socket for an
// isolated gateway and empty for the shared one. The shared gateway needs no
// record: its network is in its name and it carries no rules. ensureGateway
// says when it is replaced.
func startGateway(bin, sock, subnet, gatewayIP string, policy Egress, spec string) (string, error) {
	if err := ensureGatewayDir(filepath.Dir(sock)); err != nil {
		return "", err
	}

	// A stale socket file left by a crashed gateway is hull's problem, not
	// ours: it claims the path and removes a file nothing is listening on.
	logPath := gatewayLogPath(sock)
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return "", fmt.Errorf("could not open the gateway log: %w", err)
	}
	defer func() { _ = logFile.Close() }()

	args := []string{"network-gateway",
		"--socket", sock,
		"--qemu-socket", qemuGatewaySocket(sock),
		// Explicit, though the shared pair are hull's defaults: brig hands out
		// the addresses on this network, so the two must agree by construction
		// rather than by both happening to default the same way.
		"--subnet", subnet,
		"--gateway-ip", gatewayIP,
	}
	// The API socket is opened on every gateway, whether or not this run
	// publishes anything: a port published later has to reach a gateway that
	// is already serving guests, and a gateway started without this could only
	// be given one by being restarted. See gatewayapi.go.
	//
	// Every hull release takes --api: network-gateway has had it since
	// v0.1.0-rc3, the first tag. What a hull before rc29 lacks is the
	// /forwards endpoint behind it, and unpublishable and linuxUnpublishable
	// name that.
	args = append(args, "--api", gatewayAPISocket(sock))
	args = append(args, policy.args()...)
	// gatewayIP is one brig derived. Were it not an address, a divert of it
	// would read "invalid IP", which the gateway refuses at start.
	gw, _ := netip.ParseAddr(gatewayIP)
	args = append(args, policy.divertArgs(gw)...)

	cmd := exec.Command(bin, args...)
	cmd.Env = mergeEnv(telemetryEnv(false))
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	// The gateway outlives this brig invocation: it serves a sandbox that is
	// still running when we exit. Put it in its own session so it does not
	// take our terminal's signals with it.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}

	// A start failure is not reported here. Two brig processes racing to boot
	// the first sandbox will both find no gateway and both try to start one;
	// the loser exits with "socket is in use by a running gateway", which is
	// success from where we stand. What matters is whether a gateway is
	// reachable when the wait is over, so that is the only thing checked.
	pid := 0
	if err := cmd.Start(); err == nil {
		pid = cmd.Process.Pid
		go func() { _ = cmd.Wait() }()
	}

	deadline := time.Now().Add(gatewayReadyTimeout)
	for time.Now().Before(deadline) {
		if gatewayReachable(sock) {
			// Recorded only once something is answering, and only for the
			// process that is answering: a record written before the wait
			// would claim a gateway that never came up, and one written for a
			// pid that lost the race would name a process that has exited.
			if spec != "" && pid != 0 && ownsGateway(pid, sock) {
				writeGatewayRecord(sock, pid, spec)
			}
			return sock, nil
		}
		time.Sleep(gatewayPollInterval)
	}
	return "", fmt.Errorf("the network gateway did not come up at %s within %s; see %s",
		sock, gatewayReadyTimeout, logPath)
}

// gatewayProbeTimeout bounds the probe gatewayEnforcesOn runs. Printing help
// takes milliseconds, but the first run of a new binary on macOS can wait on
// the system's security scan: a fresh script took 10.7s on its first run and
// 8ms on its second. The probe refuses on a timeout, so a tight bound refuses
// the first boot after a runtime upgrade. A variable so a test can shorten it.
// docs/policies.md and docs/runtimes.md state the bound in seconds; change
// them with it.
var gatewayProbeTimeout = 30 * time.Second

// gatewayEnforcesOn checks that this runtime's gateway takes egress rules at
// all, and is called only when a policy was asked for. path is the run path a
// refusal names.
//
// The flags arrived after hull 0.1.0-rc21, so a brig new enough to enforce a
// policy can meet a hull that cannot. Without the check the rules reach a
// gateway that rejects the flag it does not know, and what the user sees is a
// sandbox whose network did not come up, with the real reason in a log file
// they have no reason to open. Asked of the binary rather than derived from
// its version string: what matters is whether this hull takes the flag.
//
// A probe that fails refuses the boot. That covers a binary that does not
// run, one that exits non-zero, and one that does not answer in time. The
// help text of a failed probe is not read, even when it lists the flag: a
// wrapper or a broken build can print help and still not start the gateway
// brig is about to hand the rules to. Letting the boot continue was the old
// behaviour, and it booted a sandbox under a policy nothing had confirmed
// (#171).
func gatewayEnforcesOn(bin string, path RunPath) error {
	// A hull that reports what its gateway can do is asked that, and no
	// probe runs. See gatewayReportOf.
	if r, ok := gatewayReportOf(bin); ok {
		if r.EgressDefault {
			return nil
		}
		return noEgressDefault(bin, path)
	}
	probe := bin + " network-gateway --help"
	ctx, cancel := context.WithTimeout(context.Background(), gatewayProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "network-gateway", "--help")
	cmd.Env = mergeEnv(telemetryEnv(false))
	// Without WaitDelay a child the runtime left behind holds the output
	// pipe open past the kill, and the probe hangs anyway. See
	// agentCallWaitDelay.
	cmd.WaitDelay = time.Second
	out, err := cmd.CombinedOutput()
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("no answer within %s", gatewayProbeTimeout)
	}
	// The table answers enforced for hvi and for hull on Linux. This is
	// where that answer meets the binary that starts the gateway on both. A
	// probe that failed confirms neither answer, so it is unknown. A gateway
	// that runs and lacks the flag is known not to enforce.
	if err != nil {
		return &CapabilityError{Property: EgressPolicy, Path: path, State: Unknown,
			Why:    fmt.Sprintf("the probe `%s` failed", probe),
			Remedy: "Fix the runtime, or detach the policy",
			Err:    err}
	}
	if strings.Contains(string(out), "--egress-default") {
		return nil
	}
	return noEgressDefault(bin, path)
}

// gatewayEnforces is gatewayEnforcesOn for the macOS hull, whose gateway runs
// on hvi.
func gatewayEnforces(bin string) error {
	return gatewayEnforcesOn(bin, macGatewayPath)
}

// noEgressDefault is the refusal of a gateway that takes no egress rules,
// whether its help or its report said so. path is the run path it names.
func noEgressDefault(bin string, path RunPath) error {
	return &CapabilityError{Property: EgressPolicy, Path: path, State: CannotEnforce,
		Why:    fmt.Sprintf("the network-gateway of %s has no --egress-default", bin),
		Remedy: "Upgrade the runtime, or detach the policy"}
}

// args is the policy as the gateway's command line takes it. Empty when no
// filtering was asked for, which leaves the gateway's own default: no filter
// at all rather than an empty allowlist.
//
// This is the one place a rule is turned into the gateway's wire spelling, so
// a rule class added to the document has one place to reach the enforcer
// through rather than several that can disagree.
func (e Egress) args() []string {
	if !e.Filtered() {
		return nil
	}
	args := []string{"--egress-default", e.Default}
	for _, r := range e.Allow {
		args = append(args, "--egress-allow", r.arg())
	}
	for _, r := range e.Deny {
		args = append(args, "--egress-deny", r.arg())
	}
	return args
}

// divertArgs is the diverts as the gateway's command line takes them, one
// --divert host:port=socket each. brig.internal is a --host record of the
// gateway's own address gw, and a divert of its port 443. The gateway never
// dials its own address, so its other ports are refused.
func (e Egress) divertArgs(gw netip.Addr) []string {
	var args []string
	for _, r := range e.Divert.on(gw) {
		args = append(args, "--divert", gatewayDivert(r, e.Divert.Socket))
	}
	if e.Divert.BrigInternal {
		args = append(args, "--host", BrigInternalName+"="+gw.String())
		for _, h := range e.Divert.Hosts {
			args = append(args, "--host", h+"="+gw.String())
		}
	}
	return args
}

// gatewayDivert is one route as hull's gateway takes it: host:port=socket.
func gatewayDivert(r DivertRoute, socket string) string {
	return r.arg() + "=" + socket
}

// gatewayDivertsOn checks that this runtime's gateway takes --divert, which
// brig.internal needs. A hull that lacks it refuses the flag at start, so the
// run is refused before the gateway is asked. A probe that fails refuses too,
// for the reason gatewayEnforces gives. path is the run path a refusal names:
// hull on macOS and hull on Linux start the same gateway, and a user is told
// the path they are on.
func gatewayDivertsOn(bin string, path RunPath) error {
	if r, ok := gatewayReportOf(bin); ok {
		if r.Divert {
			return nil
		}
		return helpLacksOn(bin, path, "--divert", "network-gateway")
	}
	return helpListsOn(bin, path, "--divert", "network-gateway")
}

// gatewayDiverts is gatewayDivertsOn for the macOS hull.
func gatewayDiverts(bin string) error {
	return gatewayDivertsOn(bin, macGatewayPath)
}

// linkLocalProbes holds the answer of gatewayDivertsLinkLocal per hull
// binary. The run's refusal check and the gateway's start both ask. It is
// keyed by the binary alone: one binary runs on one OS, so on one run path.
var linkLocalProbes sync.Map

// probeLinkLocalOn is gatewayDivertsLinkLocalOn, asked once per binary for a
// yes or a no. An unknown answer, such as a probe that timed out under load,
// is not kept, so the next run asks again. path is the run path a refusal
// names.
func probeLinkLocalOn(bin string, path RunPath) error {
	if err, ok := linkLocalProbes.Load(bin); ok {
		err, _ := err.(error)
		return err
	}
	if r, ok := gatewayReportOf(bin); ok {
		if r.DivertLinkLocal {
			return nil
		}
		return noLinkLocalDivertOn(bin, path)
	}
	err := gatewayDivertsLinkLocalOn(bin, path)
	var ce *CapabilityError
	if err == nil || errors.As(err, &ce) && ce.State == CannotEnforce {
		linkLocalProbes.Store(bin, err)
	}
	return err
}

// probeLinkLocal is probeLinkLocalOn for the macOS hull.
func probeLinkLocal(bin string) error { return probeLinkLocalOn(bin, macGatewayPath) }

// gatewayDivertsLinkLocalOn checks that this runtime's gateway takes a --divert
// of LinkLocalDivert. An older hull has --divert and refuses a link-local
// address while it parses its flags, so its help cannot tell, and the run
// would be refused only when the sandbox's gateway starts.
//
// The probe hands the gateway the same divert twice. A hull that takes the
// address parses the first and refuses the second as "diverted twice"; one
// that does not refuses the first as link-local. Either exits while it parses
// its flags, before it opens a socket. A hull that got past them would serve
// on the probe's own directory, which is removed after it, and never the
// gateway directory. Any other answer, exit 0 among them, confirms nothing,
// and refuses the run as unknown. path is the run path a refusal names.
func gatewayDivertsLinkLocalOn(bin string, path RunPath) error {
	dir, err := os.MkdirTemp("", "brig-probe")
	if err != nil {
		return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: path, State: Unknown,
			Why:    "brig could not make a directory for the probe of a link-local divert",
			Remedy: "Fix the runtime, or detach the policy", Err: err}
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "p.sock")
	d := gatewayDivert(LinkLocalDivert, sock)
	args := []string{"network-gateway", "--socket", sock, "--divert", d, "--divert", d}
	probe := bin + " " + strings.Join(args, " ")
	ctx, cancel := context.WithTimeout(context.Background(), gatewayProbeTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	// Plumbing, as every probe here is: hull sends no event for it.
	c.Env = mergeEnv(telemetryEnv(false))
	c.WaitDelay = time.Second
	out, err := c.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case ctx.Err() == context.DeadlineExceeded:
		err = fmt.Errorf("no answer within %s", gatewayProbeTimeout)
	case errors.As(err, &exit) && strings.Contains(string(out), "diverted twice"):
		return nil
	case errors.As(err, &exit) && strings.Contains(string(out), "link-local"):
		return noLinkLocalDivertOn(bin, path)
	case err == nil:
		err = errors.New("the gateway took two identical diverts")
	default:
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: path, State: Unknown,
		Why:    fmt.Sprintf("the probe `%s` failed", probe),
		Remedy: "Fix the runtime, or detach the policy", Err: err}
}

// gatewayDivertsLinkLocal is gatewayDivertsLinkLocalOn for the macOS hull.
func gatewayDivertsLinkLocal(bin string) error {
	return gatewayDivertsLinkLocalOn(bin, macGatewayPath)
}

// noLinkLocalDivertOn is the refusal of a gateway that cannot divert a
// link-local address, whether the probe or the report said so. path is the
// run path it names.
func noLinkLocalDivertOn(bin string, path RunPath) error {
	return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: path,
		State: CannotEnforce,
		Why: fmt.Sprintf("a route that vends needs a hull whose gateway can divert %s, and the gateway of %s "+
			"refuses it", LinkLocalDivert.Host, bin),
		Remedy: "Upgrade hull, or detach the policy"}
}

// noLinkLocalDivert is noLinkLocalDivertOn for the macOS hull.
func noLinkLocalDivert(bin string) error { return noLinkLocalDivertOn(bin, macGatewayPath) }

// helpListsOn runs `bin <cmd...> --help` and refuses, as a capability of the
// endpoint mode on path, a binary whose help does not list flag.
func helpListsOn(bin string, path RunPath, flag string, cmd ...string) error {
	args := append(append([]string(nil), cmd...), "--help")
	probe := bin + " " + strings.Join(args, " ")
	ctx, cancel := context.WithTimeout(context.Background(), gatewayProbeTimeout)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	// Plumbing, as every probe here is: hull sends no event for it.
	c.Env = mergeEnv(telemetryEnv(false))
	c.WaitDelay = time.Second
	out, err := c.CombinedOutput()
	if err != nil && ctx.Err() == context.DeadlineExceeded {
		err = fmt.Errorf("no answer within %s", gatewayProbeTimeout)
	}
	if err != nil {
		return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: path, State: Unknown,
			Why:    fmt.Sprintf("the probe `%s` failed", probe),
			Remedy: "Fix the runtime, or detach the policy", Err: err}
	}
	if listsFlag(string(out), flag) {
		return nil
	}
	return helpLacksOn(bin, path, flag, cmd...)
}

// helpLists is helpListsOn for the macOS hull.
func helpLists(bin, flag string, cmd ...string) error {
	return helpListsOn(bin, macGatewayPath, flag, cmd...)
}

// helpLacksOn is the refusal of a hull whose cmd has no flag, as a
// capability of the endpoint mode on path.
func helpLacksOn(bin string, path RunPath, flag string, cmd ...string) error {
	return &CapabilityError{Property: RouteModeProperty(v1alpha1.ModeEndpoint), Path: path,
		State:  CannotEnforce,
		Why:    fmt.Sprintf("`%s` of %s has no %s", strings.Join(cmd, " "), bin, flag),
		Remedy: "Upgrade hull, or detach the policy"}
}

// helpLacks is helpLacksOn for the macOS hull.
func helpLacks(bin, flag string, cmd ...string) error {
	return helpLacksOn(bin, macGatewayPath, flag, cmd...)
}

// listsFlag returns whether help lists flag as an option: the first word of
// a line, followed by a space, "=", "," or the end of the line. A longer
// flag that starts with it, such as --divert-dns, and a sentence that
// mentions it do not count.
func listsFlag(help, flag string) bool {
	for _, line := range strings.Split(help, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimLeft(line, " \t"), flag)
		if ok && (rest == "" || strings.ContainsRune(" \t=,", rune(rest[0]))) {
			return true
		}
	}
	return false
}

func (r Rule) arg() string {
	if r.CIDR != "" {
		return "cidr=" + r.CIDR
	}
	return "host=" + r.Host
}

// gatewaySpec is everything a running gateway was started to serve: the
// network, and the rules on it. An isolated gateway is reused only when this
// matches what is being asked for now.
//
// The rules are sorted, so that reordering two allow lines in a policy
// document is not treated as a different policy. They are prefixed per list,
// so that moving a rule from allow to deny is.
func gatewaySpec(index int, e Egress) string {
	parts := []string{"subnet=" + sandboxSubnet(index), "gateway=" + sandboxGatewayIP(index)}
	// A divert names the broker's socket, and a gateway started with other
	// diverts or none sends the route's connections elsewhere.
	var diverts []string
	gw, _ := netip.ParseAddr(sandboxGatewayIP(index))
	for _, r := range e.Divert.on(gw) {
		diverts = append(diverts, "divert "+gatewayDivert(r, e.Divert.Socket))
	}
	if e.Divert.BrigInternal {
		diverts = append(diverts, "host "+BrigInternalName+"="+sandboxGatewayIP(index))
		for _, h := range e.Divert.Hosts {
			diverts = append(diverts, "host "+h+"="+sandboxGatewayIP(index))
		}
	}
	slices.Sort(diverts)
	if !e.Filtered() {
		return strings.Join(append(append(parts, "unfiltered"), diverts...), "\n")
	}
	rules := []string{"default=" + e.Default}
	for _, r := range e.Allow {
		rules = append(rules, "allow "+r.arg())
	}
	for _, r := range e.Deny {
		rules = append(rules, "deny "+r.arg())
	}
	slices.Sort(rules[1:])
	return strings.Join(append(append(parts, rules...), diverts...), "\n")
}

// writeGatewayRecord records which process serves this socket and what it was
// started to serve, so a later brig can tell a gateway it may reuse from one
// it must replace, and can stop the right process.
//
// Best effort. Losing the record costs a gateway that is replaced when it need
// not have been, or one left running after its sandbox is gone -- both
// recoverable, neither worth failing a boot over.
func writeGatewayRecord(sock string, pid int, spec string) {
	_ = os.WriteFile(gatewayPIDPath(sock), []byte(strconv.Itoa(pid)+"\n"), 0o600)
	_ = os.WriteFile(gatewaySpecPath(sock), []byte(spec+"\n"), 0o600)
}

// recordedSpec is what the running gateway was started to serve, or the empty
// string when there is no record.
//
// An unrecorded gateway never matches, so it is replaced rather than trusted.
// That is the safe direction: a gateway nobody can say what it serves is one
// nobody can say is the right one.
func recordedSpec(sock string) string {
	blob, err := os.ReadFile(gatewaySpecPath(sock))
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(string(blob), "\n")
}

// shutDownGateway stops the isolated gateway serving a sandbox that has gone
// away, and clears what was recorded about it.
//
// Best effort, like releasing the network: a gateway left behind holds a
// socket and 28.7 MB, but nothing about stopping or removing the sandbox
// depends on it, and there is no answer to "the kill failed" worth
// interrupting a `brig rm` with. The shared gateway is never stopped here: it
// serves sandboxes this one knows nothing about. PruneSharedNetwork stops it,
// once nothing is on it.
func shutDownGateway(name string) {
	sock, err := isolatedSocket(name)
	if err != nil {
		return
	}
	stopGatewayAt(sock)
}

// stopGatewayAt is shutDownGateway once the socket is known, so the pruner --
// which works from the records on disk rather than from a sandbox name -- does
// not have to repeat it.
// Returns whether the gateway is gone, so a caller that must replace one can
// refuse rather than start a second on the same socket.
//
// The record is removed only once the process is confirmed gone. Removing it
// unconditionally was worse than leaving it: PruneNetworks sweeps by the .pid
// files, so a record deleted while its gateway still ran put that gateway
// beyond the reach of `brig reset`, of a later `brig stop`, and of this
// function -- holding a socket and 28.7 MB until the login session ended, with
// nothing left on disk to find it by.
func stopGatewayAt(sock string) bool {
	pid, ok := gatewayPID(sock)
	if !ok || !ownsGateway(pid, sock) {
		// Nothing of ours is running: either it never was, or the pid now
		// belongs to something else, which is not brig's to signal. The record
		// is stale either way, and keeping it would have every later sweep
		// re-examine a process it must not touch.
		clearGatewayRecord(sock)
		return !gatewayReachable(sock)
	}
	if signalGateway(pid, func() bool { return ownsGateway(pid, sock) || listensOn(pid, sock) }) {
		clearGatewayRecord(sock)
		return true
	}
	// Still there after a kill. Leave the record: it is the only handle
	// anything has on this process.
	return false
}

// signalGateway stops one gateway process and reports whether it is gone.
// still says whether pid is still that gateway. It is asked before each
// signal and while waiting, because a pid that changed hands is not brig's to
// signal.
//
// SIGTERM, then SIGKILL. The first is what a gateway should need; the second is
// what makes "gone" a fact rather than a request, and this process has no state
// to flush that would make killing it costly.
func signalGateway(pid int, still func() bool) bool {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGKILL} {
		if !still() {
			return true
		}
		_ = syscall.Kill(pid, sig)
		deadline := time.Now().Add(gatewayStopTimeout)
		for time.Now().Before(deadline) {
			if !still() {
				return true
			}
			time.Sleep(gatewayPollInterval)
		}
	}
	return false
}

// clearGatewayRecord drops what was written beside a socket, once there is no
// gateway of ours behind it. The log goes too -- it is this gateway's, and
// nothing else will ever read it -- which is what keeps ~/.brig from growing a
// file for every sandbox that was ever isolated.
func clearGatewayRecord(sock string) {
	_ = os.Remove(gatewayPIDPath(sock))
	_ = os.Remove(gatewaySpecPath(sock))
	_ = os.Remove(gatewayLogPath(sock))
	_ = os.Remove(gatewayAPISocket(sock))
	for _, path := range []string{sock, qemuGatewaySocket(sock), gatewayAPISocket(sock)} {
		removeSocketClaim(path + gatewayClaimSuffix)
	}
}

// gatewayClaimSuffix names the file hull locks beside each socket a gateway
// listens on. hull never removes it, so a sandbox gateway would leave three in
// the gateway directory for every sandbox that ever ran.
const gatewayClaimSuffix = ".claim"

// removeSocketClaim removes one of hull's claim files, unless a gateway still
// holds it.
//
// The lock is taken before the removal and held across it. A claim removed
// while a gateway holds it would let the next gateway lock a new file at the
// same path, and two gateways would each believe the socket is theirs.
func removeSocketClaim(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return
	}
	_ = os.Remove(path)
}

func gatewayPID(sock string) (int, bool) {
	blob, err := os.ReadFile(gatewayPIDPath(sock))
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(blob)))
	if err != nil || pid <= 1 {
		return 0, false
	}
	return pid, true
}

// ownsGateway reports whether a process is the gateway that was recorded for
// this socket.
//
// The recorded pid alone is not enough to kill on. A gateway that died takes
// its pid back into circulation, and the process holding it next is one brig
// has no business signalling. The argv is what settles it: this gateway was
// started with the socket path on its command line, and nothing else on the
// host has a reason to carry that string.
func ownsGateway(pid int, sock string) bool {
	argv, ok := procArgv(pid)
	return ok && strings.Contains(argv, "network-gateway") && strings.Contains(argv, sock)
}

// procArgv is one process's command line, or false when there is no such
// process.
//
// /proc first, where there is one: a Linux host without procps would
// otherwise read every process as gone, and brig would lose track of the
// ones it started.
func procArgv(pid int) (string, bool) {
	if blob, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cmdline"); err == nil {
		return strings.TrimSpace(strings.ReplaceAll(string(blob), "\x00", " ")), true
	}
	out, err := exec.Command("ps", "-ww", "-o", "command=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

// hostProc is one process on the host and its command line.
type hostProc struct {
	pid  int
	argv string
}

// listProcesses is the host's process table. A variable so a test can make
// it fail.
var listProcesses = hostProcesses

// hostProcesses reads every process on the host with its whole command line.
//
// The whole host, because the shared gateway is. Its socket sits under the
// real ~/.brig whatever BRIG_STATE_DIR says, so a sandbox of another state
// dir, another session or another hull store can be on it, and no index brig
// keeps sees all of those. The process table does. -A is the spelling both
// macOS and procps take.
func hostProcesses() ([]hostProc, error) {
	out, err := exec.Command("ps", "-A", "-ww", "-o", "pid=,command=").Output()
	if err != nil {
		return nil, err
	}
	return parseProcesses(string(out)), nil
}

// parseProcesses reads `ps -o pid=,command=`. macOS escapes a newline inside
// an argv, but a ps that prints it raw splits one process over two lines. A
// line that does not start with a pid is read as the rest of the one above,
// so that process is still seen whole.
func parseProcesses(out string) []hostProc {
	var procs []hostProc
	for _, line := range strings.Split(out, "\n") {
		head, rest, _ := strings.Cut(strings.TrimLeft(line, " "), " ")
		pid, err := strconv.Atoi(head)
		if err != nil {
			if len(procs) > 0 && line != "" {
				procs[len(procs)-1].argv += "\n" + line
			}
			continue
		}
		procs = append(procs, hostProc{pid: pid, argv: strings.TrimSpace(rest)})
	}
	return procs
}

// sharedGatewayProcs splits the process table into the gateways serving sock
// and the processes attached to it. Both are read from argv. A process that
// only looks like a gateway can keep the gateway up, but it is never
// signalled: listeningGateway decides that.
//
// A guest on a gateway is a VMM that carries the gateway's QEMU socket in its
// argv: hvi is started with --net-gateway <sock>.qemu, and qemu with
// addr.path=<sock>.qemu. A `hull run --gateway-sock <sock>` that is still
// booting carries the control socket. Either one counts. So does any other
// process that names the socket, such as an lsof. That errs toward keeping
// the gateway.
func sharedGatewayProcs(sock string, procs []hostProc) (gateways, members []hostProc) {
	for _, p := range procs {
		switch {
		case servesSocket(p.argv, sock):
			gateways = append(gateways, p)
		case namesSocket(p.argv, sock):
			members = append(members, p)
		}
	}
	return gateways, members
}

// servesSocket reports whether argv is a gateway listening on sock.
func servesSocket(argv, sock string) bool {
	return strings.Contains(argv, "network-gateway") && pathAt(argv, "--socket "+sock, false)
}

// namesSocket reports whether argv names sock, alone or as its .qemu sibling.
func namesSocket(argv, sock string) bool {
	return pathAt(argv, sock, true)
}

// pathAt reports whether s appears in argv as a whole word. A path that only
// starts or ends with it, such as <sock>.bak or /elsewhere<sock>, is another
// path. With qemu, s followed by .qemu counts too.
func pathAt(argv, s string, qemu bool) bool {
	for i := 0; ; {
		j := strings.Index(argv[i:], s)
		if j < 0 {
			return false
		}
		start, end := i+j, i+j+len(s)
		if start == 0 || strings.ContainsRune(" \t\n=", rune(argv[start-1])) {
			rest := argv[end:]
			if qemu {
				rest = strings.TrimPrefix(rest, ".qemu")
			}
			if rest == "" || strings.ContainsRune(" \t\n,", rune(rest[0])) {
				return true
			}
		}
		i = start + 1
	}
}

// startedWithAPI reports whether a gateway's argv carries --api.
func startedWithAPI(argv string) bool {
	for _, f := range strings.Fields(argv) {
		if f == "--api" || strings.HasPrefix(f, "--api=") {
			return true
		}
	}
	return false
}

// gatewayReachable reports whether a gateway is accepting members.
//
// Connecting and closing is exactly hull's own pre-flight, so it costs the
// gateway nothing it does not already handle.
func gatewayReachable(controlSock string) bool {
	conn, err := net.DialTimeout("unix", qemuGatewaySocket(controlSock), 2*time.Second)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}
