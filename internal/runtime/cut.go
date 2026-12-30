package runtime

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// A cut of a sandbox's network, and its restore.
//
// The cut is made on the network gateway that serves the sandbox alone, and it
// lives in that gateway's memory. brig keeps a record of it, one file for each
// sandbox, and starts every later gateway of that sandbox already cut. The
// record is in brig's host state directory and not beside the gateway's
// sockets, because it has to outlive the gateway.
//
// Everything here fails closed. A cut is confirmed only when the gateway says
// the network is cut, a restore only when the gateway says it is not and the
// record is gone, and a record that cannot be read counts as a cut.
//
// A lock for each sandbox is shared by boot, cut, restore and removal. A boot
// holds it from reading the record until its gateway is known to carry the
// cut. A boot that joins no gateway of its own holds it until `hull run`
// returns, so that a cut cannot take a sandbox that is booting onto the shared
// network for one that is stopped.
//
// The cut does not reach everything. A published port keeps its listener on
// the host, and bytes the gateway had already read may still arrive.

// netCutTimeout bounds one CutNetwork, RestoreNetwork or NetworkCut: the wait
// for the lock and every call to hull and to the gateway, together. A variable
// so that a test can shorten it.
var netCutTimeout = 10 * time.Second

// The reasons an UnsupportedError of a cut gives.
const (
	cutRuntimeTooOld = "unsupported_runtime_too_old"
	cutSharedNetwork = "unsupported_shared_network"
	cutNoGateway     = "unsupported_backend_no_gateway"
)

var _ NetworkCutter = (*hull)(nil)

// cutLockPollInterval is how often a wait for the lock tries it again, and
// bootCutPollInterval how often a boot asks a gateway again.
const (
	cutLockPollInterval = 50 * time.Millisecond
	bootCutPollInterval = 100 * time.Millisecond
)

var errCutGatewayDown = errors.New("the sandbox is up and its network gateway is not running")

// CutNetwork records the cut, asks the sandbox's gateway to make it and reads
// it back. A stopped sandbox has only the record, and boots cut.
//
// An error that says "not confirmed" leaves the state unknown. The record is
// kept whenever it was written.
//
// A hull that could not be asked what it can do is handled as a sandbox whose
// network cannot be read: the record is written and a gateway of the sandbox's
// own is cut, but nothing is confirmed.
func (h *hull) CutNetwork(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, netCutTimeout)
	defer cancel()
	return cutFailure("cut", name, h.cutNetwork(ctx, name))
}

func (h *hull) cutNetwork(ctx context.Context, name string) error {
	askErr := h.requireNetworkCut(ctx)
	var tooOld *UnsupportedError
	if askErr != nil && (errors.As(askErr, &tooOld) || ctx.Err() != nil) {
		return askErr
	}
	unlock, err := lockCut(ctx, name)
	if err != nil {
		return err
	}
	defer unlock()

	// A posture that cannot be read is not one that cannot be cut, so the
	// record is written all the same.
	at, postureErr := h.cutTarget(ctx, name)
	if postureErr == nil {
		if err := at.unsupported(); err != nil {
			return err
		}
	}
	present, readErr := readCutRecord(name)
	if !present || readErr != nil {
		if err := writeCutRecord(name); err != nil {
			return err
		}
	}
	unproven := askErr
	if unproven == nil {
		unproven = postureErr
	}
	if unproven != nil {
		// Nothing is confirmed, but a gateway of the sandbox's own is cut.
		if gatewayUp(ctx, at.sock) {
			_ = cutGateway(ctx, at.sock)
		}
		return unproven
	}
	if at.posture == cutOffline {
		return nil
	}
	if gatewayUp(ctx, at.sock) {
		// A cut that is already recorded and in force is only read.
		if present && readErr == nil {
			if cut, err := gatewayCutState(ctx, at.sock); err == nil && cut {
				return nil
			}
		}
		err := cutGateway(ctx, at.sock)
		if errors.Is(err, errNoCutAPI) {
			if !present {
				if err := removeCutRecord(name); err != nil {
					return err
				}
			}
			return &UnsupportedError{Reason: cutRuntimeTooOld}
		}
		return err
	}
	up, err := h.sandboxUp(ctx, name)
	if err != nil {
		return err
	}
	if up {
		return errCutGatewayDown
	}
	return nil
}

// RestoreNetwork lifts the cut on the gateway, reads that back and then drops
// the record. A stopped sandbox has only the record to drop.
//
// An error that says "not confirmed" leaves the state unknown, and the sandbox
// must be treated as still cut.
func (h *hull) RestoreNetwork(ctx context.Context, name string) error {
	ctx, cancel := context.WithTimeout(ctx, netCutTimeout)
	defer cancel()
	return cutFailure("restore", name, h.restoreNetwork(ctx, name))
}

func (h *hull) restoreNetwork(ctx context.Context, name string) error {
	if err := h.requireNetworkCut(ctx); err != nil {
		return err
	}
	unlock, err := lockCut(ctx, name)
	if err != nil {
		return err
	}
	defer unlock()

	at, err := h.cutTarget(ctx, name)
	// What brig holds for a sandbox hull does not report stops a cut and not
	// a restore. With no gateway of the sandbox's own answering, no cut is in
	// force that dropping the record would report as lifted, and a failed boot
	// leaves such a trace behind.
	var held *unreportedHold
	if err != nil && (!errors.As(err, &held) || held.gatewayUp) {
		return err
	}
	// A record that cannot be read is one to drop, like any other.
	present, _ := readCutRecord(name)
	switch unsupported := at.unsupported(); {
	case unsupported != nil:
		if !present {
			return unsupported
		}
		// No gateway holds a cut of this sandbox. The record alone would
		// refuse its next boot.
	case at.posture == cutOffline:
	case gatewayUp(ctx, at.sock):
		if !present {
			cut, err := gatewayCutState(ctx, at.sock)
			if errors.Is(err, errNoCutAPI) {
				return &UnsupportedError{Reason: cutRuntimeTooOld}
			}
			if err != nil {
				return err
			}
			if !cut {
				return nil
			}
		}
		if err := restoreGateway(ctx, at.sock); err != nil {
			if errors.Is(err, errNoCutAPI) {
				return &UnsupportedError{Reason: cutRuntimeTooOld}
			}
			return err
		}
	default:
		up, err := h.sandboxUp(ctx, name)
		if err != nil {
			return err
		}
		if up {
			return errCutGatewayDown
		}
	}
	if !present {
		return nil
	}
	return removeCutRecord(name)
}

// NetworkCut reads the gateway of a sandbox that has one running, and the
// record of one that is stopped. It changes nothing and takes no lock.
func (h *hull) NetworkCut(ctx context.Context, name string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, netCutTimeout)
	defer cancel()
	if err := h.requireNetworkCut(ctx); err != nil {
		return false, err
	}
	recorded, err := readCutRecord(name)
	if err != nil {
		return false, err
	}
	at, err := h.cutTarget(ctx, name)
	if err != nil {
		return false, err
	}
	if err := at.unsupported(); err != nil {
		return false, err
	}
	if at.posture == cutOffline {
		return recorded, nil
	}
	if gatewayUp(ctx, at.sock) {
		cut, err := gatewayCutState(ctx, at.sock)
		switch {
		case errors.Is(err, errNoCutAPI):
			return false, &UnsupportedError{Reason: cutRuntimeTooOld}
		case err != nil:
			return false, err
		case recorded && !cut:
			return false, fmt.Errorf("%s is recorded as cut and its network gateway says it is not", name)
		}
		return cut, nil
	}
	up, err := h.sandboxUp(ctx, name)
	if err != nil {
		return false, err
	}
	if up {
		return false, errCutGatewayDown
	}
	return recorded, nil
}

// cutFailure is the error of a cut or a restore. A refusal as unsupported goes
// to the caller as it is. Anything else is not confirmed.
func cutFailure(verb, name string, err error) error {
	var unsupported *UnsupportedError
	if err == nil || errors.As(err, &unsupported) {
		return err
	}
	return fmt.Errorf("network %s not confirmed for %s: %w", verb, name, err)
}

// requireNetworkCut refuses a hull that does not report it can cut, waiting
// no longer than ctx allows for the report. Only a hull that answered is
// refused as unsupported. One that could not be asked may answer the next
// time, and a ctx that has ended says nothing of the hull, so both are plain
// errors.
func (h *hull) requireNetworkCut(ctx context.Context) error {
	wait := runReportTimeout
	if deadline, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(deadline))
	}
	report, asked := hullReportWithin(h.bin, wait)
	switch {
	case asked && report.Gateway != nil && report.Gateway.Cut:
		return nil
	case ctx.Err() != nil:
		return ctx.Err()
	case !asked:
		return fmt.Errorf("%s did not say what it can do", h.bin)
	}
	return &UnsupportedError{Reason: cutRuntimeTooOld}
}

// What a sandbox's network is, as far as a cut goes.
type cutPosture int

const (
	// cutOwnGateway is a sandbox with a gateway of its own. It is also one
	// hull reports no instance of, which may be booting onto such a gateway.
	cutOwnGateway cutPosture = iota
	cutOffline
	cutSharedGateway
	cutForeignNetwork
)

type cutSandbox struct {
	posture cutPosture
	// sock is the control socket of the gateway of the sandbox's own.
	sock string
}

// unsupported is the refusal of a sandbox whose network cannot be cut alone.
func (c cutSandbox) unsupported() error {
	switch c.posture {
	case cutSharedGateway:
		return &UnsupportedError{Reason: cutSharedNetwork}
	case cutForeignNetwork:
		return &UnsupportedError{Reason: cutNoGateway}
	}
	return nil
}

// cutTarget reads from `hull inspect` what network the sandbox is on. With an
// error, sock is still the gateway the sandbox would have of its own.
func (h *hull) cutTarget(ctx context.Context, name string) (cutSandbox, error) {
	own, err := isolatedSocket(name)
	if err != nil {
		return cutSandbox{}, err
	}
	at := cutSandbox{posture: cutOwnGateway, sock: own}
	cmd := exec.CommandContext(ctx, h.bin, "inspect", name)
	cmd.Env = mergeEnv(telemetryEnv(false))
	cmd.WaitDelay = agentCallWaitDelay
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		said := strings.TrimSpace(stderr.String())
		if ctx.Err() != nil {
			err = ctx.Err()
		} else if strings.Contains(said, "instance not found") {
			return at, unreportedSandbox(ctx, name, own)
		}
		return at, fmt.Errorf("%s inspect %s: %w: %s", h.bin, name, err, firstLines(said, 3))
	}
	// Set by a sandbox on a gateway brig starts. "shared" without it is a
	// network brig has no gateway on: vmnet, or hull's CNI bridge.
	onGateway := false
	network, err := readInspectedNetwork(name, out, h.linux, func(name, control string) (string, error) {
		onGateway = true
		switch {
		case filepath.Base(control) == filepath.Base(own):
			// The socket hull recorded, which another BRIG_GATEWAY_DIR
			// may have placed elsewhere.
			if filepath.IsAbs(control) {
				at.sock = control
			}
			return "isolated", nil
		case sandboxSocketName(control):
			return "", fmt.Errorf("inspect network of %s: hull records it on %s, which is not its "+
				"own gateway", name, control)
		}
		return "shared", nil
	})
	if err != nil {
		return at, err
	}
	switch {
	case network == "none":
		at.posture = cutOffline
	case network == "isolated":
	case onGateway:
		at.posture = cutSharedGateway
	default:
		at.posture = cutForeignNetwork
	}
	return at, nil
}

// unreportedHold is brig holding something for a sandbox hull reports no
// instance of.
type unreportedHold struct {
	name, what string
	// remedy is what clears it, in the words of the error.
	remedy string
	// gatewayUp says a gateway of the sandbox's own answers as well.
	gatewayUp bool
}

func (e *unreportedHold) Error() string {
	return fmt.Sprintf("hull reports no instance of %s, which does not prove that it is not "+
		"running, and brig still holds %s for it. %s", e.name, e.what, e.remedy)
}

// What clears each thing held. `brig ls` and `brig rm` of a sandbox hull does
// not report drop the record of its boot and keep its address and its network,
// so neither is named for those two.
const (
	clearedByBoot   = "A successful boot clears this"
	clearedByRecord = "`brig ls`, `brig rm <ref>` of its session or a successful boot clears this"
)

// unreportedSandbox decides what hull's "instance not found" is worth to a
// cut or a restore. hull says it of a sandbox whose metadata it cannot read
// too, and leaves that one out of `ps` (see SandboxNetwork), so it does not
// prove that nothing runs under the name. An *unreportedHold means brig still
// holds something for the name. Any other error means brig could not read
// whether it does.
//
// A live gateway of the sandbox's own is no error. The caller cuts or reads
// that gateway, which answers for itself, and a boot that hull does not list
// yet looks like this. An address on the shared network counts for more than
// that gateway, since the guest may be there and not behind it.
//
// With no such gateway every store is read before anything is reported as
// held, because a restore goes ahead on a hold and not on a store that cannot
// be read.
func unreportedSandbox(ctx context.Context, name, own string) error {
	shared, err := sharedIPs()
	if err != nil {
		return err
	}
	onShared, err := shared.holds(name)
	if err != nil {
		return err
	}
	address := &unreportedHold{name: name, what: "an address on the shared network", remedy: clearedByBoot}
	if gatewayUp(ctx, own) {
		if onShared {
			address.gatewayUp = true
			return address
		}
		return nil
	}
	isolated, err := isolatedNets()
	if err != nil {
		return err
	}
	ownNet, err := isolated.holds(name)
	if err != nil {
		return err
	}
	booted, err := BootedNet(name)
	if err != nil {
		return err
	}
	switch {
	case onShared:
		return address
	case ownNet:
		return &unreportedHold{name: name, what: "a network of its own", remedy: clearedByBoot}
	case booted != "":
		return &unreportedHold{name: name, what: "the record of its boot", remedy: clearedByRecord}
	}
	return nil
}

// sandboxUp reports whether hull lists the sandbox in any state but stopped.
func (h *hull) sandboxUp(ctx context.Context, name string) (bool, error) {
	rows, err := h.psRows(ctx, name)
	if err != nil {
		return false, err
	}
	for _, row := range rows {
		if row != "stopped" {
			return true, nil
		}
	}
	return false, nil
}

// gatewayUp is gatewayReachable with the wait bounded by ctx too.
func gatewayUp(ctx context.Context, sock string) bool {
	dialer := net.Dialer{Timeout: 2 * time.Second}
	conn, err := dialer.DialContext(ctx, "unix", qemuGatewaySocket(sock))
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

// cutGateway cuts the gateway on sock and reads it back. Only the read
// decides: a PUT that failed or answered 500 may have cut all the same.
func cutGateway(ctx context.Context, sock string) error {
	putErr := putGatewayCut(ctx, sock)
	if errors.Is(putErr, errNoCutAPI) {
		return putErr
	}
	cut, err := gatewayCutState(ctx, sock)
	if err == nil && !cut {
		err = errors.New("the network gateway says the network is not cut")
	}
	if err != nil && putErr != nil {
		return fmt.Errorf("%w (%w)", err, putErr)
	}
	return err
}

// restoreGateway lifts the cut on the gateway on sock and reads that back.
func restoreGateway(ctx context.Context, sock string) error {
	if err := deleteGatewayCut(ctx, sock); err != nil {
		return err
	}
	cut, err := gatewayCutState(ctx, sock)
	if err != nil {
		return err
	}
	if cut {
		return errors.New("the network gateway says the network is still cut")
	}
	return nil
}

// holdBootCut takes the sandbox's lock for a boot on net and reads the record.
// cut says the boot must be behind a gateway that is cut. release frees the
// lock and may be called more than once.
//
// A recorded cut that this boot cannot carry refuses it. ownsGateway says the
// backend takes its network from a gateway brig starts.
func (h *hull) holdBootCut(spec RunSpec, net string, ownsGateway bool) (cut bool, release func(), err error) {
	unlock, err := lockCut(context.Background(), spec.Name)
	if err != nil {
		return false, nil, fmt.Errorf("could not read whether the network of %s is cut: %w", spec.Name, err)
	}
	release = sync.OnceFunc(unlock)
	cut, readErr := readCutRecord(spec.Name)
	if !cut {
		return false, release, nil
	}
	why := "the network of " + spec.Name + " is recorded as cut"
	if readErr != nil {
		why = readErr.Error() + ", so it counts as cut"
	}
	switch {
	case !h.supportsNetworkCut():
		err = fmt.Errorf("%s, and %s does not report that its network gateway can cut a network, so "+
			"the sandbox is not booted. Upgrade hull", why, h.bin)
	case net == "none":
	case !ownsGateway:
		err = fmt.Errorf("%s, and this run takes its network from a backend with no gateway brig can "+
			"cut, so the sandbox is not booted. Run it on hvi (BRIG_HYPERVISOR=hvi)", why)
	case !isolatedNet(net, spec.Egress):
		err = fmt.Errorf("%s, and this run would put it on the shared network, which cannot be cut for "+
			"one sandbox, so the sandbox is not booted. Run it with --network isolated", why)
	}
	if err != nil {
		release()
		return false, nil, err
	}
	return true, release, nil
}

// confirmBootCut cuts the gateway a boot is about to join and reads it back.
// It asks again until the bound, since a gateway started a moment ago may not
// have opened its API socket.
func confirmBootCut(sock string) error {
	ctx, cancel := context.WithTimeout(context.Background(), netCutTimeout)
	defer cancel()
	for {
		err := cutGateway(ctx, sock)
		if err == nil || errors.Is(err, errNoCutAPI) {
			return err
		}
		select {
		case <-ctx.Done():
			return err
		case <-time.After(bootCutPollInterval):
		}
	}
}

// ForgetNetworkCut drops the record of a removed sandbox, so that the next
// sandbox to take the name is not cut. Call it only once the sandbox is gone.
//
// It is not part of Runtime.Remove, which brig also runs to clear a name
// before every boot.
//
// Errors are dropped, the way ForgetBootedNet drops its own: a record that
// stays leaves the next sandbox of the name cut, which is the safe direction.
func ForgetNetworkCut(name string) {
	path, err := cutRecordPath(name)
	if err != nil {
		return
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), netCutTimeout)
	defer cancel()
	unlock, err := lockCut(ctx, name)
	if err != nil {
		return
	}
	defer unlock()
	_ = removeCutRecord(name)
}

// cutRecordBody is the whole of a record. Anything else does not read as one.
const cutRecordBody = "cut\n"

// cutRecordPath is the record of one sandbox.
func cutRecordPath(name string) (string, error) {
	if name == "" || name == "." || name == ".." || name != filepath.Base(name) {
		return "", fmt.Errorf("%q is not a sandbox name", name)
	}
	dir, err := hostDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "netcut", name+".cut"), nil
}

// readCutRecord reports whether the sandbox is to be held cut. A record that
// cannot be read is one, and comes with the error.
func readCutRecord(name string) (bool, error) {
	path, err := cutRecordPath(name)
	if err == nil {
		var blob []byte
		blob, err = os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err == nil && string(blob) != cutRecordBody {
			err = fmt.Errorf("%s does not hold a network cut record", path)
		}
	}
	if err != nil {
		return true, fmt.Errorf("could not read the network cut record of %s: %w", name, err)
	}
	return true, nil
}

// writeCutRecord writes the record through a temporary file and a rename, so
// that no reader sees half of one.
func writeCutRecord(name string) (err error) {
	defer func() {
		if err != nil {
			err = fmt.Errorf("could not record the network cut of %s: %w", name, err)
		}
	}()
	path, err := cutRecordPath(name)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".cut-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.WriteString(cutRecordBody)
	if err == nil {
		err = tmp.Sync()
	}
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// unlinkCutRecord is os.Remove. A variable so that a test can make it fail.
var unlinkCutRecord = os.Remove

func removeCutRecord(name string) error {
	path, err := cutRecordPath(name)
	if err == nil {
		err = unlinkCutRecord(path)
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("could not drop the network cut record of %s: %w", name, err)
	}
	return nil
}

// lockCut takes the sandbox's lock, waiting no longer than ctx allows, and
// returns the release. It is LockBeside with a bound, on a lock file of the
// same name.
func lockCut(ctx context.Context, name string) (func(), error) {
	path, err := cutRecordPath(name)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, err
		}
		select {
		case <-ctx.Done():
			_ = f.Close()
			return nil, fmt.Errorf("a boot, cut or restore of %s still holds its lock: %w", name, ctx.Err())
		case <-time.After(cutLockPollInterval):
		}
	}
}
