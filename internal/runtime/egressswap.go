package runtime

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/brig-sh/brig/internal/egress"
)

// A swap of a running sandbox's egress.
//
// A host lease can relax a sandbox's egress for a while: a whole egress
// section and a deadline. The sandbox keeps running through the swap and
// through the revert. The enforcer, which is the egress resolver that keeps
// the sandbox's nftables table on nerdctl, and the network gateway on hull,
// holds the deadline and the base egress itself. It reverts at the deadline
// with no other process, no network and no lease fetch, so a host that went
// offline, or a host agent that crashed after the swap, still reverts. On
// nerdctl the kernel holds the deadline too: the relaxed table refuses every
// packet from the guest past it, so a relaxed flow is cut there even if the
// resolver died. A host whose nftables cannot do that refuses the swap with
// egress.ErrNoKernelDeadline.
//
// Both enforcers take an egress.Swap. hull's gateway takes it as a PUT to
// gatewaySwapPath on the API socket it publishes ports through, and a DELETE
// there reverts at once; that half lives in hull. The resolver takes it on a
// control socket of its own, in internal/egress.
//
// A swap on hull reaches the gateway that serves the sandbox. An isolated
// sandbox, which every sandbox under a policy is, has a gateway of its own.
// A sandbox on the shared network shares the one gateway ensureSharedGateway
// starts with every sandbox on that network, and its rules cover all of
// them. A swap or a revert aimed at one of those sandboxes would change or
// cancel the egress of every other, so hull refuses both for a sandbox on the
// shared gateway, with ErrNoSwapAPI, before any request is sent. nerdctl
// refuses the same call too: a sandbox there has no resolver of its own.

// gatewaySwapPath is the swap on the gateway's API.
const gatewaySwapPath = "/egress"

// ErrNoSwapAPI is what an enforcer too old to swap its egress answers with.
var ErrNoSwapAPI = errors.New("this sandbox's egress enforcer cannot swap its rules while it runs")

// ErrNoEgressEnforcer is what a swap or a revert of a sandbox with no egress
// enforcer answers with: one run with --network offline, which is on no
// network brig owns, or one whose resolver is gone. Like ErrNoSwapAPI,
// asking again while it runs does not help, so the host agent refuses it
// once rather than retrying it for the life of a relaxation.
var ErrNoEgressEnforcer = errors.New("this sandbox has no egress enforcer")

// noEnforcerError is a message that errors.Is reads as ErrNoEgressEnforcer.
// The message stays as written: the same text answers brig network publish,
// which has nothing to do with a swap.
type noEnforcerError struct{ msg string }

func (e *noEnforcerError) Error() string { return e.msg }
func (e *noEnforcerError) Unwrap() error { return ErrNoEgressEnforcer }

// noEnforcerf formats a message that errors.Is reads as ErrNoEgressEnforcer.
func noEnforcerf(format string, a ...any) error {
	return &noEnforcerError{msg: fmt.Sprintf(format, a...)}
}

// EgressSwapper is a runtime that can replace the egress rules of a running
// sandbox until a deadline, without restarting it.
//
// Optional, like Publisher. A runtime without it cannot swap.
type EgressSwapper interface {
	// SwapEgress puts relaxed in force on the running sandbox until until,
	// when the enforcer puts the rules the sandbox booted with back by
	// itself. A second call before the deadline replaces the first, deadline
	// and all. relaxed carries rules and a default, and no divert: the
	// diverts stay as the sandbox booted with them.
	//
	// Under a deny default the sandbox booted with an allow for the host of
	// each diverted route (see allowDiverted in internal/wrap). The enforcer
	// keeps those allows under a relaxed deny default too, as it knows the
	// diverts it was started with, so neither relaxed nor the swap request
	// carries them: not the control socket's on nerdctl, and not the PUT
	// body to hull's gateway, which knows its own diverts. A deny rule in
	// relaxed that names a diverted host still wins.
	//
	// Every connection is judged again under the rules in force on its next
	// packet, so a connection opened under relaxed and refused by the base is
	// cut at the revert.
	//
	// On nerdctl, a host whose nft or kernel cannot hold the deadline in the
	// table refuses the swap with an error that wraps
	// egress.ErrNoKernelDeadline, and the base stays in force.
	SwapEgress(name string, relaxed Egress, until time.Time) error
	// RevertEgress puts the rules the sandbox booted with back now.
	RevertEgress(name string) error
}

// swapOf is relaxed as the enforcers take it.
func swapOf(relaxed Egress, until time.Time) (egress.Swap, error) {
	if !relaxed.Filtered() {
		return egress.Swap{}, errors.New("a swap of the egress rules needs a default of allow or deny")
	}
	if relaxed.Divert.Requested() {
		return egress.Swap{}, errors.New("a swap replaces the egress rules alone; the diverts stay as the sandbox booted with them")
	}
	if !until.After(time.Now()) {
		return egress.Swap{}, fmt.Errorf("the deadline %s has passed", until.Format(time.RFC3339))
	}
	// The resolver refuses a deadline this far out, but a hull gateway that
	// predates the bound would take it and hold the relaxed rules for as long.
	if until.After(time.Now().Add(egress.MaxSwapSpan)) {
		return egress.Swap{}, fmt.Errorf("the deadline %s is more than %s away", until.Format(time.RFC3339), egress.MaxSwapSpan)
	}
	sw := egress.Swap{Default: relaxed.Default, Until: until.UTC()}
	for _, r := range relaxed.Allow {
		sw.Allow = append(sw.Allow, r.arg())
	}
	for _, r := range relaxed.Deny {
		sw.Deny = append(sw.Deny, r.arg())
	}
	return sw, nil
}

// putSwap asks the gateway on apiSock to put sw in force.
//
// A gateway with no API socket, or one that refuses the connection, has no
// swap to offer, the same as one that answers 404: hull started it without
// --api. That is ErrNoSwapAPI, so a caller stops asking. deleteSwap does not
// read those two the same way; see there.
func putSwap(apiSock string, sw egress.Swap) error {
	body, status, err := gatewayAPI(apiSock, http.MethodPut, gatewaySwapPath, sw)
	if errors.Is(err, ErrNoForwardAPI) {
		return ErrNoSwapAPI
	}
	if noForwardAPI(err) {
		return fmt.Errorf("%w: %w", ErrNoSwapAPI, err)
	}
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("the network gateway refused the swap: %s", message(body, status))
	}
	return nil
}

// deleteSwap asks the gateway on apiSock to put its base rules back now.
// gatewayAPI does not read a 404 to a DELETE as a missing endpoint, and the
// swap never answers one, so this does.
//
// A socket that is missing or refuses the connection stays a plain error
// here, unlike in putSwap. A caller reads ErrNoSwapAPI as "this sandbox
// cannot swap, stop trying", and a revert must be tried again until it
// lands: a gateway that restarts, or comes back, may still hold a swap.
func deleteSwap(apiSock string) error {
	body, status, err := gatewayAPI(apiSock, http.MethodDelete, gatewaySwapPath, nil)
	if err != nil {
		return err
	}
	switch status {
	case http.StatusOK:
		return nil
	case http.StatusNotFound, http.StatusMethodNotAllowed:
		return ErrNoSwapAPI
	}
	return fmt.Errorf("the network gateway refused the revert: %s", message(body, status))
}

// SwapEgress swaps the egress of the sandbox's own gateway. A sandbox on the
// shared gateway is refused, as a swap there would be every sandbox's. See
// the top of this file.
func (h *hull) SwapEgress(name string, relaxed Egress, until time.Time) error {
	sw, err := swapOf(relaxed, until)
	if err != nil {
		return err
	}
	sock, err := ownGateway(name)
	if err != nil {
		return err
	}
	return putSwap(gatewayAPISocket(sock), sw)
}

// RevertEgress reverts the sandbox's own gateway. A sandbox on the shared
// gateway is refused, as a revert there would cancel a swap of another
// sandbox, if one could be made.
func (h *hull) RevertEgress(name string) error {
	sock, err := ownGateway(name)
	if err != nil {
		return err
	}
	return deleteSwap(gatewayAPISocket(sock))
}

// ownGateway returns the control socket of the gateway that serves the
// sandbox alone. A sandbox on the shared gateway gets an error that wraps
// ErrNoSwapAPI: it cannot swap, and a caller stops asking rather than retry.
//
// A sandbox that has a gateway of its own, which does not answer, gets a
// plain error instead. sandboxGateway would fall through to a stale slot on
// the shared network, and ErrNoSwapAPI there would stop the retries of a
// revert that has to land once the gateway answers again. The check is here
// and not in sandboxGateway, as `brig network publish` reads that too.
func ownGateway(name string) (string, error) {
	if own, err := isolatedSocket(name); err == nil {
		_, statErr := os.Lstat(own)
		_, recorded := lookupSandboxNet(name)
		if statErr == nil || recorded {
			if !gatewayReachable(own) {
				return "", fmt.Errorf("the gateway of %s did not answer, so its egress "+
					"cannot be swapped or reverted now", name)
			}
			return own, nil
		}
	}
	sock, _, err := sandboxGateway(name)
	if err != nil {
		return "", err
	}
	if own, err := isolatedSocket(name); err != nil || sock != own {
		return "", fmt.Errorf("%s is on the shared network, whose gateway serves other "+
			"sandboxes too, so its egress cannot be swapped or reverted alone: %w", name, ErrNoSwapAPI)
	}
	return sock, nil
}

// SwapEgress swaps the table of the sandbox's egress resolver. It holds the
// sandbox's egress lock, so no boot or stop replaces the resolver meanwhile.
func (n *nerdctl) SwapEgress(name string, relaxed Egress, until time.Time) error {
	sw, err := swapOf(relaxed, until)
	if err != nil {
		return err
	}
	unlock, err := egressLock(name)
	if err != nil {
		return err
	}
	defer unlock()
	sock, err := resolverControl(name)
	if err != nil {
		return err
	}
	// A resolver whose control socket failed to bind took no swaps, and
	// logged that it would take none. It cannot swap, as putSwap reads a
	// gateway with no API socket. RevertEgress keeps these errors plain, so
	// a revert is tried again.
	if err := egress.SwapOn(sock, sw); noForwardAPI(err) {
		return fmt.Errorf("%w: %w", ErrNoSwapAPI, err)
	} else if err != nil {
		return err
	}
	return nil
}

// RevertEgress reverts the table of the sandbox's egress resolver now. A
// control socket that is missing or refuses the connection is returned as it
// is, not as ErrNoSwapAPI, so the caller tries the revert again.
func (n *nerdctl) RevertEgress(name string) error {
	unlock, err := egressLock(name)
	if err != nil {
		return err
	}
	defer unlock()
	sock, err := resolverControl(name)
	if err != nil {
		return err
	}
	return egress.RevertOn(sock)
}
