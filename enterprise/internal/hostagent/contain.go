// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/brig-sh/brig/internal/injector"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// readBack is what a containment op found after it acted: the state it read
// back from Brig's own records, whether that state shows the op took, and a
// line for the deployment saying why when it does not. A confirmed op needs no
// line, unless it left something behind: the agent words one from the state
// for every result that has none.
type readBack struct {
	State     string
	Confirmed bool
	Detail    string
}

// The states a read-back reports beside a runtime's own.
const (
	stateAbsent  = "absent"
	stateUnknown = "unknown"
	stateRevoked = "revoked"
)

// sandboxRuntime is the part of a runtime a kill needs. It is a seam for the
// tests; the default is the runtime brig ls would drive.
type sandboxRuntime interface {
	Stop(name string) error
	List() ([]brigruntime.Instance, error)
	Running(name string) (bool, error)
}

// killer stops a sandbox the way brig stop does: it withdraws the sandbox's
// broker routes, so its session tokens are refused from the next request,
// then stops it through the runtime, and reads the state back from the list
// brig ls prints.
type killer struct {
	// rt is the runtime the agent found when it started, and rtErr why it
	// found none.
	rt    sandboxRuntime
	rtErr error
	// revokeRoutes withdraws the broker routes; the default is wrap.RevokeRoutes.
	revokeRoutes func(name string) error
}

func detectRuntime() (sandboxRuntime, error) { return brigruntime.Detect() }

// kill stops the sandbox and confirms only when the runtime that was found
// lists it as not running. With no runtime found nothing can be read back, so
// a sandbox that is merely absent from an empty list is not taken as stopped.
func (k killer) kill(sandbox string) readBack {
	rt := k.rt
	if rt == nil {
		return noRuntime(k.rtErr)
	}
	revoke := k.revokeRoutes
	if revoke == nil {
		revoke = wrap.RevokeRoutes
	}
	// A failure here is not the kill's: the stop below ends the sandbox, and a
	// stopped sandbox's routes go when brig next cleans up. The read-back is
	// what decides.
	_ = revoke(sandbox)
	return readBackStopped(rt, sandbox, rt.Stop(sandbox))
}

// readBackStopped reads back a sandbox an op meant to stop, stopErr being
// what the stop said. It confirms only a sandbox the runtime lists as
// stopped, or does not list, and does not report running.
func readBackStopped(rt sandboxRuntime, sandbox string, stopErr error) readBack {
	list, err := rt.List()
	if err != nil {
		return readBack{State: stateUnknown, Detail: "the sandbox list could not be read back: " + cleanReason(err)}
	}
	_, state := namedState(list, sandbox)
	running, err := rt.Running(sandbox)
	switch {
	case err != nil:
		return readBack{State: state, Detail: "whether the sandbox runs could not be read back: " + cleanReason(err)}
	case running:
		detail := "the sandbox is still running after the stop"
		if stopErr != nil {
			detail += ": " + cleanReason(stopErr)
		}
		return readBack{State: state, Detail: detail}
	}
	// Not running is not stopped. A sandbox still booting reads back as
	// unreadable, or as starting, and not as running; a kill confirmed on
	// that was recorded as done while the sandbox came up and kept running.
	// Only a state that says the sandbox stopped, or its absence from the
	// list, confirms.
	if !stoppedState(state) {
		return readBack{State: state, Detail: "the sandbox does not read back as stopped after the stop; it reads as " + state}
	}
	return readBack{State: state, Confirmed: true}
}

// The states hull lists a sandbox in, the words the agent reads back and
// reports in.
const (
	stateRunning = "running"
	stateStopped = "stopped"
	stateCreated = "created"
	statePaused  = "paused"
)

// runtimeState is a runtime's state for a sandbox in hull's words. hull on
// macOS lists running, stopped, created or paused. The nerdctl runtime, which
// brig no longer drives, listed a status such as "Up 3 minutes", "Exited (137)
// 2 minutes ago", "Created" or "Paused", and read as it was, no sandbox on it
// ever read back as stopped. Those words are still read: hull on Linux lists
// its sandboxes from containerd, and which of the two forms its listing takes
// has not been confirmed on a host, so a kill there is confirmed from either.
// A state of neither kind is kept as read.
func runtimeState(s string) string {
	s = strings.TrimSpace(s)
	switch lower := strings.ToLower(s); {
	case lower == "up" || strings.HasPrefix(lower, "up "):
		if strings.HasSuffix(lower, "(paused)") {
			return statePaused
		}
		return stateRunning
	case lower == "exited" || strings.HasPrefix(lower, "exited "):
		return stateStopped
	case lower == stateCreated, lower == statePaused, lower == stateRunning, lower == stateStopped:
		return lower
	}
	return s
}

// namedState is the state of sandbox in a runtime's list as a read-back
// names it, and whether the list holds the name at all. A runtime can list
// one name twice, so every row with the name is read and the one that says
// the most about a live sandbox wins: paused or pausing, then running, then
// any state that is not stopped, then stopped. Rows of one rank keep the
// first. A stopped row must not hide a sandbox that runs or still boots,
// whichever of the two is listed first.
func namedState(list []brigruntime.Instance, sandbox string) (present bool, state string) {
	best := -1
	for _, in := range list {
		if in.Name != sandbox {
			continue
		}
		s := runtimeState(in.State)
		if rank := stateRank(s); rank > best {
			best, state = rank, s
		}
	}
	if best < 0 {
		return false, stateAbsent
	}
	return true, state
}

// stateRank orders the states of rows that share a name, see namedState.
func stateRank(state string) int {
	switch strings.ToLower(state) {
	case statePaused, "pausing":
		return 3
	case stateRunning:
		return 2
	case stateStopped:
		return 0
	}
	return 1
}

// stoppedState reports whether a read-back state, in hull's words, says the
// sandbox no longer runs: absent from the runtime's list, or stopped.
func stoppedState(state string) bool {
	return state == stateAbsent || state == stateStopped
}

// brokerControl is the part of the credential broker a revoke needs. It is a
// seam for the tests; the default reaches the broker that serves this host.
type brokerControl interface {
	Revoke(id string, r injector.RevokeRequest) (injector.RevokeResponse, error)
	Revocations() ([]injector.Revocation, error)
}

// hostBroker is the broker under brig's host directory, reached through its
// control socket, started for the revocation when none runs, as brig broker
// revoke does, since only the broker writes the record that outlives it.
type hostBroker struct{}

func (hostBroker) dir() (string, error) {
	dir, err := injector.Dir()
	if err != nil {
		return "", err
	}
	// The broker directory holds the socket that hands out credentials: one
	// another user can write, or a link, is refused before any request.
	return dir, injector.CheckDir(dir)
}

func (b hostBroker) Revoke(id string, r injector.RevokeRequest) (injector.RevokeResponse, error) {
	dir, err := b.dir()
	if err != nil {
		return injector.RevokeResponse{}, err
	}
	return injector.Revoke(dir, id, r)
}

func (b hostBroker) Revocations() ([]injector.Revocation, error) {
	dir, err := b.dir()
	if err != nil {
		return nil, err
	}
	return injector.Revocations(dir)
}

// revokeCredentials revokes the sandbox at the credential broker for its
// current boot only, and confirms only when the broker's status lists it as
// revoked. A revocation that outlived the boot would refuse credentials to the
// next sandbox of the same name, which may be another deployment's: names
// repeat, and a host can work for more than one deployment. A broker without
// the revoke route, or one too old to take a boot-scoped revoke (it answers
// 400 and records nothing), fails the command: there is no weaker revoke to
// fall back on, and a lasting one is not this deployment's to make.
func revokeCredentials(b brokerControl, sandbox, issuedBy string) readBack {
	_, err := b.Revoke(sandbox, injector.RevokeRequest{By: issuedBy, Reason: "containment command", Scope: injector.ScopeBoot})
	if err != nil {
		var re *injector.RefusedError
		if errors.As(err, &re) && (re.Status == http.StatusNotFound || re.Status == http.StatusMethodNotAllowed) {
			return readBack{State: stateUnknown, Detail: "the credential broker on this host has no revoke route; update Brig"}
		}
		if errors.As(err, &re) && re.Status == http.StatusBadRequest {
			return readBack{State: stateUnknown, Detail: "the credential broker on this host cannot revoke a sandbox for one boot; update Brig"}
		}
		return readBack{State: stateUnknown, Detail: "the credential broker did not revoke the sandbox: " + cleanReason(err)}
	}
	revoked, err := b.Revocations()
	if err != nil {
		return readBack{State: stateUnknown, Detail: "the broker status could not be read back: " + cleanReason(err)}
	}
	if !slices.ContainsFunc(revoked, func(r injector.Revocation) bool { return r.ID == sandbox }) {
		return readBack{State: stateUnknown, Detail: "the broker status does not list the sandbox as revoked"}
	}
	return readBack{State: stateRevoked, Confirmed: true}
}
