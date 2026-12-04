// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"errors"
	"net/http"
	"slices"

	"github.com/brig-sh/brig/internal/injector"
	brigruntime "github.com/brig-sh/brig/internal/runtime"
	"github.com/brig-sh/brig/internal/wrap"
)

// readBack is what a containment op found after it acted: the state it read
// back from Brig's own records, whether that state shows the op took, and a
// line for the deployment saying why when it does not.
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
	detect func() (sandboxRuntime, error)
	// revokeRoutes withdraws the broker routes; the default is wrap.RevokeRoutes.
	revokeRoutes func(name string) error
}

func detectRuntime() (sandboxRuntime, error) { return brigruntime.Detect() }

// kill stops the sandbox and confirms only when the runtime that was found
// lists it as not running. With no runtime found nothing can be read back, so
// a sandbox that is merely absent from an empty list is not taken as stopped.
func (k killer) kill(sandbox string) readBack {
	detect := k.detect
	if detect == nil {
		detect = detectRuntime
	}
	rt, err := detect()
	if err != nil {
		if errors.Is(err, brigruntime.ErrNoRuntime) {
			return readBack{State: stateUnknown, Detail: "no runtime was found on this host, so the sandbox's state cannot be read back"}
		}
		return readBack{State: stateUnknown, Detail: "the runtime could not be used: " + cleanReason(err)}
	}
	revoke := k.revokeRoutes
	if revoke == nil {
		revoke = wrap.RevokeRoutes
	}
	// A failure here is not the kill's: the stop below ends the sandbox, and a
	// stopped sandbox's routes go when brig next cleans up. The read-back is
	// what decides.
	_ = revoke(sandbox)
	stopErr := rt.Stop(sandbox)

	list, err := rt.List()
	if err != nil {
		return readBack{State: stateUnknown, Detail: "the sandbox list could not be read back: " + cleanReason(err)}
	}
	state := stateAbsent
	for _, in := range list {
		if in.Name == sandbox {
			state = in.State
		}
	}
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
	return readBack{State: state, Confirmed: true}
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

// revokeCredentials revokes the sandbox at the credential broker and confirms
// only when the broker's status lists it as revoked. A broker without the
// revoke route fails the command: there is no weaker revoke to fall back on
// that the deployment could rely on.
func revokeCredentials(b brokerControl, sandbox, issuedBy string) readBack {
	_, err := b.Revoke(sandbox, injector.RevokeRequest{By: issuedBy, Reason: "containment command"})
	if err != nil {
		var re *injector.RefusedError
		if errors.As(err, &re) && (re.Status == http.StatusNotFound || re.Status == http.StatusMethodNotAllowed) {
			return readBack{State: stateUnknown, Detail: "the credential broker on this host has no revoke route; update Brig"}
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
