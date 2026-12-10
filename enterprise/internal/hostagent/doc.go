// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

// Package hostagent is the host reporting agent: brig host report <deployment>,
// a hidden command a run starts so that one agent per enrolled deployment sends
// this host's sandbox list and host log events to the deployment.
//
// The agent signs each batch with the host's own key (internal/hoststmt) and
// chains them, one chain per connector across both agent routes. It reads only
// the host's own logs through controlroom's host sources, and reports a sandbox
// only when the run journal names it under this deployment.
//
// It is its own gatekeeper. Before any request, and again every minute, it
// checks that the host record is for this deployment, holds a host key and a
// signing key, is not revoked and was made on this machine; that the kept lease
// verifies with the pinned key and grants the report capability; that no stop
// marker stands; and that the trust store in the environment is the one the
// sign-in accepted. If any check fails it exits, having sent nothing. When the
// deployment refuses the key or the signature, or says reporting is not
// granted, it writes a stop marker and exits, and no run starts it again until
// brig login removes the marker.
//
// While a sandbox is live it also renews the kept lease once half its lifetime
// has passed, so a host that goes offline mid-session keeps the other half to
// start its next run under. It reads the sign-in for that the way a run does;
// with no usable sign-in it logs one line and does not try again until it next
// starts. A failed renewal is retried after 30 s, then twice as long each time
// up to 10 min, until the lease expires.
//
// Its lock, chain, state and log live under the host directory of brig's state
// directory, one set per deployment:
//
//	<state>/host/report-<id>.lock    an flock; a second agent finds it held
//	<state>/host/report-<id>.chain/  the batch chain's head
//	<state>/host/report-<id>.state   the reporter's offsets and seen sandboxes
//	<state>/host/report-<id>.log     one line per notable event, 0600
//	<state>/host/report-<id>.stopped a refusal that no run may restart through
//
// where <id> is the per-deployment id the lease files use. It is part of Brig
// Enterprise and carries no compatibility promise.
package hostagent
