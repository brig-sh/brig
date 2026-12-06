// Copyright 2026 NOFire AI. All rights reserved.
// Use of this file is governed by the NOFire AI Enterprise License in enterprise/LICENSE.

package hostagent

import (
	"testing"

	"github.com/brig-sh/brig/enterprise/controlroom"
	"github.com/brig-sh/brig/enterprise/internal/hostlease"
)

// On a host where introspection is enabled the warden's broker_route wins:
// the agent drops broker_decision and keeps every other host source. Without
// introspection it keeps them all.
func TestTheAgentLeavesBrokerRefusalsToTheWarden(t *testing.T) {
	count := func(rec hostlease.HostRecord) (n, decisions int) {
		for _, s := range agentSources(rec, "/state", "/gw") {
			n++
			if s.Kind == controlroom.KindBrokerDecision {
				decisions++
			}
		}
		return n, decisions
	}
	all := len(controlroom.HostSources("/state", "/gw"))
	if n, d := count(hostlease.HostRecord{}); n != all || d != 1 {
		t.Fatalf("without introspection the agent reads %d sources with %d broker_decision, want all %d with 1", n, d, all)
	}
	if n, d := count(hostlease.HostRecord{Introspection: true}); n != all-1 || d != 0 {
		t.Fatalf("with introspection the agent reads %d sources with %d broker_decision, want %d with none", n, d, all-1)
	}
}
